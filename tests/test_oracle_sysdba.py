import unittest
from unittest.mock import patch

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.oracle_sysdba import (
    _normalise_oradebug_commands,
    _validate_statement,
    execute_oradebug,
    execute_sysdba,
)


class _FakeProcess(object):
    def __init__(self, output=b"", returncode=0):
        self.output = output
        self.returncode = returncode
        self.pid = 123
        self.script = None

    def communicate(self, script, timeout):
        self.script = script.decode("utf-8")
        return (self.output,)


class OracleSysdbaTest(unittest.TestCase):
    def test_accepts_one_sql_action_and_removes_trailing_terminator(self):
        self.assertEqual(
            _validate_statement("alter system checkpoint;"),
            ("alter system checkpoint", False),
        )

    def test_accepts_anonymous_and_stored_plsql_units(self):
        anonymous = "begin\n  dbms_output.put_line('ok');\nend;"
        stored = "create or replace procedure p as begin null; end;"
        self.assertEqual(_validate_statement(anonymous), (anonymous, True))
        self.assertEqual(_validate_statement(stored), (stored, True))

    def test_rejects_queries_sqlplus_commands_and_multiple_sql_actions(self):
        invalid = (
            "select 1 from dual",
            "oradebug setmypid",
            "host id",
            "alter system checkpoint; drop user demo cascade",
            "alter system checkpoint\n/\nhost id",
        )
        for statement in invalid:
            with self.subTest(statement=statement), self.assertRaises(ToolError):
                _validate_statement(statement)

    def test_oradebug_normalisation_accepts_optional_prefix_and_rejects_injection(self):
        self.assertEqual(
            _normalise_oradebug_commands(
                ["oradebug\tsetospid 1234", "tracefile_name"]
            ),
            ["setospid 1234", "tracefile_name"],
        )
        with self.assertRaises(ToolError):
            _normalise_oradebug_commands("setmypid\nhost id")

    @patch("skipper_mcp.tools.oracle_sysdba.subprocess.Popen")
    def test_sysdba_action_uses_local_os_auth_and_rolls_back_by_default(self, popen):
        process = _FakeProcess(b"System altered.\n")
        popen.return_value = process
        self.assertEqual(
            execute_sysdba({"statement": "alter system checkpoint"}),
            "System altered.",
        )
        command = popen.call_args.args[0]
        self.assertEqual(command[0].rsplit("/", 1)[-1], "sqlplus")
        self.assertEqual(command[1:], ["-R", "3", "-s", "/", "as", "sysdba"])
        self.assertIn("alter system checkpoint;\n", process.script)
        self.assertTrue(process.script.endswith("exit success rollback\n"))

    @patch("skipper_mcp.tools.oracle_sysdba.subprocess.Popen")
    def test_sysdba_plsql_commit_is_explicit(self, popen):
        process = _FakeProcess()
        popen.return_value = process
        execute_sysdba({
            "statement": "begin insert into t values (1); end;",
            "commit": True,
        })
        self.assertIn("begin insert into t values (1); end;\n/\n", process.script)
        self.assertTrue(process.script.endswith("exit success commit\n"))

    @patch("skipper_mcp.tools.oracle_sysdba.subprocess.Popen")
    def test_oradebug_commands_run_in_order_in_one_session(self, popen):
        process = _FakeProcess(b"Oracle pid: 1234\n/u01/trace/ora_1234.trc\n")
        popen.return_value = process
        result = execute_oradebug({
            "commands": ["setospid 1234", "tracefile_name"],
        })
        self.assertIn("Oracle pid: 1234", result)
        self.assertLess(
            process.script.index("oradebug setospid 1234"),
            process.script.index("oradebug tracefile_name"),
        )
        self.assertEqual(process.script.count("exit success"), 1)

    @patch("skipper_mcp.tools.oracle_sysdba.subprocess.Popen")
    def test_oradebug_reports_oracle_errors(self, popen):
        popen.return_value = _FakeProcess(b"ORA-00070: command set is not valid\n")
        with self.assertRaisesRegex(ToolError, "ORA-00070"):
            execute_oradebug({"commands": "invalid"})


if __name__ == "__main__":
    unittest.main()
