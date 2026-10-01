import base64
import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from skipper_mcp.registry import ToolError
from skipper_mcp.tools import oracle_debug as debug
from skipper_mcp.tools.oracle_debug_control import _hit_commands, _start_execution, _execution_result, watchpoint
from skipper_mcp.tools.oracle_files import read_file, trace_list, asm_export
from skipper_mcp.tools.oracle_container import container_sql
from skipper_mcp.tools.oracle_redo_headers import decode_header, headers
from skipper_mcp.tools.oracle_redo import RedoFormatError
from skipper_mcp.tools.oracle_select import execute_select
from skipper_mcp.tools.oracle_sysdba import execute_sysdba
from test_oracle_redo import synthetic_archive, redo_record
from test_oracle_sysdba import _FakeProcess


class DiagnosticExtensionsTest(unittest.TestCase):
    def test_container_validation_and_same_session(self):
        self.assertEqual(container_sql({"container": "rick1"}), 'alter session set container = "RICK1";\n')
        for value in ('RICK1;drop user x', 'RICK1\nhost id', '', 1):
            with self.assertRaises(ToolError):
                container_sql({"container": value})
        for handler, key, sql in ((execute_select, "query", "select 1 from dual"),
                                  (execute_sysdba, "statement", "begin null; end;")):
            process = _FakeProcess()
            with patch("subprocess.Popen", return_value=process):
                handler({key: sql, "container": "RICK1"})
            self.assertLess(process.script.index('container = "RICK1"'), process.script.index(sql))

    def test_plsql_terminator_and_trailing_comment(self):
        result = debug._hard_parse_sql("begin\n dbms_output.put_line('ok');\nend;\n/", "tag")
        self.assertTrue(result.endswith("end;\n/\n"))
        self.assertEqual(result.count("\n/\n"), 1)
        self.assertIn("end;", result)
        self.assertIn("\n/* skipper", debug._hard_parse_sql("select 1 from dual -- tail", "tag"))
        for sql in ("host id", "begin null; end;\n/\nhost id", "select 1 from dual; select 2 from dual"):
            with self.assertRaises(ToolError):
                debug._hard_parse_sql(sql, "tag")

    def test_long_output_drains_prompt_and_preserves_next_command(self):
        script = "import sys\nfor line in sys.stdin:\n sys.stdout.buffer.write((b'A'*300000+b'\\xff'+b'(gdb) ') if line.strip()=='long' else b'NEXT(gdb) ')\n sys.stdout.flush()"
        process = debug._InteractiveProcess([sys.executable, "-u", "-c", script], "fake-gdb")
        try:
            process.write("long\n")
            output = process.read_until(debug._gdb_prompt, 3, 1024)
            self.assertIn("fully drained", output)
            process.write("next\n")
            self.assertEqual(process.read_until(debug._gdb_prompt, 3), "NEXT(gdb) ")
        finally:
            process.terminate()

    def test_utf8_pending_bytes_and_timeout_preservation(self):
        script = "import sys,time\nsys.stdout.buffer.write('żółć'.encode()+b'\\xff')\nsys.stdout.flush()\ntime.sleep(.15)\nsys.stdout.write('MARK\\nAFTER')\nsys.stdout.flush()\ntime.sleep(1)"
        process = debug._InteractiveProcess([sys.executable, "-u", "-c", script], "fake")
        try:
            with self.assertRaises(ToolError):
                process.read_until(debug._marker_predicate("MARK"), .05)
            result = process.read_until(debug._marker_predicate("MARK"), 2)
            self.assertIn("żółć", result)
            self.assertEqual(process._pending.lstrip(), b'AFTER')
        finally:
            process.terminate()

    def test_execution_wait_timeout_does_not_lose_stop(self):
        session = debug._DebugSession("abcdef123456", None, None, 42)
        session.gdb = object()
        session.state = "process_stopped_unknown"
        gate = threading.Event()
        def run(*unused):
            gate.wait(2)
            return "Breakpoint 1, foo\n(gdb) "
        with patch.object(debug, "_gdb_command", side_effect=run):
            _start_execution(session, "continue")
            self.assertTrue(_execution_result(session, .01)["running"])
            with self.assertRaises(ToolError):
                debug._require_stopped_gdb(session)
            gate.set()
            result = _execution_result(session, 2)
            self.assertEqual(result["state"], "breakpoint_hit")
            self.assertIn("foo", result["gdb_stop"])

    def test_watch_actions_are_structured_not_gdb_commands(self):
        result = _hit_commands({"on_hit": {"backtrace": 5, "registers": True,
                               "memory": [{"address": "$sp", "unit": "giant"}], "auto_continue": True}}, 7)
        self.assertIn("set $skipper_hits_7 = $skipper_hits_7+1", result)
        self.assertIn("backtrace 5", result)
        self.assertTrue(result.endswith("continue\nend\n"))
        for action in ({"shell": "id"}, {"memory": [{"address": "$sp\nshell id"}]}, {"auto_continue": 1}):
            with self.assertRaises(ToolError):
                _hit_commands({"on_hit": action}, 7)

    def test_actual_access_watchpoint_message_and_max_hits(self):
        session = debug._DebugSession("abcdef123456", None, None, 42)
        session.state = "process_stopped_unknown"
        class FakeGdb:
            def write(self, text):
                self.script = text
            def read_until(self, *unused):
                return "(gdb) "
        session.gdb = FakeGdb()
        with patch.object(debug._MANAGER, "get", return_value=session), patch.object(debug, "_gdb_command", side_effect=[
                "Hardware access (read/write) watchpoint 4: -location *(unsigned int*)0x100021738\n(gdb) ", "(gdb) "]):
            result = json.loads(watchpoint({"debug_session_id": session.session_id, "address": "0x100021738",
                                           "size": 4, "mode": "access", "on_hit": {"max_hits": 2, "auto_continue": True}}))
        self.assertEqual(result["number"], 4)
        self.assertIn("if $skipper_hits_4 >= 2\ndisable 4\nend\ncontinue", session.gdb.script)

    def test_plsql_loop_exit_is_not_a_sqlplus_exit(self):
        sql = "begin\nloop\n exit when 1=1;\nend loop;\nend;\n/"
        self.assertTrue(debug._hard_parse_sql(sql, "tag").endswith("end;\n/\n"))

    def test_failed_gdb_read_cannot_contaminate_next_inspection(self):
        session = debug._DebugSession("abcdef123456", None, None, 42)
        session.state = "process_stopped_unknown"
        class FakeGdb:
            def write(self, text):
                pass
            def read_until(self, *unused):
                raise ToolError("timed out")
        session.gdb = FakeGdb()
        with self.assertRaises(ToolError):
            debug._gdb_command(session, "backtrace", 1)
        self.assertEqual(session.state, "gdb_unsynchronized")
        with self.assertRaises(ToolError):
            debug._require_stopped_gdb(session)

    def test_private_session_close_requests_rollback(self):
        class FakeSqlplus:
            process = type("Process", (), {"poll": lambda self: None})()
            def write(self, text):
                self.exit_command = text
            def terminate(self):
                pass
        process = FakeSqlplus()
        session = debug._DebugSession("abcdef123456", process, 1, 42)
        session.close()
        self.assertEqual(process.exit_command, "exit rollback\n")

    def test_bounded_file_pages_and_rba_sequence_check(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/"redo"
            path.write_bytes(synthetic_archive([redo_record([], 10)]))
            first = json.loads(read_file({"file": str(path), "offset": 0, "length": 4}))
            self.assertEqual(len(base64.b64decode(first["data"])), 4)
            self.assertEqual(first["next_offset"], 4)
            result = json.loads(read_file({"file": str(path), "rba": "1c8.2.10", "length": 24, "encoding": "hex"}))
            self.assertEqual(result["offset"], 1040)
            with self.assertRaises(ToolError):
                read_file({"file": str(path), "rba": "1c9.2.10"})
            with self.assertRaises(ToolError):
                read_file({"file": str(path), "rba": "1c8.2.10", "offset": 0})

    def test_trace_filename_pagination(self):
        with tempfile.TemporaryDirectory() as root:
            for name in ("ora_1.trc", "ora_2.trc", "ora_3.trc", "other.txt"):
                (Path(root)/name).write_text("x")
            page = json.loads(trace_list({"directory": root, "limit": 1}))
            self.assertEqual(page["next_after"], "ora_1.trc")
            tail = json.loads(trace_list({"directory": root, "after": page["next_after"]}))
            self.assertEqual([p["name"] for p in tail["files"]], ["ora_2.trc", "ora_3.trc"])

    def test_asm_export_uses_argv_and_cleans_failed_copy(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {"SKIPPER_EXPORT_DIR": root}):
            def copy(argv, **kwargs):
                Path(argv[-1]).write_bytes(b"redo")
                self.assertEqual(kwargs["env"]["ORACLE_SID"], "+ASM")
                return type("Result", (), {"returncode": 0, "stdout": b""})()
            with patch("subprocess.run", side_effect=copy):
                result = json.loads(asm_export({"source": "+DATA/RICK/a.1"}))
                self.assertEqual(Path(result["file"]).read_bytes(), b"redo")
            for source in ("+DATA/x;id", "+DATA/../x", "/tmp/file", "+DATA/x\nhost id"):
                with self.assertRaises(ToolError):
                    asm_export({"source": source})
            before = set(Path(root).iterdir())
            with patch("subprocess.run", side_effect=OSError("failed")), self.assertRaises(ToolError):
                asm_export({"source": "+DATA/RICK/a.1"})
            self.assertEqual(set(Path(root).iterdir()), before)

    def test_header_decodes_exact_lab_bytes(self):
        raw = bytes.fromhex("b402000005000000798d7e0001000000b3c5bdc800000800"
                            "0000010005000000050000000a004611798d7e0000000000"
                            "788d7e00000000007a8d7e00000000008ab33c4a")
        header = decode_header(raw)
        self.assertEqual(header["header_bytes"], 68)
        self.assertEqual(header["scn"], 8293753)
        self.assertEqual(header["lwn"]["next_scn_raw"], 8293754)
        self.assertEqual(header["lwn"]["lwn_len_blocks"], 5)

    def test_headers_paging_and_continuation_geometry(self):
        records = [redo_record([b"\x00"*600], 10), redo_record([], 11)]
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/"redo"
            path.write_bytes(synthetic_archive(records))
            page = json.loads(headers({"file": str(path), "count": 1}))
            next_page = json.loads(headers({"file": str(path), "offset": page["next_offset"], "count": 1}))
            self.assertEqual(next_page["records"][0]["scn"], 11)
            self.assertGreater(page["next_offset"], 1040 + len(records[0]))

    def test_unknown_header_extension_fails_without_guessing(self):
        raw = bytearray(40)
        raw[4], raw[14], raw[24] = 1, 1, 2
        with self.assertRaises(RedoFormatError):
            decode_header(raw)
