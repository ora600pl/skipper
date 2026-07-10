import unittest

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.oracle_debug import _architecture_registers, _hard_parse_sql


class OracleDebugTest(unittest.TestCase):
    def test_hard_parse_adds_unique_token_before_terminator(self):
        self.assertEqual(
            _hard_parse_sql("select 1 from dual;", "abc123"),
            "select 1 from dual /* skipper_hard_parse_abc123 */;\n",
        )

    def test_hard_parse_rejects_empty_sql(self):
        with self.assertRaises(ToolError):
            _hard_parse_sql(" ; ", "abc123")

    def test_x86_64_argument_registers(self):
        self.assertEqual(
            _architecture_registers("The target architecture is set to i386:x86-64"),
            ["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        )

    def test_aarch64_argument_registers(self):
        self.assertEqual(
            _architecture_registers("The target architecture is set to aarch64"),
            ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        )


if __name__ == "__main__":
    unittest.main()
