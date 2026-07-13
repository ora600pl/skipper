import unittest

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.oracle_debug import (
    _architecture_registers,
    _breakpoint_command,
    _hard_parse_sql,
)


class OracleDebugTest(unittest.TestCase):
    def test_breakpoint_command_keeps_function_breakpoint_symbolic(self):
        self.assertEqual(_breakpoint_command("lxhlinfo"), "break lxhlinfo")

    def test_breakpoint_command_uses_exact_instruction_address_for_offsets(self):
        self.assertEqual(_breakpoint_command("qerhjFetch+0x12a"), "break *qerhjFetch+0x12a")
        self.assertEqual(_breakpoint_command("qerhjFetch+298"), "break *qerhjFetch+298")

    def test_breakpoint_command_accepts_absolute_hex_address(self):
        self.assertEqual(_breakpoint_command("0x000000001234abcd"), "break *0x000000001234abcd")

    def test_breakpoint_command_rejects_gdb_command_injection_and_invalid_locations(self):
        invalid = ("", "qerhjFetch-4", "qerhjFetch + 4", "qerhjFetch+0x", "0x123;continue", None)
        for location in invalid:
            with self.subTest(location=location), self.assertRaises(ToolError):
                _breakpoint_command(location)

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
