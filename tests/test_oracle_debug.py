import unittest

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.oracle_debug import (
    _architecture_registers,
    _backtrace_command,
    _breakpoint_command,
    _evaluate_command,
    _gdb_expression,
    _hard_parse_sql,
    _memory_command,
    _set_variable_command,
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

    def test_backtrace_command_supports_focused_and_full_variants(self):
        self.assertEqual(_backtrace_command(), "backtrace")
        self.assertEqual(_backtrace_command(True, 20), "backtrace full 20")

    def test_evaluate_command_supports_registers_and_pointer_arithmetic(self):
        self.assertEqual(_evaluate_command("$x0+0xa0", "hex"), "print/x $x0+0xa0")
        self.assertEqual(
            _evaluate_command("*(unsigned long*)($sp+0x20)"),
            "print *(unsigned long*)($sp+0x20)",
        )

    def test_set_variable_command_normalizes_convenience_variable_name(self):
        self.assertEqual(
            _set_variable_command("new_nls", "$x0"),
            ("$new_nls", "set $new_nls = $x0"),
        )
        with self.assertRaises(ToolError):
            _set_variable_command("pc", "$x0")

    def test_memory_command_matches_gdb_x_syntax(self):
        self.assertEqual(
            _memory_command("$new_nls+0xa0", 1, "string", "byte"),
            "x/1bs $new_nls+0xa0",
        )
        self.assertEqual(_memory_command("$sp", 4, "hex", "giant"), "x/4gx $sp")

    def test_gdb_expression_rejects_commands_and_multiline_input(self):
        for expression in ("$x0\nshell id", "$x0;continue", "$x0 # comment", "foo=1", "foo++", ""):
            with self.subTest(expression=expression), self.assertRaises(ToolError):
                _gdb_expression(expression)
        self.assertEqual(_gdb_expression("$x0 == $x1"), "$x0 == $x1")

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
