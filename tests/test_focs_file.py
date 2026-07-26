import os
import tempfile
import unittest
from unittest.mock import patch

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.focs_file import _binary_path, search


class FocsFileTest(unittest.TestCase):
    def setUp(self):
        handle = tempfile.NamedTemporaryFile(delete=False)
        handle.write(b"Oracle UTF-8 test")
        handle.close()
        self.file_name = handle.name

    def tearDown(self):
        os.unlink(self.file_name)

    def test_default_binary_is_inside_project_tools(self):
        self.assertTrue(_binary_path().endswith("/tools/focs_file/target/release/focs_file"))

    @patch("skipper_mcp.tools.focs_file.run_external")
    def test_string_search_builds_utf8_hex_command(self, runner):
        runner.return_value = "Offset: 10\n"
        output = search({
            "file": self.file_name,
            "pattern": "zł",
            "parallel": 3,
            "buffer": 64,
        })
        self.assertEqual(output, "Offset: 10\n")
        command = runner.call_args.args[0]
        self.assertEqual(command[command.index("--hex-pattern") + 1], "7a c5 82")
        self.assertEqual(command[command.index("--parallel") + 1], "3")
        self.assertEqual(command[command.index("--buffer") + 1], "64")
        self.assertEqual(runner.call_args.kwargs["clean_progress"], True)

    @patch("skipper_mcp.tools.focs_file.run_external")
    def test_hex_search_preserves_pattern(self, runner):
        runner.return_value = ""
        output = search({
            "file": self.file_name,
            "pattern": "cd 00 ?? 03",
            "pattern_type": "hex",
        })
        command = runner.call_args.args[0]
        self.assertEqual(command[command.index("--hex-pattern") + 1], "cd 00 ?? 03")
        self.assertEqual(output, "<no matches>")

    def test_rejects_missing_file_and_invalid_limits(self):
        with self.assertRaises(ToolError):
            search({"file": self.file_name + ".missing", "pattern": "x"})
        with self.assertRaises(ToolError):
            search({"file": self.file_name, "pattern": "x", "parallel": 0})


if __name__ == "__main__":
    unittest.main()
