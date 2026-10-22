import json
import os
import tempfile
import unittest
from unittest.mock import patch

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.rico3 import _binary_path, execute


class Rico3Test(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.datafile = os.path.join(self.tempdir.name, "7.dat")
        with open(self.datafile, "wb") as output:
            output.write(b"\x00" * 8192)

    def tearDown(self):
        self.tempdir.cleanup()

    def _capture_params(self, captured, output="done\n"):
        def runner(command, tool_name, timeout_seconds, max_output_bytes):
            param_file = command[command.index("--param-file") + 1]
            with open(param_file, "r", encoding="utf-8") as source:
                captured.update(json.load(source))
            return output
        return runner

    def test_default_binary_is_inside_project_tools(self):
        self.assertTrue(_binary_path().endswith("/tools/rico3/target/release/rico3"))

    @patch("skipper_mcp.tools.rico3.run_external")
    def test_consolidates_absolute_datafiles(self, runner):
        captured = {}
        runner.side_effect = self._capture_params(captured)
        output = execute({
            "action": "consolidate_objects_from_files",
            "workdir": self.tempdir.name,
            "data_files": [self.datafile],
            "allow_disk_writes": True,
            "parallel": 4,
        })
        self.assertEqual(captured["action"], "consolidate objects")
        self.assertEqual(captured["workdir"], self.tempdir.name)
        self.assertEqual(captured["data_files"], [self.datafile])
        self.assertIn("done", output)
        command = runner.call_args.args[0]
        self.assertEqual(command[command.index("--parallel") + 1], "4")

    @patch("skipper_mcp.tools.rico3.run_external")
    def test_extract_uses_paths_relative_to_workdir(self, runner):
        captured = {}
        runner.side_effect = self._capture_params(captured)
        execute({
            "action": "extract_data_from_files",
            "workdir": self.tempdir.name,
            "data_files": ["7.dat"],
            "allow_disk_writes": True,
        })
        self.assertEqual(captured["action"], "extract data from file")
        self.assertEqual(captured["data_files"], ["7.dat"])

    @patch("skipper_mcp.tools.rico3.resolve_memory_size")
    @patch("skipper_mcp.tools.rico3.run_external")
    def test_memory_action_resolves_actual_mapping(self, runner, resolver):
        resolver.return_value = (6425673728, [6425673728])
        captured = {}
        runner.side_effect = self._capture_params(captured, "")
        output = execute({
            "action": "consolidate_objects_from_memory",
            "workdir": self.tempdir.name,
            "pid": 2374,
            "memory_size": "6G",
            "allow_disk_writes": True,
        })
        resolver.assert_called_once_with(2374, "6G")
        self.assertEqual(captured["data_files"], ["2374", "6425673728"])
        self.assertIn(self.tempdir.name, output)

    @patch("skipper_mcp.tools.rico3.run_external")
    def test_decode_value_does_not_require_workdir(self, runner):
        runner.return_value = "Number(\"42\")\n"
        output = execute({"action": "decode_value", "value_hex": "c1 2b"})
        self.assertIn("42", output)
        command = runner.call_args.args[0]
        self.assertEqual(command[command.index("--manual-string") + 1], "c12b")

    def test_decode_value_rejects_incomplete_hex_bytes(self):
        with self.assertRaises(ToolError):
            execute({"action": "decode_value", "value_hex": "abc"})

    def test_write_actions_require_explicit_confirmation(self):
        with self.assertRaises(ToolError) as caught:
            execute({
                "action": "consolidate_objects_from_files",
                "workdir": self.tempdir.name,
                "data_files": [self.datafile],
            })
        self.assertIn("allow_disk_writes=true", str(caught.exception))

    def test_extract_rejects_files_outside_workdir(self):
        external = tempfile.NamedTemporaryFile(delete=False)
        external.close()
        try:
            with self.assertRaises(ToolError):
                execute({
                    "action": "extract_data_from_files",
                    "workdir": self.tempdir.name,
                    "data_files": [external.name],
                    "allow_disk_writes": True,
                })
        finally:
            os.unlink(external.name)

    def redo_args(self, **options):
        redo = {"source_object_id": 377, "source_data_object_id": 377,
                "container_id": 3, "object_ids": [76251]}
        redo.update(options)
        return {"action": "recover_plsql_from_redo", "workdir": self.tempdir.name,
                "data_files": [self.datafile], "allow_disk_writes": True, "redo": redo}

    @patch("skipper_mcp.tools.rico3.run_external")
    def test_redo_recovery_passes_options_and_reports_output_directory(self, runner):
        captured = {}
        runner.side_effect = self._capture_params(captured)
        result = execute(self.redo_args(start_scn=7696865, end_scn=7696865))
        self.assertEqual(captured["action"], "recover plsql from redo")
        self.assertEqual(captured["redo"]["object_ids"], [76251])
        self.assertEqual(captured["redo"]["start_scn"], 7696865)
        self.assertIn(os.path.join(self.tempdir.name, "plsql-recovery"), result)
        param_file = runner.call_args.args[0][-1]
        self.assertFalse(os.path.exists(param_file))

    @patch("skipper_mcp.tools.rico3.run_external")
    def test_redo_rejects_invalid_options_before_starting_process(self, runner):
        cases = [{"source_object_id": 0}, {"container_id": True},
                 {"object_ids": [True]}, {"object_ids": "76251"},
                 {"start_scn": 10, "end_scn": 9}, {"max_images": 0},
                 {"output_dir": "../outside"}, {"output_dir": "/tmp/outside"},
                 {"output_dir": "."}, {"unknown": 1}]
        for options in cases:
            with self.subTest(options=options), self.assertRaises(ToolError):
                execute(self.redo_args(**options))
        args = self.redo_args()
        args["allow_disk_writes"] = False
        with self.assertRaises(ToolError):
            execute(args)
        runner.assert_not_called()

    @patch("skipper_mcp.tools.rico3.run_external")
    def test_redo_preserves_existing_output(self, runner):
        output = os.path.join(self.tempdir.name, "plsql-recovery")
        os.mkdir(output)
        with self.assertRaisesRegex(ToolError, "already exists"):
            execute(self.redo_args())
        runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
