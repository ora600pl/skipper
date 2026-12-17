import os
import tempfile
import unittest
from unittest.mock import patch

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.focs_vm import _binary_path, _run, parse_size, resolve_memory_size, search, watch


MAPS = """\
100000000-100001000 r--s 00000000 00:01 0 /SYSV00000000 (deleted)
100001000-1008c5000 rw-s 00001000 00:01 0 /SYSV00000000 (deleted)
101000000-280000000 rw-s 00000000 00:01 1 /SYSV00000000 (deleted)
280000000-28073b000 rw-s 00000000 00:01 2 /SYSV00000000 (deleted)
"""


class FocsVmTest(unittest.TestCase):
    def setUp(self):
        handle = tempfile.NamedTemporaryFile(mode="w", delete=False)
        handle.write(MAPS)
        handle.close()
        self.maps_path = handle.name

    def tearDown(self):
        os.unlink(self.maps_path)

    def test_parse_exact_bytes(self):
        self.assertEqual(parse_size(6425673728), (6425673728, True))

    def test_human_sga_size_resolves_actual_segment(self):
        resolved, sizes = resolve_memory_size(2374, "6G", self.maps_path)
        self.assertEqual(resolved, 6425673728)
        self.assertIn(9195520, sizes)

    def test_omitted_size_selects_largest(self):
        resolved, unused = resolve_memory_size(2374, None, self.maps_path)
        self.assertEqual(resolved, 6425673728)

    def test_invalid_exact_size_reports_mapped_sizes(self):
        with self.assertRaises(ToolError):
            resolve_memory_size(2374, 6442450944, self.maps_path)

    def test_default_binary_is_inside_project_tools(self):
        self.assertTrue(_binary_path().endswith("/tools/focs_vm/target/release/focs_vm"))
        self.assertTrue(os.path.exists(os.path.dirname(os.path.dirname(os.path.dirname(_binary_path())))))

    def test_runner_removes_terminal_progress(self):
        output = _run(
            ["/bin/sh", "-c", "printf 'Offset: 42\\rScanned: 99 %%\\rScanned: 100 %%'"],
            5,
            1024,
        )
        self.assertEqual(output, "Offset: 42")

    @patch("skipper_mcp.tools.focs_vm.resolve_memory_size", return_value=(4096, [4096]))
    @patch("skipper_mcp.tools.focs_vm._run", return_value="Offset: 42")
    def test_reserved_string_is_searched_as_literal_utf8(self, runner, resolver):
        search({"pid": 1234, "pattern": "0xFF"})
        command = runner.call_args.args[0]
        self.assertNotIn("--string-pattern", command)
        self.assertEqual(command[command.index("--hex-pattern") + 1], "30 78 46 46")

    @patch("skipper_mcp.tools.focs_vm._run", return_value='{"type":"change","elapsed_ms":100,"changed_bytes":1,"changes":[{"offset":2,"before":"00","after":"ff"}],"omitted_bytes":0}\n{"type":"summary","elapsed_ms":1000,"samples":3,"events":1,"event_limit_reached":false}\n')
    def test_watch_returns_before_and_after_values_and_bounded_command(self, runner):
        import json
        result = json.loads(watch({"pid": 4041, "address": "0x101000000", "length": 8192,
                                   "duration_seconds": 1, "interval_ms": 500}))
        self.assertEqual(result["events"][0]["changes"][0]["after"], "ff")
        self.assertEqual(result["summary"]["events"], 1)
        command = runner.call_args.args[0]
        self.assertEqual(command[command.index("--watch-length") + 1], "8192")
        self.assertEqual(command[command.index("--watch-seconds") + 1], "1")

    def test_watch_rejects_unbounded_inputs(self):
        for overrides in ({"length": 65537}, {"duration_seconds": 0},
                          {"interval_ms": 0}, {"address": "0xffffffffffffffff", "length": 2}):
            arguments = {"pid": 4041, "address": "0x101000000", "length": 32,
                         "duration_seconds": 1}
            arguments.update(overrides)
            with self.subTest(overrides=overrides), self.assertRaises(ToolError):
                watch(arguments)


if __name__ == "__main__":
    unittest.main()
