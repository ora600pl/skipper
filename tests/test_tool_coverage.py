"""Contract checks for the CLI options bundled with Skipper."""
import ast
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from skipper_mcp.registry import ToolError
from skipper_mcp.server import McpServer
from skipper_mcp.tools import _unwrap9i as pun
from skipper_mcp.tools import rico3
from test_pun import make_10g_wrapper


ROOT = Path(__file__).resolve().parents[1] / "tools"


def rust_fields(source, name):
    body = re.search(r"struct " + name + r"\s*\{(.*?)\}", source, re.S)[1]
    return set(re.findall(r"^\s*(?:pub )?(\w+)\s*:", body, re.M))


def diana_example():
    nodes = [0] + [pun.NODE_NAMES.index(n) + 1 for n in ("DI_U_NAM", "D_P_SPEC", "D_P_DECL", "D_COMP_U")] + [0]
    parts = [nodes, [0, 1, 2, 4, 6, 0], [0]*6, [0]*6, [0, 1, 0, 0, 1, 2, 0, 3], [0]]
    lines = ["package demo wrapped", "9200000", "1", "4", "0", "1", "1 :1:", "1DEMO:", "0", "0", "0"]
    for i, part in enumerate(parts):
        lines.extend([f"{len(part):x}", "2" if i < 3 else "4", " ".join(f"{n:x}" for n in part)])
    return "\n".join(lines + ["1", "4", "0", "/"])


class Coverage(unittest.TestCase):
    def setUp(self):
        self.registry = McpServer(None).registry
        self.props = {t["name"]: t["inputSchema"]["properties"] for t in self.registry.descriptions()}
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_rico3_engine_actions_and_every_redo_field_are_mapped(self):
        source = (ROOT / "rico3/src/main.rs").read_text()
        self.assertEqual(rust_fields(source, "Args"), {"manual_string", "param_file", "parallel"})
        self.assertEqual(set(re.findall(r'params.action == "([^"]+)"', source)), set(rico3._NATIVE))
        props = self.props["rico3"]
        self.assertEqual(set(props["action"]["enum"]), set(rico3._NATIVE.values()) | {"decode_value"})
        self.assertTrue({"value_hex", "param_file", "parallel"} <= props.keys())
        redo = (ROOT / "rico3/src/plsql_redo.rs").read_text()
        self.assertEqual(rust_fields(redo, "Options"), set(props["redo"]["properties"]))

    def test_rico2_dispatch_vocabulary(self):
        code = ast.parse((ROOT / "rico2/rico2.py").read_text())
        dispatch = next(n for n in code.body if getattr(n, "name", "") == "execute_command")
        verbs = {v.value for n in ast.walk(dispatch) if isinstance(n, ast.Compare)
                 and getattr(n.left, "id", None) == "verb"
                 for v in ast.walk(n.comparators[0]) if isinstance(v, ast.Constant)}
        expected = "exit quit help ? genpwd show info set dump d map print p examine x sum checksum " \
                   "verify copy undo revert save dupa modify assign find select"
        self.assertEqual(verbs, set(expected.split()))
        self.assertTrue({"commands", "listfile", "strict_verify"} <= self.props["rico2"].keys())

    def test_focs_search_options_and_cli_only_modes(self):
        for tool in ("focs_file", "focs_vm"):
            options = rust_fields((ROOT / tool / "src/main.rs").read_text(), "Args")
            props = self.props[tool]
            cli_only = {"watch", "watch_length", "watch_seconds", "watch_interval_ms",
                        "watch_max_events", "watch_max_change_bytes", "write_offset",
                        "write_string", "write_hex", "write_preview"} if tool == "focs_vm" else set()
            self.assertTrue(cli_only.isdisjoint(props))
            self.assertEqual(options - cli_only, {"buffer", "parallel", "hex_pattern", "string_pattern"} |
                             ({"file_name"} if tool == "focs_file" else {"pid", "memory_size"}))
            self.assertTrue({"pattern", "pattern_type", "buffer", "parallel"} <= props.keys())
            self.assertEqual(props["buffer"]["minimum"], 0)
        self.assertTrue({"pid", "address", "length", "duration_seconds", "interval_ms",
                         "max_events", "max_change_bytes"} <= self.props["focs_vm_watch"].keys())

    def unwrap(self, **args):
        return json.loads(self.registry.call("oracle_plsql_unwrap", args))

    def test_pun_options_and_9i_data_without_renderer(self):
        options = {a.dest for a in pun._build_cli()._actions} - {"version", "help", "input"}
        self.assertTrue(options <= self.props["oracle_plsql_unwrap"].keys())
        with patch.object(pun, "unwrap_unit", side_effect=AssertionError("unexpected render")):
            report = self.unwrap(source=diana_example(), inspect=True)
        self.assertNotIn("unwrapped_source", report)
        self.assertEqual(report["units"][0]["node_histogram"]["D_P_DECL"], 1)
        self.assertEqual(report["units"][0]["root"], {"name": "D_COMP_U", "index": 4})
        result = self.unwrap(source=diana_example(), rename="DEMO_COPY")
        self.assertIn("package DEMO_COPY AS\nEND DEMO_COPY;", result["unwrapped_source"])

    def test_pun_modern_metadata_and_rename(self):
        source = make_10g_wrapper("procedure hello as\nbegin null;\nend hello;")
        report = self.unwrap(source=source, inspect=True)
        self.assertNotIn("unwrapped_source", report)
        self.assertEqual(report["pun_version"], "0.2.0")
        self.assertEqual(report["units"][0]["object_type"], 7)
        self.assertEqual(report["units"][0]["db_version"], "1")
        text = self.unwrap(source=source, rename="NEW_NAME")["unwrapped_source"]
        self.assertIn("procedure NEW_NAME as", text)
        self.assertIn("end NEW_NAME;", text)
        for args in ({"rename": "a; b"}, {"inspect": True, "rename": "b"}, {"inspect": "false"}):
            with self.assertRaises(ToolError):
                self.unwrap(source=source, **args)

    def test_export_is_private_and_never_overwrites(self):
        source = make_10g_wrapper("procedure hello as begin null; end;")
        with patch.dict(os.environ, SKIPPER_EXPORT_DIR=str(self.root)):
            for args in ({"output": "demo.sql"}, {"output": "../demo.sql", "allow_disk_writes": True},
                         {"output": "demo.sql", "allow_disk_writes": "true"}):
                with self.assertRaises(ToolError):
                    self.unwrap(source=source, **args)
            self.assertEqual(list(self.root.iterdir()), [])
            first, second = [self.unwrap(source=source, output="demo.sql", allow_disk_writes=True) for _ in range(2)]
        self.assertNotIn("unwrapped_source", first)
        self.assertNotEqual(first["output"]["path"], second["output"]["path"])
        dest = Path(first["output"]["path"])
        self.assertEqual(dest.parent.stat().st_mode & 0o077, 0)
        self.assertEqual(dest.read_text(), self.unwrap(source=source)["unwrapped_source"])

    def test_native_params_round_trip_and_consent(self):
        path = self.root / "params.json"
        source = self.root / "input.dat"
        source.write_bytes(b"fixture")
        request = {"action": "consolidate objects", "workdir": ".", "data_files": [source.name]}
        path.write_text(json.dumps(request))
        args = {"param_file": str(path)}
        with self.assertRaisesRegex(ToolError, "allow_disk_writes"):
            self.registry.call("rico3", args)
        args["allow_disk_writes"] = True
        with patch.object(rico3, "_run_with_params", return_value="OK") as runner:
            self.registry.call("rico3", args)
            self.assertEqual(runner.call_args.args[1], {**request, "workdir": str(self.root),
                                                        "data_files": [str(source)]})
            with self.assertRaises(ToolError):
                self.registry.call("rico3", {**args, "action": "decode_value"})
            for bad in (dict(request, allow_disk_writes=True), dict(request, action="unknown"),
                        dict(request, data_files=[]), dict(request, workdir=None)):
                path.write_text(json.dumps(bad))
                with self.assertRaises(ToolError):
                    self.registry.call("rico3", args)
            path.write_text('{"action":"a","action":"b"}')
            with self.assertRaisesRegex(ToolError, "duplicate"):
                self.registry.call("rico3", args)
            runner.assert_called_once()

    def test_native_param_file_limits(self):
        path = self.root / "params.json"
        path.write_bytes(b" " * 1048577)
        with self.assertRaisesRegex(ToolError, "1 MiB"):
            self.registry.call("rico3", {"param_file": str(path)})
        work = self.root / "work"
        work.mkdir()
        (work / "link.dat").symlink_to(path)
        with self.assertRaisesRegex(ToolError, "inside workdir"):
            self.registry.call("rico3", {"action": "extract_data_from_files", "workdir": str(work),
                                         "data_files": ["link.dat"], "allow_disk_writes": True})

    def test_native_redo_resolves_from_workdir(self):
        work = self.root / "work"
        work.mkdir()
        archive = work / "redo.arc"
        archive.touch()
        params = self.root / "params.json"
        params.write_text(json.dumps({"action": "recover plsql from redo", "workdir": "work",
                                      "data_files": ["redo.arc"], "redo": {
                                          "source_object_id": 1, "source_data_object_id": 1,
                                          "container_id": 3}}))
        with patch.object(rico3, "_run_with_params", return_value="OK") as runner:
            self.registry.call("rico3", {"param_file": str(params), "allow_disk_writes": True})
            self.assertEqual(runner.call_args.args[1]["data_files"], [str(archive)])
