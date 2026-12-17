#!/usr/bin/env python3
"""Exercise vendored tools through HTTP MCP on the server host, using disposable fixtures.

Run as the service user. FOCS_VM reads only a private test SysV segment. RICO2
writes only a temporary sparse datafile; RICO3 reads the bundled lab archive.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:6751/mcp")
    args = parser.parse_args()
    sequence = 0
    checks = []

    def rpc(method, params):
        nonlocal sequence
        sequence += 1
        request = Request(args.url, json.dumps({"jsonrpc": "2.0", "id": sequence,
            "method": method, "params": params}).encode(), {"Content-Type": "application/json"})
        with urlopen(request, timeout=60) as response:
            result = json.load(response)
        assert "error" not in result, result
        return result["result"]

    def call(name, **arguments):
        result = rpc("tools/call", {"name": name, "arguments": arguments})
        assert not result.get("isError"), result
        return result["content"][0]["text"]

    def checked(label):
        checks.append(label)
        print("PASS " + label, flush=True)

    info = rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                             "clientInfo": {"name": "integration-smoke", "version": "1"}})
    assert info["serverInfo"]["version"] == "0.5.0", info
    descriptions = {t["name"]: t for t in rpc("tools/list", {})["tools"]}
    assert len(descriptions) == 41, descriptions.keys()
    assert "recover_plsql_from_redo" in descriptions["rico3"]["inputSchema"]["properties"]["action"]["enum"]
    checked("MCP 0.5.0 advertises 41 tools and PL/SQL redo recovery")

    sys.path.insert(0, str(ROOT / "tests"))
    sys.path.insert(0, str(ROOT / "src"))
    from test_pun import make_10g_wrapper
    wrapped = make_10g_wrapper("procedure hello as\nbegin null;\nend hello;")
    meta = json.loads(call("oracle_plsql_unwrap", source=wrapped, inspect=True))
    assert meta["pun_version"] == "0.2.0" and "unwrapped_source" not in meta
    renamed = json.loads(call("oracle_plsql_unwrap", source=wrapped, rename="DEMO_COPY"))
    assert "end DEMO_COPY;" in renamed["unwrapped_source"]
    checked("PUN 0.2.0 metadata and top-level rename")

    sys.path.insert(0, str(ROOT / "tools/rico2"))
    from test_heap_resize import load_image, column_values
    original = (ROOT / "tools/rico2/research/heap-resize/original-45699.bin").read_bytes()
    with tempfile.TemporaryDirectory(prefix="skipper-integration-") as directory:
        root = Path(directory)
        data = root / "employee-copy.dbf"
        with data.open("wb") as stream:
            stream.seek(45699 * 8192)
            stream.write(original)
        listing = root / "files.txt"
        listing.write_text("12 " + str(data) + "\n")
        location = {"listfile": str(listing), "file_id": 12, "block_id": 45699}
        def block():
            with data.open("rb") as stream:
                stream.seek(45699 * 8192)
                return stream.read(8192)
        assert "Verification passed" in call("rico2_inspect_block", **location, structures=["kdbh", "kdbr[0]"])
        assert "Verification passed" in call("rico2", listfile=str(listing), strict_verify=True,
                                             commands=["set dba 12,45699", "verify"])
        assert "col" in call("rico2_read_row", **location, row_slot=0)
        before = column_values(load_image(original))
        new_value = "Skipper " + "x" * 251
        edit = dict(location, row_slot=0, column=1, string_value=new_value)
        assert "Preview only" in call("rico2_set_column", **edit)
        assert block() == original
        assert "Saved and reloaded" in call("rico2_set_column", **edit, dry_run=False)
        before[0][1] = new_value.encode().hex()
        assert column_values(load_image(block())) == before
        assert "Found at *kdbr[0]" in call("rico2_select_rows", **location, column=1, value=new_value)
        denied = rpc("tools/call", {"name": "rico2", "arguments": {
            "listfile": str(listing), "commands": ["set dba 12,45699", "save"]}})
        assert denied["isError"]
        checked("RICO2 real heap fixture: inspect/read/select, preview, resize/save/reload, preserved neighbours, write guard")

        fixture = ROOT / "tools/rico3/tests/fixtures/plsql_redo"
        options = {"action": "recover_plsql_from_redo", "workdir": str(root),
                   "data_files": [str(fixture / "overwrite.arc")], "allow_disk_writes": True,
                   "redo": {"source_object_id": 377, "source_data_object_id": 377,
                            "container_id": 3, "object_ids": [76251]}}
        call("rico3", **options)
        output = root / "plsql-recovery"
        report = json.loads((output / "report.json").read_text())
        before = next(c for c in report["candidates"] if c["direction"] == "before")
        assert report["images"] == 22 and before["lines"] == 16
        assert (output / before["source_file"]).read_bytes() == (fixture / "original.source").read_bytes()
        snapshot = (output / "report.json").read_bytes()
        assert rpc("tools/call", {"name": "rico3", "arguments": options})["isError"]
        assert (output / "report.json").read_bytes() == snapshot
        native = root / "params.json"
        native.write_text(json.dumps({"action": "recover plsql from redo", "workdir": ".",
                                      "data_files": options["data_files"],
                                      "redo": dict(options["redo"], output_dir="native")}))
        assert rpc("tools/call", {"name": "rico3", "arguments": {"param_file": str(native)}})["isError"]
        call("rico3", param_file=str(native), allow_disk_writes=True)
        assert (root / "native" / before["source_file"]).read_bytes() == (fixture / "original.source").read_bytes()
        assert "42" in call("rico3", action="decode_value", value_hex="c1 2b")
        checked("RICO3 recovers 1071 source bytes exactly and preserves existing output; value decoder works")

        chunk = 1048576
        size = 2 * chunk + 20
        offsets = [chunk - 2, (size + 1) // 2 - 2, size - 4]
        blob = bytearray(b"x" * size)
        for offset in offsets:
            blob[offset:offset + 4] = b"0xFF"
        scan_file = root / "scan.bin"
        scan_file.write_bytes(blob)
        for parallel in (1, 2, 4):
            result = call("focs_file", file=str(scan_file), pattern="0xFF", parallel=parallel)
            assert sorted(map(int, re.findall(r"Offset: (\d+)", result))) == offsets, result
        scan_file.write_bytes(b"ABC")
        offsets_only = call("focs_file", file=str(scan_file), pattern="A", buffer=0)
        assert "Offset: 0" in offsets_only and "ABC" not in offsets_only
        assert re.findall(r"Offset: (\d+)", call("focs_file", file=str(scan_file), pattern="C", parallel=64)) == ["2"]
        assert not re.findall(r"Offset: (\d+)", call("focs_file", file=str(scan_file), pattern="00", pattern_type="hex"))
        checked("FOCS_FILE: chunk/worker boundary matches once, tiny file, EOF and no zero-padding hits")

        child_code = '''import ctypes, json, os, sys
lib = ctypes.CDLL(None, use_errno=True)
lib.shmat.restype = ctypes.c_void_p
lib.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
size = 2097152
shmid = lib.shmget(0, size, 0o600 | 0o1000)
assert shmid >= 0
address = lib.shmat(shmid, None, 0)
lib.shmctl(shmid, 0, None)
assert address != ctypes.c_void_p(-1).value
ctypes.memset(address, 0x78, size)
positions = [1048574, size - 4]
for offset in positions:
    ctypes.memmove(address + offset, b"0xFF", 4)
print(json.dumps({"pid": os.getpid(), "address": address, "size": size, "positions": positions}), flush=True)
sys.stdin.read()
'''
        child = subprocess.Popen([sys.executable, "-c", child_code], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, text=True)
        try:
            shared = json.loads(child.stdout.readline())
            result = call("focs_vm", pid=shared["pid"], pattern="0xFF", parallel=2,
                          memory_size=shared["size"], timeout_seconds=20)
            expected = [shared["address"] + p for p in shared["positions"]]
            assert sorted(map(int, re.findall(r"Offset: (\d+)", result))) == expected, result
        finally:
            child.communicate(timeout=10)
        checked("FOCS_VM reads only private SysV fixture: literal 0xFF, boundary match, mapping-end preview")
    print(json.dumps({"checks_passed": len(checks), "checks": checks}, indent=2))


if __name__ == "__main__":
    main()
