#!/usr/bin/env python3
"""Exercise all six ELF tools over HTTP on the Linux service host. No SQL or debugger."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.request import Request, urlopen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:6751/mcp")
    parser.add_argument("--other-file", help="Second ELF for comparison, defaults to the first")
    parser.add_argument("--debug-demo", help="Optional ELF compiled with -g containing example() in demo.c")
    args = parser.parse_args()

    def rpc(method, **params):
        payload = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
        with urlopen(Request(args.url, payload, {"Content-Type": "application/json"}), timeout=60) as response:
            result = json.load(response)
        assert "error" not in result, result
        return result["result"]

    def call(name, **kwargs):
        result = rpc("tools/call", name=name, arguments=kwargs)
        assert not result.get("isError"), result
        return json.loads(result["content"][0]["text"])

    server = rpc("initialize", protocolVersion="2025-11-25", capabilities={},
                 clientInfo={"name": "elf-smoke", "version": "1"})["serverInfo"]
    names = {t["name"] for t in rpc("tools/list")["tools"]}
    assert server["version"] == "0.4.0" and len(names) == 41
    assert {"elf_info", "elf_sections", "elf_symbols", "elf_hardening_report", "oracle_elf_compare",
            "oracle_errorstack_analyze"} <= names
    info = call("elf_info")
    path = Path(info["file"])

    def readelf(flags):
        return subprocess.check_output(["readelf", "-W", flags, str(path)], text=True,
                                       env=dict(os.environ, LC_ALL="C"), errors="replace")

    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    assert info["sha256"] == digest
    assert info["build_id"] == re.search(r"Build ID: (\w+)", readelf("-n"))[1]
    assert len(info["needed"]) == readelf("-d").count("(NEEDED)")
    print("PASS ELF identity vs sha256 and readelf", info["machine"], info["named_symbols"], "named symbols")
    page = call("elf_sections", limit=3)
    assert page["total"] == int(re.search(r"Number of section headers:\s+(\d+)", readelf("-h"))[1])
    assert call("elf_sections", offset=page["next_offset"])["offset"] == 3
    print("PASS section count and paging", page["total"])
    symbols = call("elf_symbols", regex="^kksLoadChild$", type="FUNC")
    assert symbols["total"] == 1 and symbols["items"][0]["size_bytes"] > 0
    assert call("elf_symbols", prefix="kks", limit=1)["next_offset"] == 1
    print("PASS filtered symbols and paging")
    report = call("elf_hardening_report", expected_sha256=digest)
    headers = readelf("-l")
    assert report["sha256_matches"]
    assert (report["relro"] in ("FULL", "PARTIAL")) == ("GNU_RELRO" in headers)
    assert (report["executable_stack"] != "UNKNOWN") == ("GNU_STACK" in headers)
    print("PASS static declarations vs readelf and trusted checksum")
    other = Path(args.other_file).resolve() if args.other_file else path
    comparison = call("oracle_elf_compare", other_file=str(other), limit=3)
    with other.open("rb") as stream:
        other_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    assert comparison["after"]["sha256"] == other_digest
    assert comparison["identical"] == (digest == other_digest)
    changes = comparison["function_changes"]
    assert changes["total"] == sum(changes["counts"].values())
    assert len(changes["items"]) == min(3, changes["total"])
    print("PASS ELF comparison", changes["total"], "changed function names or declared sizes")
    with tempfile.TemporaryDirectory() as work:
        trace = Path(work) / "sample.trc"
        trace.write_text("ORA-00600: synthetic\n----- Call Stack Trace -----\nkksLoadChild()+1 call other()+0")
        traces = [{"trace_file": str(trace)},
                  {"text": "ORA-00600: synthetic\n----- Short Stack Dump -----\nkksLoadChild()+2"}]
        result = call("oracle_errorstack_analyze", traces=traces)
        assert result["groups"][0]["inputs"] == [0, 1]
        assert all(t["frames"][0]["resolution"] == "matched" for t in result["incidents"])
        assert rpc("tools/call", name="elf_info", arguments={"file": str(trace)})["isError"]
    if args.debug_demo:
        demo = call("oracle_errorstack_analyze", file=args.debug_demo,
                    text="ORA-07445: synthetic [example()+0]")["incidents"][0]
        assert "demo.c:1" in demo["frames"][0].get("source", ""), demo
        print("PASS source line on a separate debug fixture")
    print("PASS stack grouping, function resolution and non-ELF rejection")


if __name__ == "__main__":
    main()
