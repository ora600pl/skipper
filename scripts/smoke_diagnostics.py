#!/usr/bin/env python3
"""Read-only lab smoke through real HTTP MCP, private GDB, ASM and trace.

Run as the Oracle service user with its Oracle environment. --candidate starts
an isolated listener from this checkout. No schema objects or application rows
are changed; the optional LogMiner check can generate Oracle's normal audit redo.
"""
import argparse
import base64
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.request import Request, urlopen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:6751/mcp")
    parser.add_argument("--candidate", action="store_true")
    parser.add_argument("--container", default="RICK1")
    parser.add_argument("--archive")
    parser.add_argument("--asm-source")
    parser.add_argument("--watch-address")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    candidate = None
    session = None
    external = None
    exported = None
    sequence = 0
    checks = []
    def call(name, **arguments):
        nonlocal sequence
        sequence += 1
        payload = {"jsonrpc": "2.0", "id": sequence, "method": "tools/call",
                   "params": {"name": name, "arguments": arguments}}
        request = Request(args.url, json.dumps(payload).encode(), {"Content-Type": "application/json"})
        response = json.load(urlopen(request, timeout=90))
        if "error" in response or response["result"].get("isError"):
            raise RuntimeError(name + ": " + json.dumps(response))
        text = response["result"]["content"][0]["text"]
        try:
            return json.loads(text)
        except ValueError:
            return text
    def checked(label):
        checks.append(label)
        print("PASS " + label, flush=True)
    try:
        if args.candidate:
            args.url = "http://127.0.0.1:6752/mcp"
            candidate = subprocess.Popen([sys.executable, str(root/"bin/skipper-mcp"),
                                          "--bind", "127.0.0.1", "--port", "6752"],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for unused in range(50):
                try:
                    urlopen("http://127.0.0.1:6752/health", timeout=1).close()
                    break
                except OSError:
                    time.sleep(.1)
        selected = call("oracle_select", query="select sys_context('USERENV','CON_NAME') name from dual",
                        container=args.container)
        assert args.container in selected, selected
        executed = call("oracle_sysdba_execute", statement="begin dbms_output.put_line(sys_context('USERENV','CON_NAME')); end;",
                        container=args.container)
        assert args.container in executed, executed
        checked("SELECT and SYSDBA use requested PDB")
        traces = call("oracle_trace_list", limit=2)
        assert traces["files"], traces
        page = call("oracle_file_read", file=traces["files"][0]["file"], length=128)
        assert len(base64.b64decode(page["data"])) == page["bytes_read"]
        checked("trace discovery and bounded download")
        archive = args.archive
        if args.asm_source:
            exported = call("oracle_asm_export", source=args.asm_source)["file"]
            archive = exported
            assert call("oracle_file_read", file=archive, length=64)["bytes_read"] == 64
            checked("ASM export and read")
        if archive:
            first = call("oracle_redo_headers", file=archive, count=2)
            assert len(first["records"]) == 2, first
            following = call("oracle_redo_headers", file=archive, offset=first["next_offset"], count=1)
            assert following["records"][0]["file_offset"] >= first["next_offset"]
            assert call("oracle_file_read", file=archive, rba=first["records"][0]["rba"], length=24)["bytes_read"] == 24
            checked("redo header pages and RBA bytes")
        session = call("oracle_debug_start_session", container=args.container)["debug_session_id"]
        call("oracle_debug_execute", debug_session_id=session,
             statements=["begin dbms_output.put_line('PLSQL_SLASH_OK'); end;\n/",
                         "select sys_context('USERENV','CON_NAME') from dual"])
        output = call("oracle_debug_output", debug_session_id=session)["output"]
        assert "PLSQL_SLASH_OK" in output and args.container in output, output
        checked("persistent PL/SQL script and PDB identity")
        attached = call("oracle_debug_attach", debug_session_id=session, breakpoint="kksParseCursor+0")
        stop = call("oracle_debug_trigger", debug_session_id=session, sql="select 261001 from dual", timeout_seconds=10)
        assert not stop["running"] and "kksParseCursor" in stop["gdb_stop"], stop
        checked("GDB trigger reaches exact parser entry")
        assembly = call("oracle_debug_disassemble", debug_session_id=session,
                        function="kcrfw_redo_write", max_output_bytes=128)
        assert "fully drained" in assembly["disassembly"], assembly
        evaluation = call("oracle_debug_evaluate", debug_session_id=session, expression="$pc", format="hex")
        assert "print/x $pc" in evaluation["command"] and "kcrfw_redo_write" not in evaluation["value"], evaluation
        checked("long GDB output drained, next evaluation synchronized")
        call("oracle_debug_breakpoint", debug_session_id=session, action="disable", number=1)
        finished = call("oracle_debug_control", debug_session_id=session, action="finish", timeout_seconds=10)
        assert not finished["running"], finished
        call("oracle_debug_control", debug_session_id=session, action="continue", timeout_seconds=1)
        output = call("oracle_debug_output", debug_session_id=session)["output"]
        assert "261001" in output, output
        interrupted = call("oracle_debug_control", debug_session_id=session, action="interrupt", timeout_seconds=10)
        assert not interrupted["running"], interrupted
        checked("finish, continue without SQL, SQL completion and interrupt")
        call("oracle_debug_breakpoint", debug_session_id=session, action="delete", number=1)
        if args.watch_address and archive:
            watch = call("oracle_debug_watchpoint", debug_session_id=session, address=args.watch_address, size=8, mode="read",
                         on_hit={"backtrace": 8, "registers": True,
                                 "memory": [{"address": args.watch_address, "count": 1, "unit": "giant"}],
                                 "auto_continue": True, "max_hits": 2})
            statement = ("begin dbms_logmnr.add_logfile(logfilename=>'" + archive + "', options=>dbms_logmnr.new); "
                         "dbms_logmnr.start_logmnr(options=>dbms_logmnr.dict_from_online_catalog); "
                         "dbms_logmnr.end_logmnr; dbms_output.put_line('MINER_DONE'); end;\n/")
            # LogMiner initialization is performed in CDB$ROOT, in the same
            # private session. No schema/table is created by this smoke test.
            call("oracle_debug_execute", debug_session_id=session,
                 statements=["alter session set container=CDB$ROOT", statement])
            call("oracle_debug_control", debug_session_id=session, action="continue", timeout_seconds=1)
            assert "MINER_DONE" in call("oracle_debug_output", debug_session_id=session)["output"]
            stopped = call("oracle_debug_control", debug_session_id=session, action="interrupt", timeout_seconds=10)
            assert not stopped["running"], stopped
            counter = call("oracle_debug_evaluate", debug_session_id=session, expression=watch["counter"])["value"]
            match = re.search(r"=\s*(\d+)", counter)
            assert match and int(match.group(1)) == 2, counter
            assert "kcrf_commit_force_int" in stopped["gdb_stop"], stopped
            log = call("oracle_file_read", file=attached["gdb_log_file"], length=128)
            assert log["bytes_read"] > 0
            checked("hardware rwatch with counter, stack, registers, memory, auto-continue and downloadable GDB log")
            for mode in ("write", "access"):
                installed = call("oracle_debug_watchpoint", debug_session_id=session,
                                 address=args.watch_address, size=4, mode=mode)
                call("oracle_debug_breakpoint", debug_session_id=session, action="delete", number=installed["number"])
            checked("hardware write and access watchpoint creation")
        call("oracle_debug_close", debug_session_id=session)
        session = None
        started = call("oracle_debug_start_session", container=args.container)
        session = started["debug_session_id"]
        external = call("oracle_debug_attach", spid=started["spid"])["debug_session_id"]
        instrument = call("oracle_debug_breakpoint", debug_session_id=external, action="add",
                          location="kksParseCursor+0", on_hit={"backtrace": 6, "registers": True,
                          "memory": [{"address": "$sp", "count": 2, "unit": "giant"}],
                          "auto_continue": True, "max_hits": 1})
        call("oracle_debug_execute", debug_session_id=session, sql="select 261002 from dual")
        call("oracle_debug_control", debug_session_id=external, action="continue", timeout_seconds=1)
        assert "261002" in call("oracle_debug_output", debug_session_id=session)["output"]
        interrupted = call("oracle_debug_control", debug_session_id=external, action="interrupt", timeout_seconds=10)
        assert "kksParseCursor" in interrupted["gdb_stop"], interrupted
        counter = call("oracle_debug_evaluate", debug_session_id=external, expression=instrument["counter"])["value"]
        assert re.search(r"=\s*1\b", counter), counter
        listing = call("oracle_debug_breakpoint", debug_session_id=external)["output"]
        assert re.search(r"breakpoint\s+keep\s+n", listing), listing
        checked("SPID attach, breakpoint actions, hit counter and automatic disable after max_hits")
        print(json.dumps({"checks_passed": len(checks), "checks": checks}, indent=2))
    finally:
        if external:
            call("oracle_debug_close", debug_session_id=external)
        if session:
            call("oracle_debug_close", debug_session_id=session)
        if exported:
            Path(exported).unlink(missing_ok=True)
            Path(exported).parent.rmdir()
        if candidate:
            candidate.terminate()
            candidate.wait(timeout=10)


if __name__ == "__main__":
    main()
