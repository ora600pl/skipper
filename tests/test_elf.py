"""Portable, non-executable ELF fixtures and MCP regression cases."""
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from skipper_mcp.server import McpServer
from skipper_mcp.tools import _elf


def example(*, machine=183, functions=(("kksAlpha", 120), ("kksBeta", 40)),
            dynamic=False, debug=False, imports=True):
    # Synthetic ELF64 with a dynamic table, two GNU notes and named functions.
    buf = bytearray(64 + 5 * 56)
    entries = [bytes(64)]
    names = bytearray(b"\0")
    strings = bytearray(b"\0")

    def add(table, value):
        idx = len(table)
        table.extend(value.encode() + b"\0")
        return idx

    def section(name, kind, data, flags=0, link=0, stride=0):
        pos = len(buf)
        entries.append(struct.pack("<IIQQQQIIQQ", add(names, name), kind, flags, 0,
                                   pos, len(data), link, 0, 1, stride))
        if kind != 8:
            buf.extend(data)
        return pos, len(data)

    section(".text", 1, bytes(160), 6)
    section(".bss", 8, bytes(128), 3)
    symbols = bytearray(24)
    for name, size in functions:
        symbols.extend(struct.pack("<IBBHQQ", add(strings, name), 18, 0, 1, 0, size))
    if imports:
        for name in ("__stack_chk_fail@GLIBC_2.4", "__memcpy_chk"):
            symbols.extend(struct.pack("<IBBHQQ", add(strings, name), 18, 0, 0, 0, 0))
    section(".dynsym" if dynamic else ".symtab", 11 if dynamic else 2, symbols, link=4, stride=24)
    dep = add(strings, "libdemo.so")
    path = add(strings, "$ORIGIN/lib:/opt/demo")
    strtab = section(".strtab", 3, strings)
    tags = [(5, strtab[0]), (10, strtab[1]), (1, dep), (29, path), (0x6ffffffb, 0x08000001), (0, 0)]
    dyn = section(".dynamic", 6, b"".join(struct.pack("<QQ", *tag) for tag in tags), link=4, stride=16)
    note = struct.pack("<III4s4s", 4, 4, 3, b"GNU", b"test")
    note += struct.pack("<III4sIIII", 4, 16, 5, b"GNU", 0xc0000000 if machine == 183 else 0xc0000002, 4, 3, 0)
    notes = section(".note.gnu.build-id", 7, note)
    section(".comment", 1, b"\0demo compiler\0")
    if debug:
        section(".debug_line", 1, b"test")
    section(".shstrtab", 3, names)
    offset = len(buf)
    buf.extend(b"".join(entries))
    struct.pack_into("<16sHHIQQQIHHHHHH", buf, 0, b"\x7fELF\x02\x01\x01", 3, machine,
                     1, 0, 64, offset, 0, 64, 56, 5, 64, len(entries), len(entries)-1)
    for i, (kind, flags, region) in enumerate(((1, 5, (0, len(buf))), (2, 4, dyn), (4, 4, notes),
                                                (0x6474e551, 6, (0, 0)), (0x6474e552, 4, dyn))):
        pos, size = region
        struct.pack_into("<IIQQQQQQ", buf, 64 + i*56, kind, flags, pos, pos, pos, size, size, 1)
    return bytes(buf)


class ElfTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        (home / "bin").mkdir()
        self.path = home / "bin/oracle"
        self.path.write_bytes(example())
        self.other = home / "second"
        self.other.write_bytes(example(machine=62, functions=(("kksAlpha", 132), ("kcbDemo", 28))))
        env = patch.dict(os.environ, {"ORACLE_HOME": str(home), "ORACLE_BIN": ""})
        env.start()
        self.addCleanup(env.stop)
        self.server = McpServer(None)

    def call(self, tool, fail=False, **args):
        reply = self.server.dispatch({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                      "params": {"name": tool, "arguments": args}})["result"]
        text = reply["content"][0]["text"]
        self.assertEqual(reply["isError"], fail, text)
        return text if fail else json.loads(text)

    def test_identity_default_and_override(self):
        info = self.call("elf_info")
        self.assertEqual(info["machine"], "aarch64")
        self.assertEqual(info["compiler_comments"], ["demo compiler"])
        self.assertEqual(info["needed"], ["libdemo.so"])
        self.assertEqual(info["sha256"], hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.assertEqual(info["build_id"], b"test".hex())
        with patch.dict(os.environ, ORACLE_BIN=str(self.other)):
            self.assertEqual(self.call("elf_info")["machine"], "x86_64")
            self.assertEqual(self.call("elf_info", file=str(self.path))["machine"], "aarch64")

    @patch.object(_elf, "_identity", return_value=(1, 1, 1, 1, 1))
    def test_cache_update_and_identical_copy(self, _same_stat):
        original = _elf.load(self.path)
        self.other.write_bytes(self.path.read_bytes())
        self.assertIs(_elf.load(self.other), original)
        self.path.write_bytes(example(machine=62))
        self.assertNotEqual(_elf.load(self.path).info["sha256"], original.info["sha256"])

    def test_sections_and_paging(self):
        first = self.call("elf_sections", limit=2)
        self.assertEqual(first["items"][1]["flags"], "AX")
        second = self.call("elf_sections", offset=first["next_offset"])
        self.assertEqual(second["items"][0]["name"], ".bss")
        self.assertEqual(second["items"][0]["file_bytes"], 0)
        self.assertEqual(second["items"][0]["allocated_bytes"], 128)
        self.assertIsNone(second["next_offset"])

    def test_symbol_filters_and_dynsym_fallback(self):
        self.path.write_bytes(example(dynamic=True))
        first = self.call("elf_symbols", prefix="kks", type="FUNC", min_size=40, limit=1)
        self.assertEqual((first["total"], first["symbol_table"]), (2, "DYNSYM"))
        self.assertEqual(first["items"][0]["name"], "kksAlpha")
        self.assertEqual(self.call("elf_symbols", regex="^kks(A|B)", max_size=100)["items"][0]["name"], "kksBeta")
        self.assertEqual(self.call("elf_symbols", name="kksBeta", min_size=41)["total"], 0)
        self.call("elf_symbols", regex="[", fail=True)

    def test_hardening_and_baselines(self):
        report = self.call("elf_hardening_report", expected_sha256="0"*64, approved_paths=["/opt/demo"])
        self.assertFalse(report["sha256_matches"])
        self.assertFalse(report["search_paths_match"])
        self.assertEqual(report["pie"], "YES")
        self.assertEqual(report["executable_stack"], "NO")
        self.assertEqual(report["writable_executable_load_count"], 0)
        self.assertEqual(report["relro"], "FULL")
        self.assertEqual(report["gnu_properties"], ["BTI", "PAC"])
        self.assertEqual(report["stack_protector"], "IMPORT_OBSERVED")
        self.assertEqual(report["fortify_source"], "IMPORT_OBSERVED")
        report = self.call("elf_hardening_report", file=str(self.other), approved_paths=["$ORIGIN/lib", "/opt/demo"])
        self.assertTrue(report["search_paths_match"])
        self.assertEqual(report["gnu_properties"], ["IBT", "SHSTK"])
        self.path.write_bytes(example(imports=False))
        self.assertEqual(self.call("elf_hardening_report")["stack_protector"], "UNKNOWN")

    def test_compare_pagination_and_scope(self):
        report = self.call("oracle_elf_compare", other_file=str(self.other), limit=1)
        self.assertFalse(report["same_architecture"])
        changes = report["function_changes"]
        self.assertEqual(changes["counts"], dict(added=1, changed=1, removed=1))
        self.assertEqual(changes["next_offset"], 1)
        scoped = self.call("oracle_elf_compare", other_file=str(self.other), prefix="kks")
        self.assertEqual(scoped["function_changes"]["total"], 2)
        self.assertEqual(scoped["function_changes"]["before"], {"functions": 2, "declared_bytes": 160})
        self.assertEqual(scoped["function_changes"]["after"], {"functions": 1, "declared_bytes": 132})
        same = self.call("oracle_elf_compare", other_file=str(self.path))
        self.assertTrue(same["identical"])
        self.assertEqual(same["function_changes"]["total"], 0)

    def test_patch_context_binds_evidence_to_the_right_file(self):
        context = dict(sha256=hashlib.sha256(self.path.read_bytes()).hexdigest(),
                       inventory_patch_ids=[11, 12], sqlpatch=[
                           dict(patch_id=11, action="APPLY", status="SUCCESS"),
                           dict(patch_id=13, action="ROLLBACK", status="WITH ERRORS")])
        report = self.call("oracle_elf_compare", other_file=str(self.other), before_patches=context)
        rows = report["before_patches"]
        self.assertEqual(rows[0]["latest_sql_status"], "SUCCESS")
        self.assertIsNone(rows[1]["latest_sql_status"])
        self.assertFalse(rows[2]["in_inventory"])
        self.assertEqual(rows[2]["latest_sql_action"], "ROLLBACK")
        self.call("oracle_elf_compare", other_file=str(self.other), after_patches=context, fail=True)
        context["sqlpatch"] *= 2
        self.call("oracle_elf_compare", other_file=str(self.other), before_patches=context, fail=True)
        context["inventory_patch_ids"] = [True]
        self.call("oracle_elf_compare", other_file=str(self.other), before_patches=context, fail=True)

    def test_duplicate_function_names_do_not_resolve_arbitrarily(self):
        self.path.write_bytes(example(functions=(("demo", 12), ("demo", 16))))
        text = ("----- Call Stack Trace -----\ncalling          call     entry\n"
                "location         type     point\n---------------- -------- ---------------\n"
                "demo()+0         call     other()+1\n----- End -----")
        with patch.dict(os.environ, clear=True):
            incident = self.call("oracle_errorstack_analyze",
                                 traces=[dict(text=text, file=str(self.path))])["incidents"][0]
        self.assertEqual(len(incident["frames"]), 1)
        self.assertEqual(incident["frames"][0]["resolution"], "ambiguous")

    def test_elf_table_validation(self):
        for offset, fmt, value in ((54, "H", 1), (58, "H", 1), (62, "H", 90), (72, "Q", 2**64-1)):
            data = bytearray(example())
            struct.pack_into("<"+fmt, data, offset, value)
            self.path.write_bytes(data)
            self.call("elf_info", fail=True)

    def test_sectionless_big_endian_32(self):
        self.path.write_bytes(struct.pack(">16sHHIIIIIHHHHHH", b"\x7fELF\x01\x02\x01", 2, 3,
                                          1, 0, 0, 0, 0, 52, 0, 0, 0, 0, 0))
        info = self.call("elf_info")
        self.assertEqual((info["elf_class"], info["byte_order"]), (32, "big"))
        self.assertIsNone(info["symbol_table"])
        self.assertIsNone(self.call("oracle_elf_compare", other_file=str(self.other))["function_changes"])
        self.assertEqual(self.call("elf_hardening_report")["executable_stack"], "UNKNOWN")

    def test_rejects_bad_inputs(self):
        for args in ({"file": "."}, {"file": str(self.path.parent)}, {"offset": True}, {"limit": 201},
                     {"type": "UNEXPECTED"}, {"min_size": 5, "max_size": 3}, {"unknown": "option"}):
            self.call("elf_symbols", fail=True, **args)
        self.call("oracle_elf_compare", fail=True)
        self.call("elf_hardening_report", expected_sha256="test", fail=True)
        for data in (b"", b"not ELF"*16, example()[:70], example()[:-1]):
            self.path.write_bytes(data)
            self.call("elf_info", fail=True)
        with patch.dict(os.environ, clear=True):
            self.call("elf_info", fail=True)

    def test_stacks_group_across_builds_without_echoing_sql(self):
        trace = "ORA-00600: internal error\n----- Call Stack Trace -----\nkksAlpha()+12 call kksBeta()+1\nkksBeta()+0xa\n----- Current SQL -----\nselect secret_value"
        trace_path = self.path.parent / "sample.trc"
        trace_path.write_text(trace)
        report = self.call("oracle_errorstack_analyze", traces=[
            {"trace_file": str(trace_path)}, {"file": str(self.other),
             "text": "ORA-00600\n----- Short Stack Dump -----\nkksAlpha()+24<-kksBeta()+10"}])
        self.assertNotIn("secret_value", json.dumps(report))
        self.assertEqual(report["groups"][0]["inputs"], [0, 1])
        a, b = report["incidents"]
        self.assertEqual(a["frames"][1]["offset_bytes"], 10)
        self.assertEqual(a["frames"][1]["resolution"], "matched")
        self.assertEqual(b["frames"][1]["resolution"], "unknown")
        self.assertNotEqual(a["sha256"], b["sha256"])

    def test_exception_fallback_and_no_stack(self):
        first, second = self.call("oracle_errorstack_analyze", traces=[
            {"text": "ORA-07445: exception encountered [kksBeta()+51] [SIGSEGV]"},
            {"text": "ORA-00600: no stack\nSELECT foo+1 FROM t"}])["incidents"]
        self.assertEqual(first["frames"][0]["resolution"], "outside_symbol_size")
        self.assertEqual(first["frame_source"], "exception")
        self.assertEqual(second["frames"], [])
        self.assertIsNone(second["signature"])

    def test_trace_validation_and_frame_limit(self):
        for args in ({}, {"text": "a", "trace_file": "b"}, {"text": "a", "trace_offset": 1},
                     {"traces": []}, {"traces": [None]}, {"traces": [{}]*9}, {"text": "a", "traces": [{}]}):
            self.call("oracle_errorstack_analyze", fail=True, **args)
        incident = self.call("oracle_errorstack_analyze",
                             text="Call Stack Trace\n" + "kksAlpha()+1\n"*130)["incidents"][0]
        self.assertTrue(incident["frames_truncated"])
        self.assertEqual(len(incident["frames"]), 128)

    def test_line_resolution_checks_symbol(self):
        self.path.write_bytes(example(debug=True))
        with patch("skipper_mcp.tools.oracle_errorstack.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = "kksAlpha\ndemo.c:11\nunrelated\nother.c:22\n"
            incident = self.call("oracle_errorstack_analyze",
                                 text="Call Stack Trace\nkksAlpha()+1\nkksBeta()+2")["incidents"][0]
            self.assertEqual(incident["frames"][0]["source"], "demo.c:11")
            self.assertNotIn("source", incident["frames"][1])
