#!/usr/bin/env python3
"""Report ELF code-address candidates and writable zero-fill ranges.

Usage: python3 elf_address_report.py /path/to/oracle [--json]

The scanner is read-only and uses only Python's standard library. It recognizes
exact instruction byte sequences, not arbitrary equivalent gadgets. An address
in this report is a candidate: the tool does not verify control-flow context,
allocator layout, or whether a writable range is unused at runtime.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct
import sys


class ElfError(ValueError):
    pass


ET_NAMES = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN"}
MACHINE_NAMES = {3: "i386", 62: "x86_64", 183: "aarch64"}
PT_LOAD = 1
PT_INTERP = 3
PF_X = 1
PF_W = 2
SHT_NOBITS = 8
SHF_WRITE = 1
SHF_ALLOC = 2

# Exact byte sequences. These are deliberately narrow: other valid instruction
# encodings and gadgets with extra instructions are not reported.
X86_64_PATTERNS = {
    "POP_RDI": bytes.fromhex("5f c3"),
    "POP_RSI": bytes.fromhex("5e c3"),
    "POP_RDX": bytes.fromhex("5a c3"),
    "POP_RCX": bytes.fromhex("59 c3"),
    "POP_RAX": bytes.fromhex("58 c3"),
    "MOV_QWORD_PTR_RDI_RCX": bytes.fromhex("48 89 0f c3"),
    "SYSCALL": bytes.fromhex("0f 05"),
    "PIVOT": bytes.fromhex("50 5c c3"),
    "STACK_SKIP": bytes.fromhex("48 81 c4 80 00 00 00 5d c3"),
}
AARCH64_PATTERNS = {
    "RET_X30": bytes.fromhex("c0 03 5f d6"),
    "SVC_0": bytes.fromhex("01 00 00 d4"),
}


def _unpack(fmt: str, data: mmap.mmap, offset: int, label: str) -> tuple:
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        raise ElfError(f"{label} extends beyond the file")
    return struct.unpack_from(fmt, data, offset)


def _table_bounds(offset: int, count: int, stride: int, size: int, label: str) -> None:
    if count < 0 or stride < 0 or offset < 0 or offset + count * stride > size:
        raise ElfError(f"{label} extends beyond the file")


def _read_elf(data: mmap.mmap) -> dict:
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ElfError("not an ELF file")
    elf_class, elf_data = data[4], data[5]
    if elf_class not in (1, 2):
        raise ElfError(f"unsupported ELF class: {elf_class}")
    if elf_data not in (1, 2):
        raise ElfError(f"unsupported ELF byte order: {elf_data}")
    endian = "<" if elf_data == 1 else ">"
    is_64 = elf_class == 2
    hdr_fmt = endian + ("HHIQQQIHHHHHH" if is_64 else "HHIIIIIHHHHHH")
    header = _unpack(hdr_fmt, data, 16, "ELF header")
    (
        e_type, e_machine, _version, _entry, e_phoff, e_shoff, _flags,
        _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx,
    ) = header
    if e_phnum == 0xFFFF or e_shnum == 0 and e_shoff or e_shstrndx == 0xFFFF:
        raise ElfError("extended ELF header counts are not supported")

    ph_fmt = endian + ("IIQQQQQQ" if is_64 else "IIIIIIII")
    sh_fmt = endian + ("IIQQQQIIQQ" if is_64 else "IIIIIIIIII")
    if e_phnum and e_phentsize < struct.calcsize(ph_fmt):
        raise ElfError("invalid program-header entry size")
    if e_shnum and e_shentsize < struct.calcsize(sh_fmt):
        raise ElfError("invalid section-header entry size")
    _table_bounds(e_phoff, e_phnum, e_phentsize, len(data), "program-header table")
    _table_bounds(e_shoff, e_shnum, e_shentsize, len(data), "section-header table")

    segments = []
    for i in range(e_phnum):
        values = _unpack(ph_fmt, data, e_phoff + i * e_phentsize, "program header")
        if is_64:
            p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = values
        else:
            p_type, p_offset, p_vaddr, _, p_filesz, p_memsz, p_flags, _ = values
        if p_type == PT_LOAD and p_offset + p_filesz > len(data):
            raise ElfError(f"LOAD segment {i} extends beyond the file")
        segments.append({
            "type": p_type, "flags": p_flags, "offset": p_offset,
            "vaddr": p_vaddr, "filesz": p_filesz, "memsz": p_memsz,
        })

    sections = []
    for i in range(e_shnum):
        values = _unpack(sh_fmt, data, e_shoff + i * e_shentsize, "section header")
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = values[:6]
        if sh_type != SHT_NOBITS and sh_offset + sh_size > len(data):
            raise ElfError(f"section {i} extends beyond the file")
        sections.append({
            "name_offset": sh_name, "type": sh_type, "flags": sh_flags,
            "addr": sh_addr, "offset": sh_offset, "size": sh_size,
        })

    if 0 < e_shstrndx < len(sections):
        names = sections[e_shstrndx]
        if names["type"] != SHT_NOBITS:
            names_start = names["offset"]
            names_end = names_start + names["size"]
            for section in sections:
                start = names_start + section["name_offset"]
                if start >= names_end:
                    section["name"] = ""
                    continue
                end = data.find(b"\x00", start, names_end)
                section["name"] = data[start:end if end >= 0 else names_end].decode(
                    "utf-8", errors="replace"
                )
    for section in sections:
        section.setdefault("name", "")

    return {
        "elf_class": 64 if is_64 else 32,
        "byte_order": "little" if elf_data == 1 else "big",
        "type": ET_NAMES.get(e_type, f"ET_{e_type}"),
        "machine": MACHINE_NAMES.get(e_machine, f"EM_{e_machine}"),
        "interpreter": any(s["type"] == PT_INTERP for s in segments),
        "segments": segments,
        "sections": sections,
    }


def _scan_patterns(data: mmap.mmap, segments: list[dict], patterns: dict) -> dict:
    result = {}
    executable = [s for s in segments if s["type"] == PT_LOAD and s["flags"] & PF_X]
    for label, pattern in patterns.items():
        addresses = set()
        for segment in executable:
            start = segment["offset"]
            end = start + segment["filesz"]
            position = data.find(pattern, start, end)
            while position >= 0:
                address = segment["vaddr"] + position - start
                if len(pattern) == 4 and label in AARCH64_PATTERNS and address % 4:
                    position = data.find(pattern, position + 1, end)
                    continue
                addresses.add(address)
                position = data.find(pattern, position + 1, end)
        result[label] = sorted(addresses)
    return result


def inspect_binary(path: Path) -> dict:
    with path.open("rb") as stream:
        if path.stat().st_size == 0:
            raise ElfError("empty file")
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            elf = _read_elf(data)
            if elf["machine"] == "x86_64" and elf["elf_class"] == 64 and elf["byte_order"] == "little":
                patterns = X86_64_PATTERNS
            elif elf["machine"] == "aarch64" and elf["elf_class"] == 64 and elf["byte_order"] == "little":
                patterns = AARCH64_PATTERNS
            else:
                patterns = {}
            candidates = _scan_patterns(data, elf["segments"], patterns)
            digest = hashlib.sha256(data).hexdigest()

    zero_fill = [
        {"name": s["name"], "start": s["addr"], "end": s["addr"] + s["size"], "size": s["size"]}
        for s in elf["sections"]
        if s["type"] == SHT_NOBITS and s["flags"] & SHF_WRITE and s["flags"] & SHF_ALLOC
        and s["size"] > 0
    ]
    if not zero_fill:
        zero_fill = [
            {
                "name": "PT_LOAD zero-fill tail", "start": s["vaddr"] + s["filesz"],
                "end": s["vaddr"] + s["memsz"], "size": s["memsz"] - s["filesz"],
            }
            for s in elf["segments"]
            if s["type"] == PT_LOAD and s["flags"] & PF_W and s["memsz"] > s["filesz"]
        ]
    return {
        "path": str(path.resolve()), "sha256": digest,
        "elf_class": elf["elf_class"], "byte_order": elf["byte_order"],
        "elf_type": elf["type"], "machine": elf["machine"],
        "interpreter": elf["interpreter"],
        "address_note": (
            "ELF virtual addresses; add the runtime load bias for ET_DYN"
            if elf["type"] == "ET_DYN" else "ELF virtual addresses"
        ),
        "writable_zero_fill": zero_fill,
        "instruction_candidates": candidates,
        "not_inferred": [
            "whether any .bss range is unused at runtime",
            "request-object addresses and allocator layout",
            "CRED_LEN and other version-specific request-layout constants",
            "whether any candidate is usable in a control-flow chain",
        ],
    }


def _display(report: dict, max_candidates: int) -> None:
    print(f"File: {report['path']}")
    print(f"SHA-256: {report['sha256']}")
    print(
        f"ELF: {report['elf_class']}-bit {report['byte_order']}, "
        f"{report['machine']}, {report['elf_type']}"
    )
    print(f"Addresses: {report['address_note']}")
    print("Writable zero-fill ranges:")
    if report["writable_zero_fill"]:
        for region in report["writable_zero_fill"]:
            print(f"  {region['name'] or '(unnamed)'}: 0x{region['start']:x}-0x{region['end']:x} ({region['size']} bytes)")
    else:
        print("  none found")
    print("Statically verified exact byte patterns in executable segments (ascending address, not ranked):")
    if report["instruction_candidates"]:
        for label, addresses in report["instruction_candidates"].items():
            shown = ", ".join(f"0x{address:x}" for address in addresses[:max_candidates])
            omitted = len(addresses) - min(len(addresses), max_candidates)
            suffix = f" (+{omitted} more)" if omitted else ""
            print(f"  {label}: {shown or 'none'}{suffix}")
    else:
        print("  no pattern set for this architecture")
    if any(region["name"] == ".tbss" for region in report["writable_zero_fill"]):
        print(".tbss is thread-local storage, not a general .bss scratch area.")
    print("Static check: each listed address contains the full named byte sequence in an executable LOAD segment.")
    print("Runtime register/stack state, safe scratch space, and exploitability are not inferred.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("binary", type=Path, help="path to an ELF binary")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument("--max-candidates", type=int, default=5, help="addresses shown per pattern (default: 5)")
    args = parser.parse_args(argv)
    if args.max_candidates < 1:
        parser.error("--max-candidates must be positive")
    try:
        report = inspect_binary(args.binary)
    except (OSError, ElfError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _display(report, args.max_candidates)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

