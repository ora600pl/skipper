"""Read ELF metadata without loading the target or mapping a mutable file.

Keep only two content-addressed indexes for comparisons. For files with
line tables, retain symbol values privately for older versions of addr2line.
"""
from collections import Counter, OrderedDict, namedtuple
import hashlib
import os
import stat
import struct
import threading

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.oracle_files import regular_path

TYPES = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN"}
MACHINES = {3: "i386", 21: "ppc64", 40: "arm", 62: "x86_64", 183: "aarch64", 243: "riscv"}
SECTION_TYPES = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA",
                 5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL",
                 11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY", 16: "PREINIT_ARRAY",
                 17: "GROUP", 18: "SYMTAB_SHNDX", 0x6ffffff6: "GNU_HASH",
                 0x6ffffffd: "VERDEF", 0x6ffffffe: "VERNEED", 0x6fffffff: "VERSYM"}
SYMBOL_TYPES = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE",
                5: "COMMON", 6: "TLS", 10: "IFUNC"}
BINDINGS = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "GNU_UNIQUE"}
Symbol = namedtuple("Symbol", "name type size_bytes binding section")
Section = namedtuple("Section", "name_index type flags addr offset size link info align entsize")
Segment = namedtuple("Segment", "type flags offset addr paddr filesz memsz align")
Index = namedtuple("Index", "info sections symbols hardening line_symbols")


def binary_path(value):
    if value is None:
        value = os.getenv("ORACLE_BIN")
        if not value:
            home = os.getenv("ORACLE_HOME")
            if not home:
                raise ToolError("set ORACLE_HOME or ORACLE_BIN, or pass an absolute file path")
            value = os.path.join(home, "bin", "oracle")
    return regular_path(value)


def _require(condition, label):
    if not condition:
        raise ToolError("invalid or unsupported ELF: " + label)


def _string(table, start, limit=1024):
    _require(start < len(table), "string index out of bounds")
    end = table.find(b"\0", start, start + limit + 1)
    _require(end >= 0, "unterminated or oversized string")
    return table[start:end].decode("utf-8", "replace")


class Reader:
    def __init__(self, stream, size):
        self.stream, self.size = stream, size
        self.budget = 192 << 20
        ident = self.read(0, 16)
        _require(ident[:4] == b"\x7fELF", "bad magic")
        _require(ident[4] in (1, 2) and ident[5] in (1, 2) and ident[6] == 1, "identification")
        self.wide = ident[4] == 2
        self.order = "<" if ident[5] == 1 else ">"
        header = self.layout("HHIIIIIHHHHHH", "HHIQQQIHHHHHH")
        (kind, self.machine, version, _, poff, soff, flags, hsize, psize, pcount,
         ssize, scount, names) = header.unpack(self.read(16, header.size))
        _require(kind in TYPES and version == 1 and hsize == 16 + header.size, "header")
        self.info = dict(elf_type=TYPES[kind], elf_class=64 if self.wide else 32,
                         machine=MACHINES.get(self.machine, f"EM_{self.machine}"),
                         byte_order="little" if self.order == "<" else "big",
                         os_abi={0: "System V", 3: "GNU/Linux", 9: "FreeBSD"}.get(ident[7], str(ident[7])),
                         abi_version=ident[8], flags=flags, size_bytes=size)
        section = self.layout("IIIIIIIIII", "IIQQQQIIQQ")
        program = self.layout("IIIIIIII", "IIQQQQQQ")
        if soff and (scount == 0 or names == 0xffff or pcount == 0xffff):
            zero = Section(*section.unpack(self.read(soff, section.size)))
            scount = scount or zero.size
            names = zero.link if names == 0xffff else names
            pcount = zero.info if pcount == 0xffff else pcount
        _require(scount <= 65536 and pcount <= 4096, "header count")
        self.sh = [Section(*row) for row in self.table(section, soff, scount, ssize)]
        self.ph = []
        for row in self.table(program, poff, pcount, psize):
            if not self.wide:
                row = (row[0], row[6], *row[1:6], row[7])
            seg = Segment(*row)
            _require(seg.offset + seg.filesz <= size, "segment exceeds file")
            _require(seg.type != 1 or seg.filesz <= seg.memsz, "invalid LOAD size")
            self.ph.append(seg)
        for sec in self.sh:
            _require(sec.type in (0, 8) or sec.offset + sec.size <= size, "section exceeds file")
        strings = self.strings(names) if names else b"\0"
        self.names = [_string(strings, s.name_index, 256) for s in self.sh]
        self.line_symbols = {} if {".debug_line", ".zdebug_line"}.intersection(self.names) else None

    def read(self, offset, size):
        self.budget -= size
        _require(self.budget >= 0 and size <= 64 << 20, "metadata limit exceeded")
        _require(offset + size <= self.size, "truncated input")
        self.stream.seek(offset)
        data = self.stream.read(size)
        _require(len(data) == size, "short read")
        return data

    def layout(self, small, large):
        return struct.Struct(self.order + (large if self.wide else small))

    def table(self, layout, offset, count, stride):
        if not count:
            return ()
        _require(offset > 0 and stride == layout.size, "table offset or entry size")
        return layout.iter_unpack(self.read(offset, count * stride))

    def strings(self, index):
        _require(index < len(self.sh) and self.sh[index].type == 3, "missing string table")
        sec = self.sh[index]
        return self.read(sec.offset, sec.size)

    def sections(self):
        for name, sec in zip(self.names, self.sh):
            flags = "".join(c for bit, c in ((1, "W"), (2, "A"), (4, "X"), (16, "M"),
                                              (32, "S"), (0x400, "T")) if sec.flags & bit)
            size = 0 if sec.type == 0 else sec.size
            yield dict(name=name, type=SECTION_TYPES.get(sec.type, hex(sec.type)),
                       flags=flags, flags_raw=sec.flags, alignment=sec.align, size_bytes=size,
                       file_bytes=0 if sec.type == 8 else size, allocated_bytes=size if sec.flags & 2 else 0)

    def symbols(self):
        # The full table normally includes the dynamic exports. Never count both.
        table = next((s for kind in (2, 11) for s in self.sh if s.type == kind), None)
        if table is None:
            return None, []
        layout = self.layout("IIIBBH", "IBBHQQ")
        _require(table.size % layout.size == 0 and table.size // layout.size <= 1_000_000,
                 "symbol table size")
        strings = self.strings(table.link)
        symbols = []
        name_budget = 48 << 20
        for row in self.table(layout, table.offset, table.size // layout.size, table.entsize):
            if self.wide:
                idx, info, _, shndx, value, size = row
            else:
                idx, value, size, info, _, shndx = row
            if not idx:
                continue
            name = _string(strings, idx)
            name_budget -= len(name)
            _require(name_budget >= 0 and "\n" not in name, "symbol names")
            if not shndx:
                section = "UND"
            elif shndx < len(self.names):
                section = self.names[shndx]
            else:
                section = {0xfff1: "ABS", 0xfff2: "COMMON"}.get(shndx, str(shndx))
            symbols.append(Symbol(name, SYMBOL_TYPES.get(info & 15, "OTHER"), size,
                                  BINDINGS.get(info >> 4, "OTHER"), section))
            if self.line_symbols is not None and shndx and info & 15 in (2, 10):
                self.line_symbols[name] = value
        symbols.sort()
        return SECTION_TYPES[table.type], symbols

    def notes(self):
        build_id, properties = None, set()
        notes = [(s.offset, s.filesz) for s in self.ph if s.type == 4]
        if not notes:
            notes = [(s.offset, s.size) for s in self.sh if s.type == 7]
        for offset, size in notes:
            _require(size <= 4 << 20, "oversized note")
            data = self.read(offset, size)
            pos = 0
            while pos + 12 <= size:
                n, d, kind = struct.unpack_from(self.order + "III", data, pos)
                pos += 12
                owner = data[pos:pos+n]
                pos += (n + 3) & ~3
                _require(pos + d <= size, "note length")
                desc = data[pos:pos+d]
                pos += (d + 3) & ~3
                if owner != b"GNU\0":
                    continue
                if kind == 3 and 0 < d <= 128:
                    build_id = desc.hex()
                if kind == 5:
                    align = 8 if self.wide else 4
                    cursor = 0
                    while cursor + 8 <= d:
                        tag, length = struct.unpack_from(self.order + "II", desc, cursor)
                        cursor += 8
                        _require(cursor + length <= d, "GNU property size")
                        if length == 4:
                            bits = struct.unpack_from(self.order + "I", desc, cursor)[0]
                            labels = {(62, 0xc0000002): ("IBT", "SHSTK"),
                                      (183, 0xc0000000): ("BTI", "PAC")}.get((self.machine, tag), ())
                            properties.update(v for i, v in enumerate(labels) if bits & 1 << i)
                        cursor += (length + align - 1) & -align
        return build_id, sorted(properties)

    def dynamic(self):
        seg = next((s for s in self.ph if s.type == 2), None)
        if not seg:
            return {}, {}
        layout = self.layout("iI", "qQ")
        _require(seg.filesz <= 1 << 20 and seg.filesz % layout.size == 0, "dynamic table size")
        tags, names = {}, {}
        refs = []
        for tag, value in layout.iter_unpack(self.read(seg.offset, seg.filesz)):
            if not tag:
                break
            tags[tag] = value
            if tag in (1, 15, 29):
                refs.append((tag, value))
        if refs:
            _require(5 in tags and 10 in tags and len(refs) <= 512, "dynamic string references")
            start, size = tags[5], tags[10]
            load = next((s for s in self.ph if s.type == 1 and
                         s.addr <= start and start + size <= s.addr + s.filesz), None)
            _require(load is not None, "unmapped dynamic string table")
            strings = self.read(load.offset + start - load.addr, size)
            for tag, index in refs:
                names.setdefault(tag, []).append(_string(strings, index, 4096))
        return tags, names

    def index(self, digest):
        info = self.info
        tags, names = self.dynamic()
        build_id, properties = self.notes()
        source, symbols = self.symbols()
        sections = list(self.sections())
        interp = next((s for s in self.ph if s.type == 3), None)
        if interp:
            _require(interp.filesz <= 4096, "interpreter size")
        comments = next((s for s, n in zip(self.sh, self.names) if n == ".comment" and s.type == 1), None)
        comment = self.read(comments.offset, min(comments.size, 4096)) if comments else b""
        info.update(sha256=digest, build_id=build_id,
                    interpreter=_string(self.read(interp.offset, interp.filesz), 0, 4096) if interp else None,
                    compiler_comments=[s.decode("utf-8", "replace") for s in comment.split(b"\0") if s][:16],
                    needed=names.get(1, []), section_count=len(self.sh), segment_count=len(self.ph),
                    symbol_table=source, named_symbols=len(symbols),
                    symbol_counts=dict(Counter(s.type for s in symbols)),
                    debug_sections=[n for n in self.names if n in (".debug_line", ".debug_info",
                                    ".zdebug_line", ".zdebug_info", ".gnu_debuglink")])
        stack = next((s for s in self.ph if s.type == 0x6474e551), None)
        loads = [s for s in self.ph if s.type == 1]
        flags1 = tags.get(0x6ffffffb, 0)
        now = 24 in tags or bool(tags.get(30, 0) & 8 or flags1 & 1)
        relro = any(s.type == 0x6474e552 and s.memsz for s in self.ph)
        canary = fortify = False
        for symbol in symbols:
            if symbol.section == "UND":
                name = symbol.name.partition("@")[0]
                canary |= name in ("__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_local")
                fortify |= name.startswith("__") and name.endswith("_chk") and not name.startswith("__stack")
        protection = dict(
            pie=("NO" if info["elf_type"] == "ET_EXEC" else
                 "YES" if info["elf_type"] == "ET_DYN" and (flags1 & 0x08000000 or interp) else "UNKNOWN"),
            executable_stack=("YES" if stack.flags & 1 else "NO") if stack else "UNKNOWN",
            relro=("FULL" if now else "PARTIAL") if relro else ("NONE" if tags else "UNKNOWN"),
            bind_now=("YES" if now else "NO") if tags else "UNKNOWN",
            writable_executable_load_count=sum(s.flags & 3 == 3 for s in loads) if loads else None,
            stack_protector="IMPORT_OBSERVED" if canary else "UNKNOWN",
            fortify_source="IMPORT_OBSERVED" if fortify else "UNKNOWN",
            gnu_properties=properties, rpath=names.get(15, []), runpath=names.get(29, []))
        return Index(info, sections, symbols, protection, self.line_symbols)


# A same-size edit can share both timestamps on a coarse filesystem. Hash the
# open file every time, then reuse the expensive symbol index by content.
_indexes = OrderedDict()
_lock = threading.Lock()


def _identity(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def load(path):
    with _lock, path.open("rb") as stream:
        st = os.fstat(stream.fileno())
        _require(stat.S_ISREG(st.st_mode) and 16 <= st.st_size <= 2 << 30, "expected regular ELF up to 2 GiB")
        key = _identity(st)
        reader = Reader(stream, st.st_size)
        stream.seek(0)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        index = _indexes.get(digest)
        if index is None:
            index = reader.index(digest)
        if key != _identity(os.fstat(stream.fileno())) or key != _identity(path.stat()):
            raise ToolError("file changed while reading ELF, retry")
        _indexes[digest] = index
        _indexes.move_to_end(digest)
        if len(_indexes) > 2:
            _indexes.popitem(last=False)
        return index
