"""Oracle 19 little-endian record headers, paged by physical source position.

Geometry follows the 19.32 VLD/LWN lab, not a durability certificate or a full
redo format validator. Unknown extensions fail explicitly instead of guessing.
"""
import json
import mmap

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.oracle_files import file_position, integer, regular_path
from skipper_mcp.tools.oracle_redo import _detect_block_size, _read_logical, _u16, _u32, _u64, RedoFormatError


def decode_header(raw):
    if len(raw) < 24:
        raise RedoFormatError("short record header")
    vld = raw[4]
    base = 68 if vld & 4 else 24
    if len(raw) < base:
        raise RedoFormatError("short LWN header")
    extensions = []
    position = base
    for unused in range(raw[14]):
        if position + 16 > len(raw):
            raise RedoFormatError("short header extension")
        if raw[position] != 1:
            raise RedoFormatError("unsupported header extension type {0}".format(raw[position]))
        extensions.append({"type": 1, "length": 16, "offset": position,
                           "hex": raw[position:position+16].hex()})
        position += 16
    # kscn packed encoding for high SCNs is format-specific. Expose components
    # without claiming a simple 64-bit concatenation for nonzero high words.
    scn = _u32(raw, 8) | (_u16(raw, 6) << 32)
    result = {"length": _u32(raw), "vld": vld, "vld_hex": "0x{0:02x}".format(vld),
              "base_header_bytes": base, "header_bytes": position,
              "vector_offset": position, "subscn": _u16(raw, 12), "con_uid": _u32(raw, 16),
              "scn": scn if _u16(raw, 20) == 0 else None,
              "scn_components": {"base": _u32(raw, 8), "wrap": _u16(raw, 6), "high": _u16(raw, 20)},
              "extensions": extensions, "header_hex": raw[:position].hex(), "lwn": None}
    if vld & 4:
        flags = raw[36]
        result["lwn"] = {"strand": _u16(raw, 24), "num_strands": _u16(raw, 26),
                         "strand_len_blocks": _u32(raw, 28), "lwn_len_blocks": _u32(raw, 32),
                         "flags": flags, "is_lwn_start": bool(flags & 2),
                         "scn_raw": _u64(raw, 40), "technical_scn_raw": _u64(raw, 48),
                         "next_scn_raw": _u64(raw, 56) if flags & 8 else None,
                         "oracle_time_raw": _u32(raw, 64)}
    return result


def headers(arguments):
    path = regular_path(arguments.get("file"))
    count = integer(arguments, "count", 100, 1, 1000)
    maximum = integer(arguments, "max_scan_bytes", 64 * 1024 * 1024, 512, 256 * 1024 * 1024)
    initial, requested_rba = file_position(arguments)
    warnings = []
    results = []
    try:
        with path.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
            size = _detect_block_size(data)
            if requested_rba and requested_rba[2] != size:
                raise ToolError("block_size does not match redo file geometry")
            if "offset" in arguments or requested_rba:
                block, offset = divmod(initial, size)
                if block < 2 or not (offset == 0 or 16 <= offset < size):
                    raise ToolError("offset must point to a record or block boundary at or after redo block 2")
            else:
                block, offset = 2, 0
            start = block * size
            while (block+1)*size <= len(data) and len(results) < count and block*size-start < maximum:
                base = block * size
                if data[base:base+2] != b"\x01\x22":
                    block, offset = block+1, 0
                    continue
                sequence = _u32(data, base+8)
                if requested_rba and sequence != requested_rba[0]:
                    raise ToolError("RBA sequence does not match redo block")
                if offset == 0:
                    offset = _u16(data, base+12) & 0x7fff
                if offset < 16 or offset+4 > size:
                    block, offset = block+1, 0
                    continue
                length = _u32(data, base+offset)
                if length == 0:
                    block, offset = block+1, 0
                    continue
                if length < 24 or length % 4 or length > 16 * 1024 * 1024:
                    raise RedoFormatError("invalid record length at offset {0}".format(base+offset))
                raw, end_block, end_offset = _read_logical(data, size, block, offset, length)
                record = decode_header(raw)
                record.update({"sequence": sequence, "block": block, "offset": offset,
                               "file_offset": base+offset,
                               "rba": "{0:x}.{1:x}.{2:x}".format(sequence, block, offset)})
                results.append(record)
                block, offset = end_block, end_offset
                if offset == size:
                    block, offset = block+1, 0
            eof = (block+1)*size > len(data)
            # Cursor must point to a valid block payload, even between records.
            next_offset = None if eof else block*size + offset
    except (OSError, ValueError, RedoFormatError) as exc:
        raise ToolError("redo header read failed: {0}".format(exc))
    return json.dumps({"file": str(path), "format": "Oracle 19 little-endian 24/68-byte headers",
                       "block_size": size, "records": results, "next_offset": next_offset,
                       "eof": eof, "warnings": warnings,
                       "limitations": ["No checksum validation or online-write durability guarantee.",
                           "High-SCN packed encoding is returned as components.",
                           "LWN metadata describes a write batch, not a transaction boundary."]})


def register(registry):
    registry.register("oracle_redo_headers", "Read paged Oracle 19 little-endian record headers, VLD, "
                      "extensions and LWN metadata. Start at hexadecimal RBA or physical record offset; "
                      "logical header reads skip continuation-block headers. ASM sources must first be exported.",
                      {"type": "object", "properties": {"file": {"type": "string"},
                          "rba": {"type": "string"}, "offset": {"type": "integer", "minimum": 0},
                          "block_size": {"type": "integer", "enum": [512, 1024, 4096]},
                          "count": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100},
                          "max_scan_bytes": {"type": "integer", "minimum": 512, "maximum": 268435456,
                                             "default": 67108864}},
                       "required": ["file"], "additionalProperties": False}, headers)
