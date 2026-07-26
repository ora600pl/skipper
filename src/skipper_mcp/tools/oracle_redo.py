"""Read-only Oracle redo change-vector discovery for the Skipper MCP server.

The framing and row-piece decoders are a focused Python port of the validated
oracle-Logminer Go implementation. This module deliberately stops at structured
before/after images and does not implement continuous mining or SQL assembly.
"""

import json
import mmap
import os
import struct
from dataclasses import dataclass

from skipper_mcp.registry import ToolError


_BLOCK_HEADER_SIZE = 16
_RECORD_HEADER_SIZE = 24
_CHANGE_HEADER_SIZE = 32
_SUPPORTED_ROW_OPS = {2: "INSERT", 3: "DELETE", 5: "UPDATE", 11: "INSERT"}
_LAYER_10 = {
    1: "INDEX INIT",
    2: "INSERT LEAF ROW",
    3: "PURGE LEAF ROW",
    4: "DELETE LEAF ROW",
    5: "RESTORE LEAF ROW",
    6: "LOCK BLOCK",
    7: "CLEAR BLOCK OPCODE",
    8: "INIT NEW LEAF BLOCK",
    9: "APPLY XAT TO ITL",
    10: "SET KEY COMPRESSION",
    11: "SET PREVIOUS LEAF POINTER",
    12: "SET NEXT LEAF POINTER",
    13: "MAKE LEAF BLOCK EMPTY",
    15: "INSERT BRANCH ROW",
    16: "PURGE BRANCH ROW",
    18: "UPDATE KEYDATA",
    22: "INDEX UNDO LEAF KEY",
    31: "CREATE/LOAD INDEX ROOT BLOCK",
}
_LAYER_11 = {
    1: "ROW OP",
    2: "INSERT ROW PIECE",
    3: "DELETE ROW PIECE",
    4: "LOCK ROW PIECE",
    5: "UPDATE ROW PIECE",
    6: "OVERWRITE ROW PIECE",
    8: "CHANGE FORWARDING ADDRESS",
    11: "QUICK MULTI-ROW INSERT",
    12: "QUICK MULTI-ROW DELETE",
    16: "LOGICAL ROW OP",
    17: "BLOCK FORMAT/ARRAY",
}


class RedoFormatError(Exception):
    pass


@dataclass(frozen=True)
class RBA:
    sequence: int
    block: int
    offset: int

    def text(self):
        return "{0:08x}.{1:08x}.{2:04x}".format(
            self.sequence, self.block, self.offset
        )


@dataclass
class Change:
    major: int
    minor: int
    class_number: int
    afn: int
    object_id: int
    dba: int
    scn: int
    sequence: int
    change_type: int
    container: int
    flags: int
    elements: list
    record_rba: RBA


@dataclass
class Record:
    rba: RBA
    length: int
    valid: int
    scn: int
    sub_scn: int
    container: int
    changes: list
    parse_error: str = ""


@dataclass
class Value:
    raw: bytes = b""
    is_null: bool = False


@dataclass
class Undo:
    object_id: int
    data_object_id: int
    xid: str
    kdo_op: int
    values: dict
    supplemental: dict


def _u16(data, offset=0):
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data, offset=0):
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data, offset=0):
    return struct.unpack_from("<Q", data, offset)[0]


def _align4(value):
    return (value + 3) & ~3


def _all_zero(data):
    return not any(data)


def _detect_block_size(data):
    if len(data) < 512 * 3:
        raise RedoFormatError("file is too short to be an Oracle redo log")
    for size in (512, 1024, 4096):
        if (
            len(data) >= size * 3
            and data[size] == 1
            and data[size + 1] == 0x22
            and data[size * 2] == 1
            and data[size * 2 + 1] == 0x22
        ):
            return size
    raise RedoFormatError("unsupported or corrupt Oracle redo block size")


def _read_logical(data, block_size, block, offset, length):
    parts = []
    remaining = length
    while remaining:
        absolute = block * block_size + offset
        if absolute >= len(data):
            raise RedoFormatError("record extends past end of file")
        count = min(block_size - offset, remaining)
        parts.append(bytes(data[absolute:absolute + count]))
        offset += count
        remaining -= count
        if not remaining:
            return b"".join(parts), block, offset
        block += 1
        offset = _BLOCK_HEADER_SIZE
        if (block + 1) * block_size > len(data) or data[block * block_size] != 1:
            raise RedoFormatError("missing continuation block")
    return b"", block, offset


def _parse_change_candidate(raw, rba):
    if len(raw) < _CHANGE_HEADER_SIZE + 4:
        return None
    major, minor = raw[0], raw[1]
    if major == 0 or major > 35 or minor > 128:
        return None
    directory_bytes = _u16(raw, _CHANGE_HEADER_SIZE)
    if (
        directory_bytes < 2
        or directory_bytes & 1
        or directory_bytes > 4096
        or _CHANGE_HEADER_SIZE + directory_bytes > len(raw)
    ):
        return None
    count = directory_bytes // 2 - 1
    if count < 0 or count > 1024:
        return None

    position = _align4(_CHANGE_HEADER_SIZE + directory_bytes)
    elements = []
    for index in range(count):
        length = _u16(raw, _CHANGE_HEADER_SIZE + 2 + index * 2)
        if position + length > len(raw):
            return None
        elements.append(bytes(raw[position:position + length]))
        position = _align4(position + length)

    object_id = (_u16(raw, 6) << 16) | _u16(raw, 22)
    return Change(
        major=major,
        minor=minor,
        class_number=_u16(raw, 2),
        afn=_u16(raw, 4),
        object_id=object_id,
        dba=_u32(raw, 8),
        scn=_u64(raw, 12),
        sequence=raw[20],
        change_type=raw[21],
        container=_u32(raw, 24),
        flags=_u32(raw, 28),
        elements=elements,
        record_rba=rba,
    ), position


def _changes_to_end(raw, start, rba):
    memo = {}

    def walk(position):
        if position == len(raw):
            return []
        if position in memo:
            return memo[position]
        candidate = _parse_change_candidate(raw[position:], rba)
        if candidate is None:
            memo[position] = None
            return None
        change, size = candidate
        rest = walk(position + size)
        if rest is None:
            memo[position] = None
            return None
        result = [change] + rest
        memo[position] = result
        return result

    return walk(start)


def _parse_record(raw, block, offset, sequence):
    if len(raw) < _RECORD_HEADER_SIZE:
        raise RedoFormatError("short redo record")
    rba = RBA(sequence, block, offset)
    record = Record(
        rba=rba,
        length=_u32(raw, 0),
        valid=raw[4],
        scn=_u32(raw, 8),
        sub_scn=_u16(raw, 12),
        container=_u32(raw, 16),
        changes=[],
    )
    for start in range(_RECORD_HEADER_SIZE, len(raw) - _CHANGE_HEADER_SIZE + 1, 4):
        changes = _changes_to_end(raw, start, rba)
        if changes:
            record.changes = changes
            return record
    record.parse_error = "cannot locate a complete change-vector sequence"
    return record


def _iter_records(data):
    block_size = _detect_block_size(data)
    block = 2
    while (block + 1) * block_size <= len(data):
        base = block * block_size
        if data[base] != 1:
            block += 1
            continue
        first = _u16(data, base + 12) & 0x7FFF
        if first < _BLOCK_HEADER_SIZE or first >= block_size:
            block += 1
            continue
        offset = first
        while offset + 4 <= block_size:
            if _all_zero(data[base + offset:base + min(offset + 8, block_size)]):
                break
            length = _u32(data, base + offset)
            if (
                length < _RECORD_HEADER_SIZE
                or length & 3
                or length > 64 * 1024 * 1024
            ):
                break
            try:
                header, unused_block, unused_offset = _read_logical(
                    data, block_size, block, offset, _RECORD_HEADER_SIZE
                )
            except RedoFormatError:
                break
            if header[4] == 0 or header[4] & ~0x07:
                break
            try:
                raw, end_block, end_offset = _read_logical(
                    data, block_size, block, offset, length
                )
            except RedoFormatError:
                break
            sequence = _u32(data, base + 8)
            yield _parse_record(raw, block, offset, sequence)
            if end_block != block:
                block = end_block
                base = block * block_size
            offset = max(end_offset, _BLOCK_HEADER_SIZE)
            if offset >= block_size:
                break
        block += 1


def _uint16s(raw):
    return [_u16(raw, index) for index in range(0, len(raw) - 1, 2)]


def _element_value(raw):
    return Value(raw=bytes(raw), is_null=len(raw) == 0)


def _parse_supplemental(elements, header_index):
    output = {}
    if (
        header_index + 2 >= len(elements)
        or len(elements[header_index]) != 20
    ):
        return output
    columns = _uint16s(elements[header_index + 1])
    lengths = _uint16s(elements[header_index + 2])
    value_index = header_index + 3
    for index, column in enumerate(columns):
        if index >= len(lengths) or value_index >= len(elements):
            break
        if lengths[index] == 0xFFFF:
            value = Value(is_null=True)
        else:
            value = Value(raw=bytes(elements[value_index]))
        value_index += 1
        output[int(column) - 1] = value
    return output


def _parse_undo(change):
    elements = change.elements
    if len(elements) < 4 or len(elements[0]) < 16 or len(elements[1]) < 8:
        raise RedoFormatError("short OP:5.1")
    object_id = _u32(elements[1], 0)
    data_object_id = _u32(elements[1], 4)
    kdo_index = -1
    for index in range(2, len(elements)):
        element = elements[index]
        if len(element) >= 19 and element[10] & 0x1F in (2, 3, 5, 12):
            kdo_index = index
            break
    if kdo_index < 0:
        raise RedoFormatError("OP:5.1 KDO element not found")

    kdo_op = elements[kdo_index][10] & 0x1F
    values = {}
    supplemental = {}
    if kdo_op == 2:
        count = elements[kdo_index][18]
        for column in range(count):
            value_index = kdo_index + 1 + column
            if value_index >= len(elements):
                break
            values[column] = _element_value(elements[value_index])
        supplemental = _parse_supplemental(elements, kdo_index + 1 + count)
    elif kdo_op == 5:
        kdo = elements[kdo_index]
        if len(kdo) < 24 or kdo_index + 1 >= len(elements):
            raise RedoFormatError("short update undo KDO")
        columns = _uint16s(elements[kdo_index + 1])
        for index, column in enumerate(columns):
            value_index = kdo_index + 2 + index
            if value_index >= len(elements):
                break
            values[int(column)] = _element_value(elements[value_index])
        supplemental = _parse_supplemental(
            elements, kdo_index + 2 + len(columns)
        )
    else:
        supplemental = _parse_supplemental(elements, kdo_index + 1)

    return Undo(
        object_id=object_id,
        data_object_id=data_object_id,
        xid=elements[0][8:16].hex().upper(),
        kdo_op=kdo_op,
        values=values,
        supplemental=supplemental,
    )


def _parse_insert(change, table_columns):
    if len(change.elements) < 2 or len(change.elements[1]) < 19:
        raise RedoFormatError("short OP:11.2")
    count = change.elements[1][18]
    values = {}
    for column in range(count):
        index = 2 + column
        if index >= len(change.elements):
            raise RedoFormatError(
                "insert row has {0} values, expected {1}".format(
                    len(change.elements) - 2, count
                )
            )
        values[column] = _element_value(change.elements[index])
    if table_columns is not None:
        for column in range(count, table_columns):
            values[column] = Value(is_null=True)
    return values


def _parse_heap_row(row, table_columns):
    if len(row) < 3:
        raise RedoFormatError("heap row is shorter than three bytes")
    count = row[2]
    if table_columns is not None and count > table_columns:
        raise RedoFormatError(
            "stored column count {0} exceeds dictionary count {1}".format(
                count, table_columns
            )
        )
    values = {}
    offset = 3
    for column in range(count):
        if offset >= len(row):
            raise RedoFormatError("column {0} length is missing".format(column + 1))
        length_byte = row[offset]
        offset += 1
        if length_byte == 0xFF:
            values[column] = Value(is_null=True)
            continue
        length = length_byte
        if length_byte == 0xFE:
            if offset + 2 > len(row):
                raise RedoFormatError(
                    "column {0} extended length is truncated".format(column + 1)
                )
            length = _u16(row, offset)
            offset += 2
        if offset + length > len(row):
            raise RedoFormatError(
                "column {0} value exceeds row piece".format(column + 1)
            )
        values[column] = _element_value(row[offset:offset + length])
        offset += length
    if table_columns is not None:
        for column in range(count, table_columns):
            values[column] = Value(is_null=True)
    if offset != len(row):
        raise RedoFormatError(
            "{0} bytes remain after the heap row".format(len(row) - offset)
        )
    return values


def _parse_quick_multi_insert(change, table_columns):
    if len(change.elements) < 4 or len(change.elements[1]) < 20:
        raise RedoFormatError("short OP:11.11")
    row_count = _u16(change.elements[1], 18)
    if row_count == 0:
        raise RedoFormatError("OP:11.11 contains no rows")
    row_lengths = change.elements[2]
    if len(row_lengths) < row_count * 2:
        raise RedoFormatError("OP:11.11 row-length array is truncated")
    row_data = change.elements[3]
    rows = []
    offset = 0
    for row_index in range(row_count):
        length = _u16(row_lengths, row_index * 2)
        if length < 3 or offset + length > len(row_data):
            raise RedoFormatError(
                "OP:11.11 row {0} has invalid length {1}".format(row_index, length)
            )
        rows.append(_parse_heap_row(
            row_data[offset:offset + length], table_columns
        ))
        offset += length
    if offset != len(row_data):
        raise RedoFormatError(
            "OP:11.11 row data has {0} trailing bytes".format(
                len(row_data) - offset
            )
        )
    return rows


def _parse_update(change):
    if len(change.elements) < 3 or len(change.elements[1]) < 24:
        raise RedoFormatError("short OP:11.5")
    columns = _uint16s(change.elements[2])
    if len(change.elements) < 3 + len(columns):
        raise RedoFormatError("update value array is truncated")
    return {
        int(column): _element_value(change.elements[3 + index])
        for index, column in enumerate(columns)
    }


def _decode_number(raw):
    if not raw:
        raise ValueError("empty Oracle NUMBER")
    if raw == b"\x80":
        return "0"
    negative = raw[0] < 0x80
    digits = []
    if negative:
        exponent = 62 - raw[0]
        for byte in raw[1:]:
            if byte == 102:
                break
            digit = 101 - byte
            if digit < 0 or digit > 99:
                raise ValueError("invalid negative Oracle NUMBER digit")
            digits.append(digit)
    else:
        exponent = raw[0] - 193
        for byte in raw[1:]:
            digit = byte - 1
            if digit < 0 or digit > 99:
                raise ValueError("invalid positive Oracle NUMBER digit")
            digits.append(digit)
    if not digits:
        raise ValueError("Oracle NUMBER has no base-100 digits")

    integer_groups = exponent + 1
    integer = []
    fraction = []
    if integer_groups <= 0:
        integer.append("0")
        fraction.extend("00" for unused in range(-integer_groups))
    else:
        for index in range(integer_groups):
            digit = digits[index] if index < len(digits) else 0
            integer.append(str(digit) if index == 0 else "{0:02d}".format(digit))
    for index in range(max(integer_groups, 0), len(digits)):
        fraction.append("{0:02d}".format(digits[index]))
    integer_text = "".join(integer).lstrip("0") or "0"
    fraction_text = "".join(fraction).rstrip("0")
    result = integer_text + ("." + fraction_text if fraction_text else "")
    return "-" + result if negative and result != "0" else result


def _decode_date(raw, timestamp=False):
    minimum = 7
    if len(raw) < minimum:
        raise ValueError("short Oracle date value")
    year = (raw[0] - 100) * 100 + raw[1] - 100
    month, day = raw[2], raw[3]
    hour, minute, second = raw[4] - 1, raw[5] - 1, raw[6] - 1
    if not (
        1 <= month <= 12
        and 1 <= day <= 31
        and 0 <= hour <= 23
        and 0 <= minute <= 59
        and 0 <= second <= 59
    ):
        raise ValueError("invalid Oracle date components")
    value = "{0:04d}-{1:02d}-{2:02d} {3:02d}:{4:02d}:{5:02d}".format(
        year, month, day, hour, minute, second
    )
    if timestamp and len(raw) >= 11:
        fraction = struct.unpack_from(">I", raw, 7)[0]
        if fraction:
            value += "." + "{0:09d}".format(fraction).rstrip("0")
    return value


def _decode_typed(raw, data_type):
    kind = (data_type or "").upper()
    if kind in ("NUMBER", "FLOAT") or kind.startswith("BINARY_"):
        return "NUMBER", _decode_number(raw)
    if kind == "DATE":
        return "DATE", _decode_date(raw)
    if kind.startswith("TIMESTAMP"):
        return "TIMESTAMP", _decode_date(raw, timestamp=True)
    if kind in ("RAW", "LONG RAW", "BLOB"):
        return kind, raw.hex()
    return kind or "TEXT", raw.decode("utf-8")


def _decode_inferred(raw):
    candidates = []
    try:
        candidates.append({"type": "NUMBER", "value": _decode_number(raw)})
    except ValueError:
        pass
    if len(raw) in (7, 11):
        try:
            candidates.append({
                "type": "DATE" if len(raw) == 7 else "TIMESTAMP",
                "value": _decode_date(raw, timestamp=len(raw) == 11),
            })
        except ValueError:
            pass
    try:
        text = raw.decode("utf-8")
        if text.isprintable():
            candidates.append({"type": "TEXT", "value": text})
    except UnicodeDecodeError:
        pass
    if len(candidates) == 1:
        return candidates[0]
    if candidates:
        return {"type": "AMBIGUOUS", "candidates": candidates}
    return {"type": "RAW", "value": raw.hex()}


def _parse_target(value):
    if not isinstance(value, str):
        raise ToolError("object must have OBJECT_ID:DATA_OBJECT_ID form")
    parts = value.split(":")
    if len(parts) != 2:
        raise ToolError("object must have OBJECT_ID:DATA_OBJECT_ID form")
    try:
        object_id, data_object_id = (int(part, 10) for part in parts)
    except ValueError:
        raise ToolError("object must contain decimal OBJECT_ID:DATA_OBJECT_ID values")
    if not (0 <= object_id <= 0xFFFFFFFF and 0 <= data_object_id <= 0xFFFFFFFF):
        raise ToolError("OBJECT_ID and DATA_OBJECT_ID must be 32-bit unsigned integers")
    return object_id, data_object_id


def _load_dictionary(path, target):
    if path is None:
        return None
    if not isinstance(path, str) or not path.strip():
        raise ToolError("dictionary_path must be a non-empty path")
    path = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(path):
        raise ToolError("dictionary_path is not a regular file: {0}".format(path))
    try:
        with open(path, "r", encoding="utf-8") as source:
            document = json.load(source)
    except (OSError, ValueError) as exc:
        raise ToolError("cannot load redo dictionary: {0}".format(exc))
    for candidate in document.get("objects", []):
        if (
            candidate.get("object_id") == target[0]
            and candidate.get("data_object_id") == target[1]
        ):
            columns = sorted(candidate.get("columns", []), key=lambda item: item["id"])
            indexes = {}
            for physical_index, column in enumerate(columns):
                indexes[physical_index] = {
                    "id": int(column["id"]),
                    "name": str(column["name"]),
                    "data_type": str(column["data_type"]),
                }
            return {
                "path": path,
                "owner": candidate.get("owner"),
                "name": candidate.get("name"),
                "columns": indexes,
            }
    raise ToolError(
        "dictionary does not contain object {0}:{1}".format(target[0], target[1])
    )


def _load_metadata(arguments, target):
    path = arguments.get("dictionary_path")
    inline = arguments.get("columns")
    if path is not None and inline is not None:
        raise ToolError("use either dictionary_path or columns, not both")
    if path is not None:
        return _load_dictionary(path, target)
    if inline is None:
        return None
    if not isinstance(inline, list) or not inline or len(inline) > 4096:
        raise ToolError("columns must contain between 1 and 4096 column definitions")
    normalized = []
    seen_ids = set()
    for column in inline:
        if not isinstance(column, dict):
            raise ToolError("every columns item must be an object")
        try:
            column_id = int(column["id"])
        except (KeyError, TypeError, ValueError):
            raise ToolError("every inline column requires a positive integer id")
        name = column.get("name")
        data_type = column.get("data_type")
        if (
            column_id < 1
            or column_id in seen_ids
            or not isinstance(name, str)
            or not name.strip()
            or not isinstance(data_type, str)
            or not data_type.strip()
        ):
            raise ToolError(
                "inline column ids must be unique and name/data_type must be non-empty"
            )
        seen_ids.add(column_id)
        normalized.append({
            "id": column_id,
            "name": name.strip(),
            "data_type": data_type.strip(),
        })
    normalized.sort(key=lambda item: item["id"])
    owner = arguments.get("owner")
    object_name = arguments.get("object_name")
    if owner is not None and not isinstance(owner, str):
        raise ToolError("owner must be a string")
    if object_name is not None and not isinstance(object_name, str):
        raise ToolError("object_name must be a string")
    return {
        "path": None,
        "owner": owner,
        "name": object_name,
        "columns": {
            physical_index: column
            for physical_index, column in enumerate(normalized)
        },
    }


def _column_metadata(index, dictionary):
    if dictionary is not None and index in dictionary["columns"]:
        return dictionary["columns"][index]
    return {"id": index + 1, "name": None, "data_type": None}


def _format_value(value, metadata, include_raw):
    if value is None:
        return {"known": False}
    if value.is_null:
        return {"known": True, "type": "NULL", "value": None}
    try:
        if metadata.get("data_type"):
            value_type, decoded = _decode_typed(value.raw, metadata["data_type"])
            result = {"known": True, "type": value_type, "value": decoded}
        else:
            result = {"known": True}
            result.update(_decode_inferred(value.raw))
    except (UnicodeDecodeError, ValueError) as exc:
        result = {
            "known": True,
            "type": "RAW",
            "value": value.raw.hex(),
            "decode_error": str(exc),
        }
    if include_raw:
        result["raw_hex"] = value.raw.hex()
    return result


def _column_value(index, value, dictionary, include_raw):
    metadata = _column_metadata(index, dictionary)
    result = {"column_id": metadata["id"]}
    if metadata.get("name"):
        result["column_name"] = metadata["name"]
    result["value"] = _format_value(value, metadata, include_raw)
    return result


def _column_change(index, before, after, dictionary, include_raw):
    metadata = _column_metadata(index, dictionary)
    result = {"column_id": metadata["id"]}
    if metadata.get("name"):
        result["column_name"] = metadata["name"]
    result["before"] = _format_value(before, metadata, include_raw)
    result["after"] = _format_value(after, metadata, include_raw)
    return result


def _opcode_name(major, minor):
    if major == 10 and minor in _LAYER_10:
        return _LAYER_10[minor]
    if major == 11 and minor in _LAYER_11:
        return _LAYER_11[minor]
    return "OP:{0}.{1}".format(major, minor)


def _boundary(record, change):
    if (
        change.major != 5
        or change.minor != 4
        or not change.elements
        or len(change.elements[0]) < 20
        or change.class_number < 17
        or (change.class_number - 15) & 1
    ):
        return None
    element = change.elements[0]
    slot = _u32(element, 0)
    if slot > 0xFFFF:
        return None
    sequence = _u32(element, 4)
    flags = _u32(element, 16)
    if flags & 0x6 == 0:
        return None
    undo_segment = (change.class_number - 15) // 2
    xid = struct.pack("<HHI", undo_segment, slot, sequence).hex().upper()
    return xid, {
        "status": "ROLLED_BACK" if flags & 0x4 else "COMMITTED",
        "commit_scn": None if flags & 0x4 else record.scn,
        "terminal_scn": record.scn,
        "terminal_rba": record.rba.text(),
    }


def _vector_description(path, record, change):
    return {
        "file": path,
        "rba": record.rba.text(),
        "scn": record.scn,
        "sub_scn": record.sub_scn,
        "opcode": "OP:{0}.{1}".format(change.major, change.minor),
        "name": _opcode_name(change.major, change.minor),
        "data_object_id": change.object_id,
        "container_id": change.container,
        "afn": change.afn,
        "dba": "{0:08x}".format(change.dba),
        "element_lengths": [len(element) for element in change.elements],
    }


def _event_base(path, record, change, undo, dictionary, boundaries):
    event = {
        "file": path,
        "rba": record.rba.text(),
        "scn": record.scn,
        "sub_scn": record.sub_scn,
        "xid": undo.xid,
        "operation": _SUPPORTED_ROW_OPS[change.minor],
        "opcode": "OP:{0}.{1}".format(change.major, change.minor),
        "opcode_name": _opcode_name(change.major, change.minor),
        "object_id": undo.object_id,
        "data_object_id": undo.data_object_id,
        "container_id": change.container,
        "afn": change.afn,
        "dba": "{0:08x}".format(change.dba),
        "transaction": boundaries.get(
            undo.xid,
            {"status": "INCOMPLETE", "commit_scn": None},
        ),
    }
    if dictionary is not None:
        event["owner"] = dictionary.get("owner")
        event["object_name"] = dictionary.get("name")
    return event


def _decode_events(path, record, change, undo, dictionary, table_columns,
                   include_raw, boundaries):
    event = _event_base(path, record, change, undo, dictionary, boundaries)
    if change.minor == 2:
        values = _parse_insert(change, table_columns)
        event["column_changes"] = [
            _column_change(index, None, value, dictionary, include_raw)
            for index, value in sorted(values.items())
        ]
        event["after_image"] = [
            _column_value(index, value, dictionary, include_raw)
            for index, value in sorted(values.items())
        ]
        return [event]
    if change.minor == 3:
        values = undo.values
        event["column_changes"] = [
            _column_change(index, value, None, dictionary, include_raw)
            for index, value in sorted(values.items())
        ]
        event["before_image"] = [
            _column_value(index, value, dictionary, include_raw)
            for index, value in sorted(values.items())
        ]
        event["row_locator"] = [
            _column_value(index, value, dictionary, include_raw)
            for index, value in sorted(undo.supplemental.items())
        ]
        return [event]
    if change.minor == 5:
        new_values = _parse_update(change)
        event["column_changes"] = [
            _column_change(
                index, undo.values.get(index), value, dictionary, include_raw
            )
            for index, value in sorted(new_values.items())
        ]
        event["row_locator"] = [
            _column_value(index, value, dictionary, include_raw)
            for index, value in sorted(undo.supplemental.items())
        ]
        return [event]
    rows = _parse_quick_multi_insert(change, table_columns)
    events = []
    for row_index, values in enumerate(rows):
        row_event = dict(event)
        row_event["row_index"] = row_index
        row_event["column_changes"] = [
            _column_change(index, None, value, dictionary, include_raw)
            for index, value in sorted(values.items())
        ]
        row_event["after_image"] = [
            _column_value(index, value, dictionary, include_raw)
            for index, value in sorted(values.items())
        ]
        events.append(row_event)
    return events


def _validated_files(value):
    if isinstance(value, str):
        files = [value]
    elif isinstance(value, list):
        files = value
    else:
        raise ToolError("files must be a path or an array of paths")
    if not files or len(files) > 100:
        raise ToolError("files must contain between 1 and 100 paths")
    output = []
    for value in files:
        if not isinstance(value, str) or not value.strip():
            raise ToolError("every redo file path must be a non-empty string")
        path = os.path.abspath(os.path.expanduser(value))
        if not os.path.isfile(path):
            raise ToolError("redo file is not a regular file: {0}".format(path))
        output.append(path)
    return output


def _integer(arguments, name, default, minimum, maximum):
    try:
        value = int(arguments.get(name, default))
    except (TypeError, ValueError):
        raise ToolError("{0} must be an integer".format(name))
    if value < minimum or value > maximum:
        raise ToolError("{0} must be between {1} and {2}".format(
            name, minimum, maximum
        ))
    return value


def _encode_bounded(report, max_output_bytes):
    report["output_truncated"] = False
    while True:
        text = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False)
        if len(text.encode("utf-8")) <= max_output_bytes:
            return text
        report["output_truncated"] = True
        if report["events"]:
            report["events"].pop()
            report["summary"]["events_returned"] = len(report["events"])
            continue
        if report.get("change_vectors"):
            report["change_vectors"].pop()
            report["summary"]["change_vectors_returned"] = len(
                report["change_vectors"]
            )
            continue
        raise ToolError(
            "max_output_bytes is too small for the redo analysis summary"
        )


def analyze(arguments):
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")
    files = _validated_files(arguments.get("files"))
    target = _parse_target(arguments.get("object"))
    dictionary = _load_metadata(arguments, target)
    include_raw = arguments.get("include_raw", False)
    include_vectors = arguments.get("include_change_vectors", True)
    if not isinstance(include_raw, bool) or not isinstance(include_vectors, bool):
        raise ToolError("include_raw and include_change_vectors must be booleans")

    max_events = _integer(arguments, "max_events", 1000, 1, 10000)
    max_output_bytes = _integer(
        arguments, "max_output_bytes", 4 * 1024 * 1024, 4096, 16 * 1024 * 1024
    )
    max_file_bytes = _integer(
        arguments, "max_file_bytes", 2 * 1024 * 1024 * 1024,
        1536, 16 * 1024 * 1024 * 1024,
    )
    start_scn = _integer(arguments, "start_scn", 0, 0, 0xFFFFFFFFFFFFFFFF)
    end_scn = _integer(
        arguments, "end_scn", 0xFFFFFFFFFFFFFFFF, 0, 0xFFFFFFFFFFFFFFFF
    )
    if start_scn > end_scn:
        raise ToolError("start_scn must not exceed end_scn")
    if dictionary is not None:
        if "column_count" in arguments:
            raise ToolError(
                "column_count cannot be combined with dictionary_path or columns"
            )
        table_columns = len(dictionary["columns"])
    elif "column_count" in arguments:
        table_columns = _integer(arguments, "column_count", None, 1, 4096)
    else:
        table_columns = None

    requested_operations = arguments.get("operations")
    if requested_operations is None:
        operations = {"INSERT", "DELETE", "UPDATE"}
    elif (
        isinstance(requested_operations, list)
        and requested_operations
        and all(item in ("INSERT", "DELETE", "UPDATE") for item in requested_operations)
    ):
        operations = set(requested_operations)
    else:
        raise ToolError("operations must contain INSERT, DELETE and/or UPDATE")

    retained = []
    boundaries = {}
    records_scanned = 0
    records_with_parse_errors = 0
    file_summaries = []
    warnings = []
    for path in files:
        size = os.path.getsize(path)
        if size < 1536:
            raise ToolError(
                "redo file is too short to contain Oracle redo blocks: {0}".format(path)
            )
        if size > max_file_bytes:
            raise ToolError(
                "redo file exceeds max_file_bytes ({0}): {1}".format(
                    max_file_bytes, path
                )
            )
        file_records = 0
        file_relevant = 0
        try:
            with open(path, "rb") as source:
                with mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
                    for record in _iter_records(data):
                        records_scanned += 1
                        file_records += 1
                        if record.parse_error:
                            records_with_parse_errors += 1
                            continue
                        relevant = False
                        for change in record.changes:
                            parsed_boundary = _boundary(record, change)
                            if parsed_boundary is not None:
                                xid, details = parsed_boundary
                                boundaries[xid] = details
                            if (
                                change.major in (10, 11)
                                and change.object_id == target[1]
                            ):
                                relevant = True
                        if relevant and start_scn <= record.scn <= end_scn:
                            retained.append((path, record))
                            file_relevant += 1
        except (OSError, RedoFormatError, struct.error) as exc:
            raise ToolError("{0}: {1}".format(path, exc))
        file_summaries.append({
            "file": path,
            "size_bytes": size,
            "records_scanned": file_records,
            "matching_records": file_relevant,
        })

    events = []
    vectors = []
    total_events = 0
    total_vectors = 0
    decode_errors = 0
    for path, record in retained:
        matching_undos = []
        for change in record.changes:
            if change.major == 5 and change.minor == 1:
                try:
                    undo = _parse_undo(change)
                except RedoFormatError:
                    continue
                if (
                    undo.object_id == target[0]
                    and undo.data_object_id == target[1]
                ):
                    matching_undos.append(undo)

        for change in record.changes:
            if (
                change.major in (10, 11)
                and change.object_id == target[1]
            ):
                total_vectors += 1
                if include_vectors and len(vectors) < max_events:
                    vectors.append(_vector_description(path, record, change))
            operation = _SUPPORTED_ROW_OPS.get(change.minor)
            if (
                change.major != 11
                or operation is None
                or operation not in operations
            ):
                continue
            undo = None
            for index, candidate in enumerate(matching_undos):
                if candidate is not None:
                    undo = candidate
                    matching_undos[index] = None
                    break
            if undo is None:
                decode_errors += 1
                if len(warnings) < 20:
                    warnings.append(
                        "{0} OP:{1}.{2}: matching OP:5.1 was not found".format(
                            record.rba.text(), change.major, change.minor
                        )
                    )
                continue
            try:
                decoded = _decode_events(
                    path, record, change, undo, dictionary, table_columns,
                    include_raw, boundaries,
                )
            except RedoFormatError as exc:
                decode_errors += 1
                if len(warnings) < 20:
                    warnings.append(
                        "{0} OP:{1}.{2}: {3}".format(
                            record.rba.text(), change.major, change.minor, exc
                        )
                    )
                continue
            total_events += len(decoded)
            space = max_events - len(events)
            if space > 0:
                events.extend(decoded[:space])

    report = {
        "target": {
            "object_id": target[0],
            "data_object_id": target[1],
        },
        "object": None if dictionary is None else {
            "owner": dictionary.get("owner"),
            "name": dictionary.get("name"),
            "dictionary_path": dictionary.get("path"),
            "metadata_source": (
                "dictionary_path" if dictionary.get("path") else "inline_columns"
            ),
            "column_count": len(dictionary["columns"]),
        },
        "summary": {
            "files_scanned": len(files),
            "records_scanned": records_scanned,
            "matching_records": len(retained),
            "records_with_parse_errors": records_with_parse_errors,
            "change_vectors_found": total_vectors,
            "change_vectors_returned": len(vectors),
            "events_found": total_events,
            "events_returned": len(events),
            "decode_errors": decode_errors,
            "event_limit_reached": total_events > len(events),
        },
        "files": file_summaries,
        "events": events,
        "warnings": warnings,
        "limitations": [
            "The parser is read-only and does not perform continuous mining.",
            "It reports row changes and does not reconstruct complete SQL statements.",
            "Savepoint compensation, chained rows, OP:11.12, LOB payloads, DDL, compressed or encrypted redo are not folded into logical net changes.",
            "Without dictionary_path, physical values can be ambiguous and column names are unavailable.",
        ],
    }
    if include_vectors:
        report["change_vectors"] = vectors
    return _encode_bounded(report, max_output_bytes)


def register(registry):
    registry.register(
        "oracle_redo_changes",
        "Read Oracle redo or archived-log files and find change vectors for one "
        "OBJECT_ID:DATA_OBJECT_ID pair. Decodes conventional heap-table INSERT, "
        "DELETE, UPDATE and OP:11.11 row arrays into column-level before/after "
        "changes without continuous mining or full SQL reconstruction. An optional "
        "oracle-Logminer dictionary JSON supplies exact column names and data types.",
        {
            "type": "object",
            "properties": {
                "files": {
                    "description": "One redo/archive path or an ordered array of paths",
                    "oneOf": [
                        {"type": "string", "minLength": 1},
                        {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 100,
                            "items": {"type": "string", "minLength": 1},
                        },
                    ],
                },
                "object": {
                    "type": "string",
                    "pattern": "^[0-9]+:[0-9]+$",
                    "description": "Target OBJECT_ID:DATA_OBJECT_ID pair",
                },
                "dictionary_path": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Optional oracle-Logminer offline dictionary JSON",
                },
                "columns": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 4096,
                    "description": "Inline column metadata when no dictionary file is available",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "integer", "minimum": 1},
                            "name": {"type": "string", "minLength": 1},
                            "data_type": {"type": "string", "minLength": 1},
                        },
                        "required": ["id", "name", "data_type"],
                        "additionalProperties": False,
                    },
                },
                "owner": {
                    "type": "string",
                    "description": "Optional owner used with inline columns",
                },
                "object_name": {
                    "type": "string",
                    "description": "Optional object name used with inline columns",
                },
                "column_count": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 4096,
                    "description": "Optional table column count when no dictionary is available",
                },
                "operations": {
                    "type": "array",
                    "minItems": 1,
                    "uniqueItems": True,
                    "items": {
                        "type": "string",
                        "enum": ["INSERT", "DELETE", "UPDATE"],
                    },
                },
                "start_scn": {"type": "integer", "minimum": 0},
                "end_scn": {"type": "integer", "minimum": 0},
                "include_raw": {"type": "boolean", "default": False},
                "include_change_vectors": {"type": "boolean", "default": True},
                "max_events": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 10000,
                    "default": 1000,
                },
                "max_output_bytes": {
                    "type": "integer",
                    "minimum": 4096,
                    "maximum": 16777216,
                    "default": 4194304,
                },
                "max_file_bytes": {
                    "type": "integer",
                    "minimum": 1536,
                    "maximum": 17179869184,
                    "default": 2147483648,
                },
            },
            "required": ["files", "object"],
            "additionalProperties": False,
        },
        analyze,
    )
