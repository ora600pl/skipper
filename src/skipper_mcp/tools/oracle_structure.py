import csv
import io
import json
import os
import re
import struct
import subprocess
import time

from skipper_mcp.registry import ToolError
from skipper_mcp.tools import oracle_view
from skipper_mcp.tools import focs_vm


_IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_$#]*$")
_FROM_X = re.compile(r"\bfrom\s+(x\$[A-Za-z0-9_$#]+)\b", re.I)
_DIRECT_COLUMN = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_$#]*)\s*$")


def _split_select_list(text):
    """Split a SELECT list without splitting commas in functions or strings."""
    items = []
    start = 0
    depth = 0
    quote = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            if char == quote:
                if index + 1 < len(text) and text[index + 1] == quote:
                    index += 1
                else:
                    quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            items.append(text[start:index].strip())
            start = index + 1
        index += 1
    tail = text[start:].strip()
    if tail:
        items.append(tail)
    return items


def _view_mapping(view_definition, view_columns):
    match = re.search(r"\bselect\s+(.*?)\s+from\s+x\$", view_definition, re.I | re.S)
    if not match:
        raise ToolError("could not parse SELECT list from the fixed-view definition")
    expressions = _split_select_list(match.group(1))
    mapping = []
    for index, column in enumerate(view_columns):
        expression = expressions[index] if index < len(expressions) else None
        mapping.append(
            {
                "view_column": column,
                "expression": expression,
                "base_column": (
                    _DIRECT_COLUMN.match(expression).group(1).upper()
                    if expression and _DIRECT_COLUMN.match(expression)
                    else None
                ),
            }
        )
    return mapping, expressions


def _sql_literal(value):
    return "'" + value.replace("'", "''") + "'"


def _csv_query(sql, timeout_seconds):
    commands = (
        "set markup csv on delimiter '|' quote off\n"
        "set heading on feedback off pagesize 0 verify off echo off termout off "
        "linesize 32767 long 1000000 longchunksize 1000000 trimspool on tab off\n"
        + sql.rstrip(";")
        + ";\nexit\n"
    )
    process = None
    try:
        process = subprocess.Popen(
            [oracle_view._sqlplus_path(), "-s", "/", "as", "sysdba"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            preexec_fn=os.setsid,
        )
        output = process.communicate(commands.encode("utf-8"), timeout=timeout_seconds)[0]
    except subprocess.TimeoutExpired:
        if process is not None:
            os.killpg(process.pid, 15)
        raise ToolError("sqlplus query timed out after {0}s".format(timeout_seconds))
    except OSError as exc:
        raise ToolError("cannot start sqlplus: {0}".format(exc))
    text = oracle_view._decode_output(output)
    if process.returncode != 0 or oracle_view._ERROR_LINE.search(text):
        raise ToolError("sqlplus query failed: {0}".format(text[-4096:]))
    if not text:
        return [], []
    rows = list(csv.reader(io.StringIO(text), delimiter="|"))
    if not rows:
        return [], []
    header = [item.strip().upper() for item in rows[0]]
    return header, rows[1:]


def _discover_pmon_pid():
    sid = os.environ.get("ORACLE_SID", "").lower()
    candidates = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(os.path.join("/proc", entry, "comm"), "r") as handle:
                command = handle.read().strip().lower()
        except (IOError, OSError):
            continue
        if command.startswith("ora_pmon_") and (not sid or command == "ora_pmon_" + sid):
            candidates.append(int(entry))
    if not candidates:
        raise ToolError("could not discover an Oracle PMON PID; pass pid explicitly")
    return min(candidates)


def _extract_x_name(view_definition):
    match = _FROM_X.search(view_definition)
    if not match:
        raise ToolError("fixed-view definition does not reference an X$ table")
    return match.group(1).upper()


def _parse_integer(value, column):
    value = value.strip()
    if not value or not re.match(r"^[+-]?[0-9A-Fa-f]+$", value):
        return None
    looks_hex = any(char in "ABCDEFabcdef" for char in value) or value.startswith("0") and len(value) in (8, 16)
    try:
        return int(value, 16 if looks_hex else 10)
    except ValueError:
        return None


def _hex_patterns(value, column):
    number = _parse_integer(value, column)
    if number is None or number < 0:
        return []
    patterns = []
    for width in (1, 2, 4, 8):
        if number >= (1 << (width * 8)):
            continue
        raw = struct.pack("<Q", number)[:width]
        patterns.append(" ".join("%02x" % byte for byte in raw))
        raw = struct.pack(">Q", number)[-width:]
        patterns.append(" ".join("%02x" % byte for byte in raw))
    return patterns


def _pattern_candidates(row, match_value):
    candidates = []
    seen = set()
    # Search the requested text first; it is the strongest anchor for the target row.
    for name, value in row.items():
        if value == match_value:
            key = ("string", value)
            if key not in seen:
                candidates.append({"column": name, "kind": "string", "value": value, "pattern": value})
                seen.add(key)
    for name, value in row.items():
        if not value or len(value) < 4:
            continue
        is_address_or_hex = (
            "ADR" in name
            or "PTR" in name
            or (len(value) in (8, 16) and re.match(r"^[0-9A-Fa-f]+$", value))
        )
        if is_address_or_hex:
            for pattern in _hex_patterns(value, name):
                key = ("hex", pattern)
                if key not in seen:
                    candidates.append({"column": name, "kind": "hex", "value": value, "pattern": pattern})
                    seen.add(key)
        elif any(char.isalpha() for char in value) and not value.isdigit():
            pattern = value
            key = ("string", pattern)
            if key not in seen:
                candidates.append({"column": name, "kind": "string", "value": value, "pattern": pattern})
                seen.add(key)
        else:
            for pattern in _hex_patterns(value, name):
                key = ("hex", pattern)
                if key not in seen:
                    candidates.append({"column": name, "kind": "hex", "value": value, "pattern": pattern})
                    seen.add(key)
    return candidates


def _offsets(scan_output):
    offsets = []
    for match in re.finditer(r"(?:Offset|Position of pattern found at):\s*(\d+)", scan_output):
        offset = int(match.group(1))
        if offset not in offsets:
            offsets.append(offset)
    return offsets


def _cluster_matches(matches, distance=4096):
    clusters = []
    for item in matches:
        for cluster in clusters:
            if any(abs(item["offset"] - member["offset"]) <= distance for member in cluster["anchors"]):
                cluster["anchors"].append(item)
                break
        else:
            clusters.append({"base_offset": item["offset"], "anchors": [item]})
    for cluster in clusters:
        cluster["anchor_count"] = len(cluster["anchors"])
        cluster["confidence"] = min(1.0, cluster["anchor_count"] / 4.0)
    clusters.sort(key=lambda item: (-item["anchor_count"], item["base_offset"]))
    return clusters


def find_oracle_structure(arguments):
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")
    view_name = arguments.get("view_name", "GV$SQL")
    match_column = arguments.get("match_column", "SQL_FULLTEXT").upper()
    match_value = arguments.get("match_value", "select 'dupa' from dual")
    if not isinstance(view_name, str) or not _IDENTIFIER.match(view_name):
        raise ToolError("view_name must be a valid Oracle identifier")
    if not isinstance(match_column, str) or not _IDENTIFIER.match(match_column):
        raise ToolError("match_column must be a valid Oracle identifier")
    if not isinstance(match_value, str) or not match_value:
        raise ToolError("match_value must be a non-empty string")
    try:
        timeout_seconds = int(arguments.get("timeout_seconds", 900))
        max_rows = int(arguments.get("max_rows", 8))
        max_patterns = int(arguments.get("max_patterns", 8))
        max_output_bytes = int(arguments.get("max_output_bytes", 262144))
    except (TypeError, ValueError):
        raise ToolError("timeout_seconds, max_rows, max_patterns and max_output_bytes must be integers")
    if not 1 <= timeout_seconds <= 86400:
        raise ToolError("timeout_seconds must be between 1 and 86400")
    if not 1 <= max_rows <= 64 or not 1 <= max_patterns <= 32:
        raise ToolError("max_rows must be 1..64 and max_patterns must be 1..32")
    if not 4096 <= max_output_bytes <= 4 * 1024 * 1024:
        raise ToolError("max_output_bytes must be between 4096 and 4194304")

    definition, expected_length = oracle_view._run_sqlplus(view_name, timeout_seconds)
    x_name = _extract_x_name(definition)
    view_headers, unused_rows = _csv_query(
        "select * from {0} where rownum <= 1".format(view_name), timeout_seconds
    )
    if not view_headers:
        raise ToolError("could not read columns for {0}".format(view_name))
    mapping, expressions = _view_mapping(definition, view_headers)
    match_mapping = next((item for item in mapping if item["view_column"] == match_column), None)
    if match_mapping is None or not match_mapping["base_column"]:
        raise ToolError(
            "{0} is not a direct X$ column in this view; mapped expression: {1}".format(
                match_column, match_mapping["expression"] if match_mapping else "<missing>"
            )
        )
    base_column = match_mapping["base_column"]
    try:
        x_headers, x_rows = _csv_query(
            "select * from {0} where {1}={2} and rownum <= {3}".format(
                x_name, base_column, _sql_literal(match_value), max_rows
            ),
            timeout_seconds,
        )
    except ToolError as exc:
        # SQL_FULLTEXT is a CLOB on the X$ side (KGLFNOBJ on this release),
        # for which Oracle rejects a VARCHAR2 equality predicate.
        if "ORA-00932" not in str(exc):
            raise
        x_headers, x_rows = _csv_query(
            "select * from {0} where dbms_lob.instr({1},{2}) > 0 and rownum <= {3}".format(
                x_name, base_column, _sql_literal(match_value), max_rows
            ),
            timeout_seconds,
        )
    if not x_rows:
        raise ToolError("no rows found in {0}.{1} for the requested value".format(x_name, base_column))
    row_dicts = []
    for row in x_rows:
        row_dicts.append({x_headers[index]: row[index] if index < len(row) else "" for index in range(len(x_headers))})

    pid = int(arguments["pid"]) if arguments.get("pid") is not None else _discover_pmon_pid()
    if pid <= 0:
        raise ToolError("pid must be positive")
    scan_matches = []
    scans = []
    anchor_catalog = _pattern_candidates(row_dicts[0], match_value)
    candidates = anchor_catalog[:max_patterns]
    for candidate in candidates:
        try:
            output = focs_vm.search(
                {
                    "pid": pid,
                    "pattern": candidate["pattern"],
                    "pattern_type": candidate["kind"],
                    "memory_size": arguments.get("memory_size"),
                    "parallel": arguments.get("parallel", 4),
                    "buffer": min(int(arguments.get("buffer", 256)), 4096),
                    "timeout_seconds": timeout_seconds,
                    "max_output_bytes": 32768,
                }
            )
            found = _offsets(output)
            scans.append({"column": candidate["column"], "kind": candidate["kind"], "value": candidate["value"], "offsets": found})
            for offset in found:
                scan_matches.append({"offset": offset, "column": candidate["column"], "kind": candidate["kind"], "value": candidate["value"]})
        except ToolError as exc:
            scans.append({"column": candidate["column"], "kind": candidate["kind"], "value": candidate["value"], "error": str(exc)})

    report = {
        "view_name": view_name.upper(),
        "base_x_table": x_name,
        "match": {"view_column": match_column, "base_column": base_column, "value": match_value},
        "pid": pid,
        "view_definition_length": expected_length,
        "view_to_x_mapping": mapping,
        "x_columns": x_headers,
        "matched_x_rows": row_dicts,
        "binary_anchor_catalog": anchor_catalog,
        "scans": scans,
        "structure_candidates": _cluster_matches(scan_matches),
        "generated_at": int(time.time()),
    }
    output_path = arguments.get("output_path")
    if output_path is None:
        output_path = "/tmp/skipper-oracle-structure-{0}-{1}.json".format(view_name.upper().replace("$", "_"), int(time.time()))
    if not isinstance(output_path, str) or not output_path:
        raise ToolError("output_path must be a non-empty string")
    with open(output_path, "w") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
    report["output_path"] = output_path
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)


def register(registry):
    registry.register(
        "oracle_structure_from_x",
        "Resolve a V$/GV$ view to its X$ base table, find X$ rows matching a view "
        "value, construct binary anchors from the X$ fields, scan the Oracle SGA "
        "with focs_vm, cluster matching offsets, and write a JSON structure report.",
        {
            "type": "object",
            "properties": {
                "view_name": {"type": "string", "default": "GV$SQL"},
                "match_column": {"type": "string", "default": "SQL_FULLTEXT"},
                "match_value": {"type": "string", "default": "select 'dupa' from dual"},
                "pid": {"type": "integer", "minimum": 1, "description": "Oracle PID; omitted means discover ora_pmon_<ORACLE_SID>"},
                "memory_size": {"oneOf": [{"type": "integer"}, {"type": "string"}]},
                "max_rows": {"type": "integer", "minimum": 1, "maximum": 64, "default": 8},
                "max_patterns": {"type": "integer", "minimum": 1, "maximum": 32, "default": 8},
                "parallel": {"type": "integer", "minimum": 1, "maximum": 64, "default": 4},
                "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 86400, "default": 900},
                "max_output_bytes": {"type": "integer", "minimum": 4096, "maximum": 4194304, "default": 262144},
                "output_path": {"type": "string", "description": "JSON report path; defaults to /tmp"},
            },
            "required": [],
            "additionalProperties": False,
        },
        find_oracle_structure,
    )
