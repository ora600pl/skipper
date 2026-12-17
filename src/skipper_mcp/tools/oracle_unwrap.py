"""Offline Oracle PL/SQL unwrapping for the Skipper MCP server.

Oracle 7/8/9i units use a DIANA/IDL textual serialization. Oracle 10g and
newer units use a Base64 payload followed by byte substitution and zlib
compression. This adapter keeps the bounded 10g+ decoder and uses PUN for
DIANA, export repair and top-level renaming.
"""

import base64
import binascii
import codecs
import json
import os
import re
import stat
import tempfile
from pathlib import Path
import zlib

from skipper_mcp.registry import ToolError
from skipper_mcp.tools import _unwrap9i


_CHARMAP = _unwrap9i.ORACLE_10G_CHARMAP
_WRAPPED_DECLARATION_RE = re.compile(
    r"^\s*(?:CREATE\s+(?:OR\s+REPLACE\s+)?)?"
    r"(?:EDITIONABLE\s+|NONEDITIONABLE\s+)?"
    r"(?:PACKAGE(?:\s+BODY)?|TYPE(?:\s+BODY)?|"
    r"PROCEDURE|FUNCTION|TRIGGER)\b.*\bwrapped\s*$",
    re.IGNORECASE,
)
_MODERN_LENGTH_RE = re.compile(
    r"^\s*([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s*$"
)
_BASE64_LINE_RE = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")
_FORMATS = ("auto", "9i", "10g+")


def _integer(arguments, name, default, minimum, maximum):
    value = arguments.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ToolError("{0} must be an integer".format(name))
    if value < minimum or value > maximum:
        raise ToolError(
            "{0} must be between {1} and {2}".format(name, minimum, maximum)
        )
    return value


def _load_source(arguments, encoding, max_input_bytes):
    has_source = "source" in arguments
    has_path = "path" in arguments
    if has_source == has_path:
        raise ToolError("provide exactly one of source or path")
    if has_source:
        source = arguments["source"]
        if not isinstance(source, str):
            raise ToolError("source must be a string")
        try:
            size = len(source.encode(encoding or "utf-8"))
        except (UnicodeError, LookupError) as exc:
            raise ToolError("source is not valid {0}: {1}".format(encoding, exc))
        if size > max_input_bytes:
            raise ToolError(
                "source exceeds max_input_bytes ({0})".format(max_input_bytes)
            )
        return _unwrap9i._repair_chunked_export(source.lstrip("\ufeff")), {"kind": "inline", "size_bytes": size}

    path = arguments["path"]
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ToolError("path must be a non-empty string")
    try:
        with open(path, "rb") as source_file:
            if not stat.S_ISREG(os.fstat(source_file.fileno()).st_mode):
                raise ToolError("input path is not a regular file: {0}".format(path))
            raw = source_file.read(max_input_bytes + 1)
    except (OSError, UnicodeError) as exc:
        raise ToolError("{0}: {1}".format(path, exc))
    size = len(raw)
    if size > max_input_bytes:
        raise ToolError(
            "input file exceeds max_input_bytes ({0}): {1}".format(
                max_input_bytes, path
            )
        )
    try:
        raw = _unwrap9i._repair_chunked_export_bytes(raw)
        source = raw.decode(encoding) if encoding else _unwrap9i._decode_source_bytes(raw, path)
    except (UnicodeError, LookupError) as exc:
        raise ToolError("{0}: {1}".format(path, exc))
    return source, {"kind": "file", "path": path, "size_bytes": size}


def _detect_format(source):
    if re.search(r"(?m)^\s*9200000\s*$", source):
        return "9i"
    if re.search(r"(?m)^\s*a000000\s*$", source, re.IGNORECASE):
        return "10g+"
    raise ToolError(
        "cannot detect wrapped PL/SQL format; expected 9200000 or a000000"
    )


def _bounded_decompress(data, limit):
    decompressor = zlib.decompressobj()
    try:
        output = decompressor.decompress(data, limit + 1)
        if len(output) > limit or decompressor.unconsumed_tail:
            raise ToolError(
                "unwrapped unit exceeds max_output_bytes ({0})".format(limit)
            )
        output += decompressor.flush(limit + 1 - len(output))
    except zlib.error as exc:
        raise ToolError("invalid compressed PL/SQL payload: {0}".format(exc))
    if len(output) > limit:
        raise ToolError(
            "unwrapped unit exceeds max_output_bytes ({0})".format(limit)
        )
    if not decompressor.eof:
        raise ToolError("truncated compressed PL/SQL payload")
    if decompressor.unused_data:
        raise ToolError("compressed PL/SQL payload has trailing data")
    return output


def _modern_segments(source):
    lines = source.splitlines()
    starts = [
        index
        for index, line in enumerate(lines)
        if _WRAPPED_DECLARATION_RE.match(line)
    ]
    if not starts:
        raise ToolError("no CREATE ... wrapped declaration found")
    starts.append(len(lines))
    return [
        (lines[start].strip(), lines[start + 1:end], start + 1)
        for start, end in zip(starts, starts[1:])
    ]


def _decode_modern_unit(declaration, lines, start_line, encoding, limit, rename):
    metadata_index = None
    metadata = None
    for index, line in enumerate(lines):
        match = _MODERN_LENGTH_RE.match(line)
        if match:
            metadata_index = index
            metadata = (int(match.group(1), 16), int(match.group(2), 16))
            break
    if metadata_index is None:
        raise ToolError(
            "line {0}: no modern payload length line found".format(start_line)
        )

    payload_lines = []
    for relative, line in enumerate(lines[metadata_index + 1:], metadata_index + 1):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped == "/":
            break
        if not _BASE64_LINE_RE.fullmatch(stripped):
            raise ToolError(
                "line {0}: invalid Base64 payload text".format(
                    start_line + relative + 1
                )
            )
        payload_lines.append(stripped)
    payload = "".join(payload_lines)
    if not payload:
        raise ToolError(
            "line {0}: empty modern wrapped payload".format(
                start_line + metadata_index + 1
            )
        )
    try:
        decoded = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ToolError("invalid Base64 PL/SQL payload: {0}".format(exc))
    if len(decoded) <= 20:
        raise ToolError("modern wrapped payload is shorter than its 20-byte header")

    compressed = bytes(_CHARMAP[value] for value in decoded[20:])
    raw = _bounded_decompress(compressed, limit)
    if not raw.endswith(b"\x00"):
        raise ToolError("unwrapped modern payload has no trailing NUL marker")
    declared_length, declared_text_length = metadata
    warnings = []
    if declared_length != len(raw):
        warnings.append(
            "declared unwrapped length {0} differs from decoded length {1}".format(
                declared_length, len(raw)
            )
        )
    if declared_text_length not in (len(payload), len(payload) + 1, len(payload) + len(payload_lines) - 1):
        warnings.append(
            "declared encoded length {0} differs from payload length {1}".format(
                declared_text_length, len(payload)
            )
        )
    try:
        body = raw[:-1].decode(encoding) if encoding else _unwrap9i._decode_source_bytes(raw[:-1], "payload")
    except (UnicodeError, LookupError) as exc:
        raise ToolError(
            "unwrapped payload is not valid {0}: {1}".format(encoding, exc)
        )
    version = lines[1].strip() if metadata_index > 1 else None
    object_tag = lines[metadata_index - 1].strip() if metadata_index else ""
    object_type = int(object_tag, 16) if re.fullmatch("[a-fA-F0-9]{1,8}", object_tag) else None
    if rename:
        unit = _unwrap9i.Base64WrappedUnit(declaration, version, object_type, declared_length,
                                          declared_text_length, body, start_line, start_line + len(lines))
        unwrapped = _unwrap9i._render_base64_unit(unit, rename)
    elif re.match(r"^\s*CREATE\b", body, re.IGNORECASE):
        unwrapped = body.lstrip()
    else:
        unwrapped = "CREATE OR REPLACE " + body.lstrip()
    unwrapped = unwrapped.rstrip()
    if not unwrapped.endswith("/"):
        unwrapped += "\n/"
    return unwrapped + "\n", {
        "declaration": declaration,
        "input_start_line": start_line,
        "input_end_line": start_line + len(lines),
        "db_version": version,
        "object_type": object_type,
        "declared_wrapped_length": declared_text_length,
        "declared_unwrapped_bytes": declared_length,
        "decoded_unwrapped_bytes": len(raw),
        "encoded_characters": len(payload),
        "warnings": warnings,
    }


def _unwrap_modern(source, encoding, max_output_bytes, inspect, rename):
    outputs = []
    units = []
    for declaration, lines, start_line in _modern_segments(source):
        unwrapped, unit = _decode_modern_unit(
            declaration, lines, start_line, encoding, max_output_bytes, rename
        )
        if not inspect:
            outputs.append(unwrapped.rstrip())
            max_output_bytes -= len(unwrapped.encode(encoding or "utf-8"))
            if max_output_bytes < 0:
                raise ToolError("unwrapped source exceeds max_output_bytes")
        units.append(unit)
    return "\n\n".join(outputs) + "\n", units


def _unwrap_9i(source, best_effort, inspect, rename, limit):
    outputs, units = [], []
    for unit in _unwrap9i.parse_wrapped(source):
        metadata = {
            "declaration": unit.declaration,
            "input_start_line": unit.start_line,
            "input_end_line": unit.end_line,
            "lexicon_entries": len(unit.lexicon),
            "diana_nodes": len(unit.parts[0]),
        }
        if inspect:
            metadata.update(part_lengths=[len(part) for part in unit.parts],
                            root={"name": unit.root.name, "index": unit.root.index},
                            node_histogram=dict(unit.node_histogram()))
        else:
            options = {"rename": rename} if rename else {}
            rendered = _unwrap9i.unwrap_unit(unit, strict=not best_effort, **options)
            limit -= len(rendered.encode("utf-8"))
            if limit < 0:
                raise ToolError("unwrapped source exceeds max_output_bytes")
            outputs.append(rendered.rstrip())
        units.append(metadata)
    return "\n\n".join(outputs) + "\n", units


def _export(report, output, limit):
    root = Path(os.environ.get("SKIPPER_EXPORT_DIR", "/tmp/skipper-exports"))
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="pun-", dir=root, delete=False) as directory:
            destination = Path(directory) / output
            try:
                data = report.pop("unwrapped_source").encode("utf-8")
                report["output"] = {"path": str(destination), "size_bytes": len(data), "encoding": "utf-8"}
                result = _json(report, limit)
                with destination.open("xb") as stream:
                    stream.write(data)
                return result
            except Exception:
                destination.unlink(missing_ok=True)
                destination.parent.rmdir()
                raise
    except OSError as exc:
        raise ToolError("PL/SQL export failed: " + str(exc)) from exc


def _json(report, limit):
    encoded = json.dumps(report, ensure_ascii=False, indent=2)
    if len(encoded.encode("utf-8")) > limit:
        raise ToolError(f"JSON result exceeds max_output_bytes ({limit})")
    return encoded


def unwrap_plsql(arguments):
    try:
        return _unwrap(arguments)
    except (_unwrap9i.ParseError, _unwrap9i.UnwrapError, RecursionError, IndexError,
            UnicodeError, OverflowError) as exc:
        raise ToolError("invalid or unsupported wrapped PL/SQL: " + str(exc)) from exc


def _unwrap(arguments):
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")
    requested_format = arguments.get("format", "auto")
    if requested_format not in _FORMATS:
        raise ToolError("format must be one of: auto, 9i, 10g+")
    best_effort = arguments.get("best_effort", False)
    if not isinstance(best_effort, bool):
        raise ToolError("best_effort must be a boolean")
    inspect = arguments.get("inspect", False)
    allow = arguments.get("allow_disk_writes", False)
    if type(inspect) is not bool or type(allow) is not bool:
        raise ToolError("inspect and allow_disk_writes must be booleans")
    rename = arguments.get("rename")
    if "rename" in arguments and (not isinstance(rename, str) or
                                  not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_$#]{0,127}", rename)):
        raise ToolError("rename must be a simple unquoted Oracle identifier")
    output = arguments.get("output")
    if "output" in arguments and (not isinstance(output, str) or
                                  not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,119}\.sql", output)):
        raise ToolError("output must be a simple .sql filename")
    if inspect and (rename or output):
        raise ToolError("inspect cannot be combined with rename or output")
    if output and not allow:
        raise ToolError("output requires allow_disk_writes=true")
    encoding = arguments.get("encoding", "auto")
    if not isinstance(encoding, str) or not encoding:
        raise ToolError("encoding must be a non-empty string")
    try:
        if encoding == "auto":
            encoding = None
        else:
            codecs.lookup(encoding)
            b"".decode(encoding)
    except (LookupError, ValueError):
        raise ToolError("unknown text encoding: {0}".format(encoding))
    max_input_bytes = _integer(
        arguments, "max_input_bytes", 8 * 1024 * 1024, 1024, 64 * 1024 * 1024
    )
    max_output_bytes = _integer(
        arguments, "max_output_bytes", 4 * 1024 * 1024, 1024, 16 * 1024 * 1024
    )
    source, input_description = _load_source(
        arguments, encoding, max_input_bytes
    )
    detected_format = _detect_format(source)
    selected_format = detected_format if requested_format == "auto" else requested_format
    if requested_format != "auto" and requested_format != detected_format:
        raise ToolError(
            "requested format {0} does not match detected format {1}".format(
                requested_format, detected_format
            )
        )

    if selected_format == "9i":
        unwrapped, units = _unwrap_9i(source, best_effort, inspect, rename, max_output_bytes)
        implementation = "oracle_9i_diana"
        limitations = [
            "The source is reconstructed from DIANA/IDL and is semantically equivalent, not text-identical.",
            "Original formatting and most comments are not present in wrapped input.",
            "best_effort may emit comments for DIANA nodes unsupported by the renderer.",
        ]
    else:
        unwrapped, units = _unwrap_modern(
            source, encoding, max_output_bytes, inspect, rename
        )
        implementation = "oracle_10g_plus_base64"
        limitations = [
            "Original formatting and comments removed by Oracle wrap cannot be recovered.",
            "The tool performs offline decoding only and does not compile or execute the result.",
        ]
    if not inspect and len(unwrapped.encode("utf-8")) > max_output_bytes:
        raise ToolError(
            "unwrapped source exceeds max_output_bytes ({0})".format(
                max_output_bytes
            )
        )
    report = {
        "pun_version": _unwrap9i.__version__,
        "format": implementation,
        "input": input_description,
        "unit_count": len(units),
        "units": units,
        "limitations": limitations,
    }
    if not inspect:
        report["unwrapped_source"] = unwrapped
    return _export(report, output, max_output_bytes) if output else _json(report, max_output_bytes)


def register(registry):
    registry.register(
        "oracle_plsql_unwrap",
        "Unwrap Oracle PL/SQL offline from either the Oracle 7/8/9i 9200000 "
        "DIANA/IDL format or the Oracle 10g+ Base64/substitution/zlib format. "
        "Accepts inline source or a file path, auto-detects the format, and "
        "uses PUN 0.2.0 for offline inspection, renaming or reconstruction. "
        "Optional managed export requires allow_disk_writes=true. No SQL runs.",
        {
            "type": "object",
            "properties": {
                "source": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Wrapped PL/SQL text supplied inline",
                },
                "path": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Path to a wrapped SQL or PLB file",
                },
                "format": {
                    "type": "string",
                    "enum": list(_FORMATS),
                    "default": "auto",
                },
                "encoding": {
                    "type": "string",
                    "default": "auto",
                    "description": "Input and decoded source encoding. Auto tries UTF-8, CP1250 and Latin-1.",
                },
                "inspect": {"type": "boolean", "default": False,
                            "description": "Only wrapper metadata and DIANA statistics. No source output."},
                "rename": {"type": "string", "pattern": "^[a-zA-Z][a-zA-Z0-9_$#]{0,127}$",
                           "description": "Replacement top-level name for reconstruction."},
                "output": {"type": "string", "pattern": "^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,119}\\.sql$",
                           "description": "Export UTF-8 to a new managed directory and return the path."},
                "allow_disk_writes": {"type": "boolean", "default": False},
                "best_effort": {
                    "type": "boolean",
                    "default": False,
                    "description": "For 9i, emit comments for unsupported DIANA nodes",
                },
                "max_input_bytes": {
                    "type": "integer",
                    "minimum": 1024,
                    "maximum": 67108864,
                    "default": 8388608,
                },
                "max_output_bytes": {
                    "type": "integer",
                    "minimum": 1024,
                    "maximum": 16777216,
                    "default": 4194304,
                },
            },
            "oneOf": [
                {"required": ["source"], "not": {"required": ["path"]}},
                {"required": ["path"], "not": {"required": ["source"]}},
            ],
            "additionalProperties": False,
        },
        unwrap_plsql,
    )
