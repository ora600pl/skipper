"""Offline Oracle PL/SQL unwrapping for the Skipper MCP server.

Oracle 7/8/9i units use a DIANA/IDL textual serialization. Oracle 10g and
newer units use a Base64 payload followed by byte substitution and zlib
compression. This adapter exposes both decoders through one bounded, read-only
MCP tool.
"""

import base64
import binascii
import codecs
import json
import os
import re
import stat
import zlib

from skipper_mcp.registry import ToolError
from skipper_mcp.tools import _unwrap9i


_CHARMAP = bytes.fromhex(
    """
    3d 65 85 b3 18 db e2 87 f1 52 ab 63 4b b5 a0 5f
    7d 68 7b 9b 24 c2 28 67 8a de a4 26 1e 03 eb 17
    6f 34 3e 7a 3f d2 a9 6a 0f e9 35 56 1f b1 4d 10
    78 d9 75 f6 bc 41 04 81 61 06 f9 ad d6 d5 29 7e
    86 9e 79 e5 05 ba 84 cc 6e 27 8e b0 5d a8 f3 9f
    d0 a2 71 b8 58 dd 2c 38 99 4c 48 07 55 e4 53 8c
    46 b6 2d a5 af 32 22 40 dc 50 c3 a1 25 8b 9c 16
    60 5c cf fd 0c 98 1c d4 37 6d 3c 3a 30 e8 6c 31
    47 f5 33 da 43 c8 e3 5e 19 94 ec e6 a3 95 14 e0
    9d 64 fa 59 15 c5 2f ca bb 0b df f2 97 bf 0a 76
    b4 49 44 5a 1d f0 00 96 21 80 7f 1a 82 39 4f c1
    a7 d7 0d d1 d8 ff 13 93 70 ee 5b ef be 09 b9 77
    72 e7 b2 54 b7 2a c7 73 90 66 20 0e 51 ed f8 7c
    8f 2e f4 12 c6 2b 83 cd ac cb 3b c4 4e c0 69 36
    62 02 ae 88 fc aa 42 08 a6 45 57 d3 9a bd e1 23
    8d 92 4a 11 89 74 6b 91 fb fe c9 01 ea 1b f7 ce
    """
)
_WRAPPED_DECLARATION_RE = re.compile(
    r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?"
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
            size = len(source.encode(encoding))
        except UnicodeError as exc:
            raise ToolError("source is not valid {0}: {1}".format(encoding, exc))
        if size > max_input_bytes:
            raise ToolError(
                "source exceeds max_input_bytes ({0})".format(max_input_bytes)
            )
        return source, {"kind": "inline", "size_bytes": size}

    path = arguments["path"]
    if not isinstance(path, str) or not path:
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
        source = raw.decode(encoding)
    except UnicodeError as exc:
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


def _decode_modern_unit(declaration, lines, start_line, encoding, limit):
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
    if declared_text_length not in (len(payload), len(payload) + 1):
        warnings.append(
            "declared encoded length {0} differs from payload length {1}".format(
                declared_text_length, len(payload)
            )
        )
    try:
        body = raw[:-1].decode(encoding)
    except UnicodeError as exc:
        raise ToolError(
            "unwrapped payload is not valid {0}: {1}".format(encoding, exc)
        )
    if re.match(r"^\s*CREATE\b", body, re.IGNORECASE):
        unwrapped = body.lstrip()
    else:
        unwrapped = "CREATE OR REPLACE " + body.lstrip()
    unwrapped = unwrapped.rstrip()
    if not unwrapped.endswith("/"):
        unwrapped += "\n/"
    return unwrapped + "\n", {
        "declaration": declaration,
        "input_start_line": start_line,
        "declared_unwrapped_bytes": declared_length,
        "decoded_unwrapped_bytes": len(raw),
        "encoded_characters": len(payload),
        "warnings": warnings,
    }


def _unwrap_modern(source, encoding, max_output_bytes):
    outputs = []
    units = []
    for declaration, lines, start_line in _modern_segments(source):
        unwrapped, unit = _decode_modern_unit(
            declaration, lines, start_line, encoding, max_output_bytes
        )
        outputs.append(unwrapped.rstrip())
        units.append(unit)
    return "\n\n".join(outputs) + "\n", units


def _unwrap_9i(source, best_effort):
    try:
        parsed = _unwrap9i.parse_wrapped(source)
        outputs = [
            _unwrap9i.unwrap_unit(unit, strict=not best_effort).rstrip()
            for unit in parsed
        ]
    except (_unwrap9i.ParseError, _unwrap9i.UnwrapError) as exc:
        raise ToolError("invalid or unsupported 9i wrapped PL/SQL: {0}".format(exc))
    units = [
        {
            "declaration": unit.declaration,
            "input_start_line": unit.start_line,
            "input_end_line": unit.end_line,
            "lexicon_entries": len(unit.lexicon),
            "diana_nodes": len(unit.parts[0]),
        }
        for unit in parsed
    ]
    return "\n\n".join(outputs) + "\n", units


def unwrap_plsql(arguments):
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")
    requested_format = arguments.get("format", "auto")
    if requested_format not in _FORMATS:
        raise ToolError("format must be one of: auto, 9i, 10g+")
    best_effort = arguments.get("best_effort", False)
    if not isinstance(best_effort, bool):
        raise ToolError("best_effort must be a boolean")
    encoding = arguments.get("encoding", "utf-8")
    if not isinstance(encoding, str) or not encoding:
        raise ToolError("encoding must be a non-empty string")
    try:
        codecs.lookup(encoding)
    except LookupError:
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
        unwrapped, units = _unwrap_9i(source, best_effort)
        implementation = "oracle_9i_diana"
        limitations = [
            "The source is reconstructed from DIANA/IDL and is semantically equivalent, not text-identical.",
            "Original formatting and most comments are not present in wrapped input.",
            "best_effort may emit comments for DIANA nodes unsupported by the renderer.",
        ]
    else:
        unwrapped, units = _unwrap_modern(
            source, encoding, max_output_bytes
        )
        implementation = "oracle_10g_plus_base64"
        limitations = [
            "Original formatting and comments removed by Oracle wrap cannot be recovered.",
            "The tool performs offline decoding only and does not compile or execute the result.",
        ]
    if len(unwrapped.encode(encoding)) > max_output_bytes:
        raise ToolError(
            "unwrapped source exceeds max_output_bytes ({0})".format(
                max_output_bytes
            )
        )
    report = {
        "format": implementation,
        "input": input_description,
        "unit_count": len(units),
        "units": units,
        "unwrapped_source": unwrapped,
        "limitations": limitations,
    }
    encoded = json.dumps(report, ensure_ascii=False, indent=2)
    if len(encoded.encode("utf-8")) > max_output_bytes:
        raise ToolError(
            "JSON result exceeds max_output_bytes ({0}); increase the limit".format(
                max_output_bytes
            )
        )
    return encoded


def register(registry):
    registry.register(
        "oracle_plsql_unwrap",
        "Unwrap Oracle PL/SQL offline from either the Oracle 7/8/9i 9200000 "
        "DIANA/IDL format or the Oracle 10g+ Base64/substitution/zlib format. "
        "Accepts inline source or a file path, auto-detects the format, and "
        "returns reconstructed source without executing or compiling it.",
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
                    "default": "utf-8",
                    "description": "Input file and decoded PL/SQL text encoding",
                },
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
