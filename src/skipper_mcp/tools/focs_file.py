import os

from skipper_mcp.registry import ToolError
from skipper_mcp.tools._external import run_external


def _binary_path():
    configured = os.environ.get("FOCS_FILE_BIN")
    if configured:
        return configured
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    return os.path.join(project_root, "tools", "focs_file", "target", "release", "focs_file")


def _integer(arguments, name, default, minimum, maximum):
    try:
        value = int(arguments.get(name, default))
    except (TypeError, ValueError):
        raise ToolError("{0} must be an integer".format(name))
    if value < minimum or value > maximum:
        raise ToolError("{0} must be between {1} and {2}".format(name, minimum, maximum))
    return value


def search(arguments):
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")

    file_name = arguments.get("file")
    pattern = arguments.get("pattern")
    if not isinstance(file_name, str) or not file_name.strip():
        raise ToolError("file must be a non-empty path")
    if not isinstance(pattern, str) or not pattern:
        raise ToolError("pattern must be a non-empty string")

    file_name = os.path.abspath(os.path.expanduser(file_name))
    if not os.path.isfile(file_name):
        raise ToolError("file does not exist or is not a regular file: {0}".format(file_name))

    pattern_type = arguments.get("pattern_type", "string")
    if pattern_type not in ("string", "hex"):
        raise ToolError("pattern_type must be 'string' or 'hex'")

    parallel = _integer(arguments, "parallel", 4, 1, 64)
    buffer_size = _integer(arguments, "buffer", 256, 0, 65536)
    timeout_seconds = _integer(arguments, "timeout_seconds", 900, 1, 86400)
    max_output_bytes = _integer(
        arguments, "max_output_bytes", 1048576, 1024, 16 * 1024 * 1024
    )

    command = [
        _binary_path(),
        "--file-name",
        file_name,
        "--parallel",
        str(parallel),
        "--buffer",
        str(buffer_size),
    ]
    if pattern_type == "string":
        # Passing UTF-8 as a hex pattern also handles the engine's reserved
        # string sentinel value ("0xFF") without changing the requested bytes.
        encoded_pattern = " ".join("{0:02x}".format(byte) for byte in pattern.encode("utf-8"))
        command.extend(["--hex-pattern", encoded_pattern])
    else:
        command.extend(["--hex-pattern", pattern])

    output = run_external(
        command, "focs_file", timeout_seconds, max_output_bytes, clean_progress=True
    )
    return output or "<no matches>"


def register(registry):
    registry.register(
        "focs_file",
        "Search a regular file, such as an Oracle datafile or archived redo log, "
        "for a UTF-8 string or hexadecimal byte pattern and return matching offsets "
        "with bounded hex dumps.",
        {
            "type": "object",
            "properties": {
                "file": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Path to the file to scan",
                },
                "pattern": {"type": "string", "minLength": 1},
                "pattern_type": {
                    "type": "string",
                    "enum": ["string", "hex"],
                    "default": "string",
                },
                "parallel": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 64,
                    "default": 4,
                },
                "buffer": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 65536,
                    "default": 256,
                    "description": "Preview bytes per match. Use 0 to omit the matched contents.",
                },
                "timeout_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 86400,
                    "default": 900,
                },
                "max_output_bytes": {
                    "type": "integer",
                    "minimum": 1024,
                    "maximum": 16777216,
                    "default": 1048576,
                },
            },
            "required": ["file", "pattern"],
            "additionalProperties": False,
        },
        search,
    )
