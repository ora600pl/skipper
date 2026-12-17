import contextlib
import importlib.util
import io
import os
import re
import shlex
import threading

from skipper_mcp.registry import ToolError


_EXECUTION_LOCK = threading.Lock()
_ENGINE = None


def _engine_path():
    return os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..", "..", "tools", "rico2", "rico2.py")
    )


def _load_engine():
    global _ENGINE
    if _ENGINE is not None:
        return _ENGINE
    path = _engine_path()
    if not os.path.isfile(path):
        raise ToolError("RICO2 engine not found: {0}".format(path))
    spec = importlib.util.spec_from_file_location("_skipper_rico2_engine", path)
    if spec is None or spec.loader is None:
        raise ToolError("cannot load RICO2 engine: {0}".format(path))
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise ToolError("cannot load RICO2 engine: {0}".format(exc))
    _ENGINE = module
    return module


def _validated_commands(value):
    if isinstance(value, str):
        commands = [value]
    elif isinstance(value, list):
        commands = value
    else:
        raise ToolError("commands must be a string or an array of strings")
    if not commands or len(commands) > 1000:
        raise ToolError("commands must contain between 1 and 1000 commands")
    for command in commands:
        if not isinstance(command, str) or not command.strip():
            raise ToolError("every RICO2 command must be a non-empty string")
    return commands


def _command_verb(command):
    try:
        tokens = shlex.split(command)
    except ValueError as exc:
        raise ToolError("invalid RICO2 command syntax: {0}".format(exc))
    return tokens[0].lower() if tokens else ""


def _truncate(text, max_output_bytes):
    encoded = text.encode("utf-8")
    if len(encoded) <= max_output_bytes:
        return text
    suffix = encoded[-max_output_bytes:].decode("utf-8", "replace")
    return "[output truncated to last {0} bytes]\n{1}".format(max_output_bytes, suffix)


def execute(arguments, *, strict_verify=False):
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")
    if "strict_verify" in arguments:
        if type(arguments["strict_verify"]) is not bool:
            raise ToolError("strict_verify must be a boolean")
        strict_verify = strict_verify or arguments["strict_verify"]
    listfile = arguments.get("listfile")
    if not isinstance(listfile, str) or not listfile.strip():
        raise ToolError("listfile must be a non-empty path")
    listfile = os.path.abspath(os.path.expanduser(listfile))
    if not os.path.isfile(listfile):
        raise ToolError("listfile does not exist or is not a regular file: {0}".format(listfile))
    commands = _validated_commands(arguments.get("commands"))
    confirm_modifications = arguments.get("confirm_modifications", False)
    allow_disk_writes = arguments.get("allow_disk_writes", False)
    if not isinstance(confirm_modifications, bool) or not isinstance(allow_disk_writes, bool):
        raise ToolError("confirm_modifications and allow_disk_writes must be booleans")
    try:
        max_output_bytes = int(arguments.get("max_output_bytes", 1048576))
    except (TypeError, ValueError):
        raise ToolError("max_output_bytes must be an integer")
    if not 1024 <= max_output_bytes <= 16 * 1024 * 1024:
        raise ToolError("max_output_bytes must be between 1024 and 16777216")

    # Validate consent for the whole batch before any command can write.
    for command in commands:
        verb = _command_verb(command)
        column_set = re.match(r"\s*set\s+\*kdbr\[", command, re.IGNORECASE)
        if (verb in ("modify", "assign") or column_set) and not confirm_modifications:
            raise ToolError("{0} requires confirm_modifications=true".format(
                "Column SET" if column_set else verb.upper()))
        if verb in ("save", "revert", "dupa", "copy") and not allow_disk_writes:
            raise ToolError("{0} writes a data file; set allow_disk_writes=true explicitly".format(
                verb.upper()))

    output = io.StringIO()
    number = 0
    # RICO2 is a print-oriented interactive program. Serializing executions keeps
    # stdout capture isolated when the MCP HTTP transport handles concurrent calls.
    with _EXECUTION_LOCK:
        engine = _load_engine()
        rico = engine.Rico()
        try:
            with contextlib.redirect_stdout(output):
                rico.add_file(listfile)
                for number, command in enumerate(commands, 1):
                    verb = _command_verb(command)
                    display = "GENPWD [redacted]" if verb == "genpwd" else command
                    print("rico2[{0}]> {1}".format(number, display))
                    running = engine.execute_command(
                        rico, command, confirm_modify=True if verb in ("modify", "assign") else None,
                        strict_verify=strict_verify,
                    )
                    if not running:
                        print("RICO2 session ended by {0}.".format(verb.upper()))
                        break
        except Exception as exc:
            partial = _truncate(output.getvalue(), max_output_bytes)
            location = "initialization" if number == 0 else "command {0}".format(number)
            message = "RICO2 {0} failed: {1}".format(location, exc)
            if partial:
                message += "\n\nPartial output:\n" + partial
            raise ToolError(message)
    return _truncate(output.getvalue(), max_output_bytes) or "<no output>"


def register(registry):
    registry.register(
        "rico2",
        "Run one or more RICO2/BBED-compatible Oracle block editor commands in one "
        "isolated session. Supports INFO, SHOW, SET, DUMP, MAP, PRINT, EXAMINE, FIND, "
        "SELECT, MODIFY/ASSIGN, SUM/CHECKSUM, VERIFY, COPY, UNDO, REVERT/DUPA, SAVE, "
        "HELP and EXIT/QUIT. Short aliases include ?, D, P and X. "
        "Data-file writes require allow_disk_writes=true; in-memory "
        "MODIFY/ASSIGN and SET *kdbr[row].colN require confirm_modifications=true. "
        "Supports heap/cluster column resizing, EDIT FORCE, SELECT TABLE, logical "
        "index_entries and automatic value inference.",
        {
            "type": "object",
            "properties": {
                "listfile": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Path to a RICO2 listfile mapping Oracle file numbers to data files",
                },
                "commands": {
                    "description": "One command or an ordered command list executed in the same RICO2 session",
                    "oneOf": [
                        {"type": "string", "minLength": 1},
                        {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 1000,
                            "items": {"type": "string", "minLength": 1},
                        },
                    ],
                },
                "confirm_modifications": {
                    "type": "boolean",
                    "default": False,
                    "description": "Explicitly confirm in-memory MODIFY, ASSIGN, or column SET commands",
                },
                "strict_verify": {
                    "type": "boolean", "default": False,
                    "description": "Reparse the selected block on VERIFY and stop the batch if verification fails.",
                },
                "allow_disk_writes": {
                    "type": "boolean",
                    "default": False,
                    "description": "Explicitly allow SAVE, REVERT/DUPA and COPY to write data files",
                },
                "max_output_bytes": {
                    "type": "integer",
                    "minimum": 1024,
                    "maximum": 16777216,
                    "default": 1048576,
                },
            },
            "required": ["listfile", "commands"],
            "additionalProperties": False,
        },
        execute,
    )
    from .rico2_named import register as register_named
    register_named(registry)
