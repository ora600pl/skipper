import json
import os
import tempfile

from skipper_mcp.registry import ToolError
from skipper_mcp.tools._external import run_external
from skipper_mcp.tools.focs_vm import resolve_memory_size


_ACTIONS = (
    "consolidate_objects_from_files",
    "extract_data_from_files",
    "consolidate_objects_from_memory",
    "visualize_buffers",
    "decode_value",
    "recover_plsql_from_redo",
)
_NATIVE = {
    "consolidate objects": "consolidate_objects_from_files",
    "extract data from file": "extract_data_from_files",
    "consolidate objects from memory": "consolidate_objects_from_memory",
    "visualize buffers": "visualize_buffers",
    "recover plsql from redo": "recover_plsql_from_redo",
}


def _binary_path():
    configured = os.environ.get("RICO3_BIN")
    if configured:
        return configured
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    return os.path.join(project_root, "tools", "rico3", "target", "release", "rico3")


def _integer(arguments, name, default, minimum, maximum):
    try:
        value = int(arguments.get(name, default))
    except (TypeError, ValueError):
        raise ToolError("{0} must be an integer".format(name))
    if value < minimum or value > maximum:
        raise ToolError("{0} must be between {1} and {2}".format(name, minimum, maximum))
    return value


def _path(value, name, regular_file=False, directory=False):
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ToolError("{0} must be a non-empty path".format(name))
    resolved = os.path.abspath(os.path.expanduser(value))
    if regular_file and not os.path.isfile(resolved):
        raise ToolError("{0} does not exist or is not a regular file: {1}".format(name, resolved))
    if directory and not os.path.isdir(resolved):
        raise ToolError("{0} does not exist or is not a directory: {1}".format(name, resolved))
    return resolved


def _workdir(arguments, require_writable):
    workdir = _path(arguments.get("workdir"), "workdir", directory=True)
    if require_writable and not os.access(workdir, os.W_OK):
        raise ToolError("workdir is not writable: {0}".format(workdir))
    return workdir


def _files(value, name):
    if not isinstance(value, list) or not value:
        raise ToolError("{0} must be a non-empty array of paths".format(name))
    if len(value) > 1000:
        raise ToolError("{0} must contain at most 1000 paths".format(name))
    return [_path(item, "{0} item".format(name), regular_file=True) for item in value]


def _relative_files(value, workdir):
    if not isinstance(value, list) or not value:
        raise ToolError("data_files must be a non-empty array of paths")
    if len(value) > 1000:
        raise ToolError("data_files must contain at most 1000 paths")
    relative = []
    for item in value:
        source = _path(
            os.path.join(workdir, item) if isinstance(item, str) else item,
            "data_files item",
            regular_file=True,
        )
        try:
            common = os.path.commonpath((os.path.realpath(workdir), os.path.realpath(source)))
        except ValueError:
            common = ""
        if common != os.path.realpath(workdir) or os.path.commonpath((workdir, source)) != workdir:
            raise ToolError("extract input must be inside workdir: {0}".format(source))
        relative.append(os.path.relpath(source, workdir))
    return relative


def _require_writes(arguments):
    allowed = arguments.get("allow_disk_writes", False)
    if not isinstance(allowed, bool):
        raise ToolError("allow_disk_writes must be a boolean")
    if not allowed:
        raise ToolError(
            "this RICO3 action appends recovery artifacts; set allow_disk_writes=true"
        )


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ToolError("duplicate key in RICO3 parameter file")
        result[key] = value
    return result


def _from_param_file(arguments):
    """Translate a native JSON request into the normal typed validation path."""
    if set(arguments) - {"param_file", "parallel", "timeout_seconds", "max_output_bytes", "allow_disk_writes"}:
        raise ToolError("param_file cannot be combined with inline action parameters")
    path = _path(arguments["param_file"], "param_file", regular_file=True)
    try:
        with open(path, "rb") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise ToolError("param_file exceeds 1 MiB")
        params = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_pairs)
    except (OSError, ValueError, RecursionError) as exc:
        raise ToolError("cannot read RICO3 parameter file: " + str(exc)) from exc
    if not isinstance(params, dict) or set(params) - {"action", "workdir", "data_files", "redo"}:
        raise ToolError("unsupported RICO3 parameter file fields")
    native = params.get("action")
    if not isinstance(native, str) or native not in _NATIVE:
        raise ToolError("unknown RICO3 parameter file action")
    action = _NATIVE[native]
    request = dict(arguments, action=action)
    del request["param_file"]
    base = os.path.dirname(path)
    files = params.get("data_files")
    workdir = params.get("workdir")
    if not isinstance(workdir, str) or not workdir.strip() or "\x00" in workdir:
        raise ToolError("param_file requires a workdir")
    request["workdir"] = os.path.join(base, workdir)
    if not isinstance(files, list) or not 1 <= len(files) <= 1000 or not all(
            isinstance(v, str) and v.strip() and "\x00" not in v for v in files):
        raise ToolError("param_file requires a non-empty data_files string array")
    if action == "recover_plsql_from_redo":
        request["redo"] = params.get("redo")
    elif params.get("redo") is not None:
        raise ToolError("redo is only supported for PL/SQL redo recovery")
    if action == "consolidate_objects_from_memory":
        if len(files) != 2 or not all(s.isascii() and s.isdecimal() and len(s) <= 20 for s in files):
            raise ToolError("invalid native memory parameters")
        request.update(pid=int(files[0]), memory_size=int(files[1]))
    elif action == "visualize_buffers":
        if len(files) != 3 or not all(s.isascii() and s.isdecimal() and len(s) <= 10 for s in files[1:]):
            raise ToolError("invalid native visualization parameters")
        request.update(addresses_file=os.path.join(base, files[0]), object_id=int(files[1]), pid=int(files[2]))
    elif action == "extract_data_from_files":
        request["data_files"] = files
    elif action == "recover_plsql_from_redo":
        request["data_files"] = [os.path.join(request["workdir"], item) for item in files]
    else:
        request["data_files"] = [os.path.join(base, item) for item in files]
    return request


def _redo_options(value):
    if not isinstance(value, dict):
        raise ToolError("redo must be an object")
    bounds = {
        "source_object_id": (1, 4294967295),
        "source_data_object_id": (1, 4294967295),
        "container_id": (0, 4294967295),
        "start_scn": (0, 18446744073709551615),
        "end_scn": (0, 18446744073709551615),
        "max_images": (1, 1000000),
    }
    if set(value) - set(bounds) - {"object_ids", "output_dir"}:
        raise ToolError("unsupported redo option")
    options = dict(value)
    for key, (minimum, maximum) in bounds.items():
        if key not in options and key not in ("source_object_id", "source_data_object_id", "container_id"):
            continue
        item = options.get(key)
        if type(item) is not int or not minimum <= item <= maximum:
            raise ToolError("redo.{0} must be an integer between {1} and {2}".format(key, minimum, maximum))
    ids = options.get("object_ids", [])
    if not isinstance(ids, list) or len(ids) > 1000 or any(
        type(item) is not int or not 1 <= item <= 4294967295 for item in ids
    ):
        raise ToolError("redo.object_ids must be an array of up to 1000 positive object IDs")
    if options.get("start_scn", 0) > options.get("end_scn", 18446744073709551615):
        raise ToolError("redo.start_scn exceeds end_scn")
    output = options.setdefault("output_dir", "plsql-recovery")
    if not isinstance(output, str) or output in ("", ".", "..") or any(
        char in output for char in ("/", "\\", "\x00")
    ):
        raise ToolError("redo.output_dir must be a new directory name inside workdir")
    return options


def _params(arguments, action):
    if action == "recover_plsql_from_redo":
        _require_writes(arguments)
        workdir = _workdir(arguments, True)
        options = _redo_options(arguments.get("redo"))
        if os.path.lexists(os.path.join(workdir, options["output_dir"])):
            raise ToolError("redo.output_dir already exists; choose a new directory")
        return {
            "action": "recover plsql from redo", "workdir": workdir,
            "data_files": _files(arguments.get("data_files"), "data_files"),
            "redo": options,
        }, False

    if action == "consolidate_objects_from_files":
        _require_writes(arguments)
        workdir = _workdir(arguments, True)
        data_files = _files(arguments.get("data_files"), "data_files")
        return {
            "action": "consolidate objects",
            "workdir": workdir,
            "data_files": data_files,
        }, False

    if action == "extract_data_from_files":
        _require_writes(arguments)
        workdir = _workdir(arguments, True)
        data_files = _relative_files(arguments.get("data_files"), workdir)
        return {
            "action": "extract data from file",
            "workdir": workdir,
            "data_files": data_files,
        }, False

    if action == "consolidate_objects_from_memory":
        _require_writes(arguments)
        workdir = _workdir(arguments, True)
        pid = _integer(arguments, "pid", None, 1, 2147483647)
        memory_size, unused = resolve_memory_size(pid, arguments.get("memory_size"))
        return {
            "action": "consolidate objects from memory",
            "workdir": workdir,
            "data_files": [str(pid), str(memory_size)],
        }, True

    if action == "visualize_buffers":
        addresses_file = _path(
            arguments.get("addresses_file"), "addresses_file", regular_file=True
        )
        object_id = _integer(arguments, "object_id", None, 0, 4294967295)
        pid = _integer(arguments, "pid", None, 1, 2147483647)
        return {
            "action": "visualize buffers",
            "workdir": tempfile.gettempdir(),
            "data_files": [addresses_file, str(object_id), str(pid)],
        }, True

    raise ToolError("action does not use a parameter file: {0}".format(action))


def _run_with_params(command, params, timeout_seconds, max_output_bytes):
    handle = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", suffix=".json", prefix="skipper-rico3-", delete=False
    )
    try:
        json.dump(params, handle)
        handle.close()
        command.extend(["--param-file", handle.name])
        return run_external(command, "rico3", timeout_seconds, max_output_bytes)
    finally:
        try:
            os.unlink(handle.name)
        except OSError:
            pass


def execute(arguments):
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")
    if "param_file" in arguments:
        arguments = _from_param_file(arguments)
    action = arguments.get("action")
    if action not in _ACTIONS:
        raise ToolError("action must be one of: {0}".format(", ".join(_ACTIONS)))

    parallel = _integer(arguments, "parallel", 2, 1, 64)
    timeout_seconds = _integer(arguments, "timeout_seconds", 1800, 1, 86400)
    max_output_bytes = _integer(
        arguments, "max_output_bytes", 1048576, 1024, 16 * 1024 * 1024
    )
    command = [_binary_path(), "--parallel", str(parallel)]

    if action == "decode_value":
        value_hex = arguments.get("value_hex")
        if not isinstance(value_hex, str) or not value_hex.strip():
            raise ToolError("value_hex must be a non-empty hexadecimal string")
        try:
            normalized_hex = bytes.fromhex(value_hex).hex()
        except ValueError:
            raise ToolError("value_hex must contain complete hexadecimal bytes")
        command.extend(["--manual-string", normalized_hex])
        output = run_external(command, "rico3", timeout_seconds, max_output_bytes)
        return output or "<no output>"

    params, needs_process_access = _params(arguments, action)
    if needs_process_access and os.environ.get(
        "SKIPPER_RICO3_USE_SUDO", ""
    ).lower() in ("1", "true", "yes"):
        command = ["sudo", "-n"] + command
    output = _run_with_params(command, params, timeout_seconds, max_output_bytes)
    if action in ("consolidate_objects_from_files", "extract_data_from_files",
                  "consolidate_objects_from_memory", "recover_plsql_from_redo"):
        directory = params["workdir"]
        if action == "recover_plsql_from_redo":
            directory = os.path.join(directory, params["redo"]["output_dir"])
        header = "RICO3 action completed. Recovery directory: {0}.".format(
            directory
        )
        return header + ("\n" + output if output else "")
    if output:
        return "RICO3 action completed.\n" + output
    if action == "visualize_buffers":
        return "RICO3 visualization completed with no matching buffer markers."
    return "RICO3 action completed."


def register(registry):
    registry.register(
        "rico3",
        "Run a validated RICO3 Oracle block-recovery action: consolidate supported "
        "objects from files or process memory, extract recovered rows, visualize "
        "buffer headers, decode one Oracle value, or recover PL/SQL before/after "
        "source images from offline redo copies. Use inline action parameters or a "
        "native param_file. Recovery writes artifacts in workdir "
        "and requires allow_disk_writes=true. Redo images do not prove commit status "
        "or complete source; use one database/incarnation/thread per run.",
        {
            "type": "object",
            "properties": {
                "param_file": {
                    "type": "string", "minLength": 1,
                    "description": "Native RICO3 JSON file (up to 1 MiB) instead of inline action fields. "
                                   "Pass write consent separately in this MCP call.",
                },
                "action": {
                    "type": "string",
                    "enum": list(_ACTIONS),
                },
                "workdir": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Existing recovery directory used for .dat, .csv and log artifacts",
                },
                "data_files": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 1000,
                    "items": {"type": "string", "minLength": 1},
                    "description": "Input datafiles; extraction inputs must be inside workdir",
                },
                "pid": {"type": "integer", "minimum": 1},
                "memory_size": {
                    "description": "Exact SysV bytes or a target such as 6G; omit to use the largest mapping",
                    "oneOf": [
                        {"type": "integer", "minimum": 1},
                        {"type": "string", "minLength": 1},
                    ],
                },
                "addresses_file": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Text file containing buffer-header addresses in hexadecimal",
                },
                "object_id": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 4294967295,
                },
                "value_hex": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Hexadecimal Oracle value for decode_value",
                },
                "redo": {
                    "type": "object",
                    "description": "Required by recover_plsql_from_redo; identifiers must come from the source database",
                    "properties": {
                        "source_object_id": {"type": "integer", "minimum": 1, "maximum": 4294967295},
                        "source_data_object_id": {"type": "integer", "minimum": 1, "maximum": 4294967295},
                        "container_id": {"type": "integer", "minimum": 0, "maximum": 4294967295},
                        "object_ids": {"type": "array", "maxItems": 1000, "items": {"type": "integer", "minimum": 1, "maximum": 4294967295}},
                        "start_scn": {"type": "integer", "minimum": 0, "maximum": 18446744073709551615},
                        "end_scn": {"type": "integer", "minimum": 0, "maximum": 18446744073709551615},
                        "max_images": {"type": "integer", "minimum": 1, "maximum": 1000000, "default": 1000000},
                        "output_dir": {"type": "string", "minLength": 1, "default": "plsql-recovery", "description": "New directory name inside workdir; existing output is never overwritten"},
                    },
                    "required": ["source_object_id", "source_data_object_id", "container_id"],
                    "additionalProperties": False,
                },
                "parallel": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 64,
                    "default": 2,
                },
                "allow_disk_writes": {
                    "type": "boolean",
                    "default": False,
                    "description": "Required for actions that append recovery artifacts",
                },
                "timeout_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 86400,
                    "default": 1800,
                },
                "max_output_bytes": {
                    "type": "integer",
                    "minimum": 1024,
                    "maximum": 16777216,
                    "default": 1048576,
                },
            },
            "oneOf": [{"required": ["action"]}, {"required": ["param_file"]}],
            "additionalProperties": False,
        },
        execute,
    )
