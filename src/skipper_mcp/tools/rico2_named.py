"""Typed entry points for common RICO2 workflows."""
import re
import shlex

from skipper_mcp.registry import ToolError
from .rico2 import execute


def _integer(args, key, minimum=0):
    value = args.get(key)
    if type(value) is not int or value < minimum:
        raise ToolError("{0} must be an integer >= {1}".format(key, minimum))
    return value


def _boolean(args, key, default=False):
    value = args.get(key, default)
    if type(value) is not bool:
        raise ToolError(key + " must be a boolean")
    return value


def _location(args):
    if not isinstance(args, dict):
        raise ToolError("arguments must be an object")
    return "set dba {0},{1}".format(_integer(args, "file_id", 1), _integer(args, "block_id"))


def _run(args, commands, *, edit=False, save=False):
    return execute({
        "listfile": args.get("listfile"), "commands": commands,
        "max_output_bytes": args.get("max_output_bytes", 1048576),
        "confirm_modifications": edit, "allow_disk_writes": save,
    }, strict_verify=True)


def inspect_block(args):
    commands = [_location(args), "show", "map"]
    structures = args.get("structures", [])
    allowed = {"kcbh", "ktbbh", "kdbh", "kdbt", "kdbr", "kdxle", "kdxbr",
               "kd_off", "index_entries", "tailchk"}
    if not isinstance(structures, list) or len(structures) > 100:
        raise ToolError("structures must be an array of up to 100 structures")
    for name in structures:
        if not isinstance(name, str):
            raise ToolError("structure must be a string")
        name = name.lower().strip()
        if name not in allowed and not re.fullmatch(r"(?:\*?(?:kdbr|kd_off)|\*index_entry)\[\d+\]", name):
            raise ToolError("unsupported RICO2 structure: " + name)
        commands.append("print " + name)
    if _boolean(args, "verify", True):
        commands.append("verify")
    return _run(args, commands)


def read_row(args):
    commands = [_location(args), "print *kdbr[{0}]".format(_integer(args, "row_slot"))]
    types = args.get("column_types")
    if types is not None:
        if not isinstance(types, str) or not re.fullmatch(r"[cnt]+", types):
            raise ToolError("column_types must contain only c, n or t")
        commands.append("examine /r" + types)
    return _run(args, commands)


def select_rows(args):
    location = _location(args)
    column = _integer(args, "column")
    value_type = args.get("value_type", "c")
    if value_type not in ("c", "n", "t"):
        raise ToolError("value_type must be c, n or t")
    value = args.get("value")
    if not isinstance(value, str) or not value or value != value.strip() or any(ch in value for ch in "\r\n"):
        raise ToolError("value must be non-empty without surrounding whitespace or newlines")
    try:
        shlex.split(value)
    except ValueError as exc:
        raise ToolError("value contains unsupported quoting; use rico2_read_row") from exc
    table = ""
    if args.get("table_number") is not None:
        table = "table {0} ".format(_integer(args, "table_number"))
    return _run(args, [location, "select {0}where col{1}={2}:{3}".format(table, column, value_type, value)])


def set_column(args):
    location = _location(args)
    row = _integer(args, "row_slot")
    column = _integer(args, "column")
    dry_run = _boolean(args, "dry_run", True)
    force = _boolean(args, "force")
    set_null = _boolean(args, "set_null")
    text = args.get("string_value")
    hex_value = args.get("hex_value")
    if sum((text is not None, hex_value is not None, set_null)) != 1:
        raise ToolError("pass exactly one of string_value, hex_value, or set_null=true")
    if text is not None:
        if not isinstance(text, str):
            raise ToolError("string_value must be a string")
        payload = text.encode("utf-8").hex()
    elif hex_value is not None:
        if not isinstance(hex_value, str):
            raise ToolError("hex_value must be a string")
        payload = re.sub(r"\s+", "", hex_value)
        if not re.fullmatch(r"[0-9a-fA-F]*", payload) or len(payload) % 2:
            raise ToolError("hex_value must contain complete hexadecimal byte pairs")
    else:
        payload = ""
    if len(payload) > 131070:
        raise ToolError("column value must contain at most 65535 bytes")
    literal = "NULL" if set_null else "X'{0}'".format(payload)
    commands = [location, "verify", "print *kdbr[{0}]".format(row),
                "set mode edit force" if force else "set mode edit",
                "set *kdbr[{0}].col{1} = {2}".format(row, column, literal),
                "print *kdbr[{0}]".format(row), "verify", "show dirty"]
    if not dry_run:
        commands.extend(["save", location, "verify", "print *kdbr[{0}]".format(row)])
    output = _run(args, commands, edit=True, save=not dry_run)
    return ("Preview only; data file unchanged.\n" if dry_run else "Saved and reloaded block.\n") + output


def register(registry):
    common = {
        "listfile": {"type": "string", "minLength": 1},
        "file_id": {"type": "integer", "minimum": 1},
        "block_id": {"type": "integer", "minimum": 0},
        "max_output_bytes": {"type": "integer", "minimum": 1024, "maximum": 16777216, "default": 1048576},
    }
    row = {"type": "integer", "minimum": 0, "description": "Zero-based row directory slot"}
    column = {"type": "integer", "minimum": 0, "description": "Zero-based column number"}

    def add(name, description, properties, required, handler):
        registry.register(name, description, {
            "type": "object", "properties": dict(common, **properties),
            "required": ["listfile", "file_id", "block_id"] + required,
            "additionalProperties": False,
        }, handler)

    add("rico2_inspect_block", "Read-only block map and verification; inspect heap, cluster, B-tree headers, physical slots or logical index_entries.", {
        "structures": {"type": "array", "maxItems": 100, "items": {"type": "string"},
                       "description": "Headers, kdbr[n], *kdbr[n], kd_off[n], *kd_off[n], index_entries or *index_entry[n]"},
        "verify": {"type": "boolean", "default": True},
    }, [], inspect_block)
    add("rico2_read_row", "Read a heap/cluster row; infer column values or supply c/n/t decoders for text/NUMBER/DATE.", {
        "row_slot": row, "column_types": {"type": "string", "pattern": "^[cnt]+$"},
    }, ["row_slot"], read_row)
    add("rico2_select_rows", "Find row slots matching one column in this block; optional table_number filters the zero-based kdbt table.", {
        "column": column, "value": {"type": "string", "minLength": 1},
        "value_type": {"type": "string", "enum": ["c", "n", "t"], "default": "c"},
        "table_number": {"type": "integer", "minimum": 0},
    }, ["column", "value"], select_rows)
    add("rico2_set_column", "Resize a heap/cluster member column on an offline copy. Use exactly one of string_value, hex_value or set_null=true. Preview with dry_run=true; dry_run=false saves and reloads. force skips only ITL/row-lock checks; structural checks remain. Cluster keys and row migration are unsupported.", {
        "row_slot": row, "column": column,
        "string_value": {"type": "string", "description": "UTF-8 text"},
        "hex_value": {"type": "string", "description": "Raw column bytes; complete hex pairs"},
        "set_null": {"type": "boolean", "default": False},
        "force": {"type": "boolean", "default": False},
        "dry_run": {"type": "boolean", "default": True},
    }, ["row_slot", "column"], set_column)
