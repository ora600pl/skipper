"""Paginated offline ELF reports for the Skipper MCP server."""
from collections import Counter
import itertools
import json
import re
import subprocess
import threading

from skipper_mcp.registry import ToolError
from skipper_mcp.tools._elf import SYMBOL_TYPES, binary_path, load
from skipper_mcp.tools.oracle_errorstack import analyze, TRACE_ARGS

FILE = {"type": "string", "description": "Absolute ELF path. Defaults to ORACLE_BIN or ORACLE_HOME/bin/oracle."}
PAGE = {"offset": {"type": "integer", "minimum": 0, "default": 0},
        "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50}}
PREFIX = {"type": "string", "maxLength": 128}
SIZE = {"type": "integer", "minimum": 0}
SHA256 = {"type": "string", "pattern": "^[a-fA-F0-9]{64}$"}
PATCH_ID = {"type": "integer", "minimum": 1}
PATCH_CONTEXT = {
    "type": "object", "description": "Optional snapshot for this SHA-256. Supply inventory IDs and "
    "the latest DBA_REGISTRY_SQLPATCH row per patch in one database/container.",
    "additionalProperties": False, "required": ["sha256", "inventory_patch_ids", "sqlpatch"],
    "properties": {
        "sha256": SHA256,
        "inventory_patch_ids": {"type": "array", "items": PATCH_ID, "maxItems": 512},
        "sqlpatch": {"type": "array", "maxItems": 512, "items": {
            "type": "object", "additionalProperties": False, "required": ["patch_id", "action", "status"],
            "properties": {"patch_id": PATCH_ID, "action": {"type": "string", "enum": ["APPLY", "ROLLBACK"]},
                           "status": {"type": "string", "enum": ["SUCCESS", "WITH ERRORS"]}}}}}}
# Bound simultaneous large symbol comparisons on the threaded HTTP server.
_capacity = threading.BoundedSemaphore(2)


def _result(items, start, total):
    end = start + len(items)
    return {"items": items, "total": total, "offset": start, "next_offset": end if end < total else None}


def _identity(index):
    return {k: index.info[k] for k in ("sha256", "build_id", "machine", "elf_class", "symbol_table")}


def info(index, args):
    return index.info


def sections(index, args):
    start = args.get("offset", 0)
    items = index.sections[start:start + args.get("limit", 50)]
    return {**_identity(index), **_result(items, start, len(index.sections))}


def _regex_names(symbols, pattern):
    # Keep user-supplied EREs out of Python's request thread and bound runtime.
    try:
        proc = subprocess.run(["/usr/bin/grep", "-E", "-e", pattern],
                              input="".join(s.name + "\n" for s in symbols).encode(),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5,
                              env={"LC_ALL": "C"})
    except subprocess.TimeoutExpired as exc:
        raise ToolError("symbol regex exceeded 5 seconds") from exc
    if proc.returncode not in (0, 1):
        raise ToolError("invalid symbol regex: " + proc.stderr[:256].decode("utf-8", "replace"))
    return set(proc.stdout.decode().split("\n"))


def symbols(index, args):
    low, high = args.get("min_size", 0), args.get("max_size", 2**64 - 1)
    if low > high:
        raise ToolError("min_size must not exceed max_size")
    prefix, kind, name = args.get("prefix", ""), args.get("type"), args.get("name")
    selected = _regex_names(index.symbols, args["regex"]) if "regex" in args else None
    start, limit = args.get("offset", 0), args.get("limit", 50)
    items, total = [], 0
    for s in index.symbols:
        if ((name is not None and name != s.name) or (prefix and not s.name.startswith(prefix))
                or (kind and kind != s.type) or not low <= s.size_bytes <= high
                or (selected is not None and s.name not in selected)):
            continue
        if start <= total < start + limit:
            items.append(s._asdict())
        total += 1
    return {**_identity(index), **_result(items, start, total)}


def hardening(index, args):
    report = {**_identity(index), **index.hardening,
              "scope": "ELF declarations and imported names only. Runtime enforcement and coverage are unknown."}
    expected = args.get("expected_sha256")
    if expected is not None:
        report["sha256_matches"] = expected.lower() == index.info["sha256"]
    if "approved_paths" in args:
        approved = args["approved_paths"]
        # No shell expansion, filesystem lookups or assumptions about $ORIGIN.
        report["search_paths_match"] = all(
            path in approved for key in ("rpath", "runpath")
            for value in report[key] for path in value.split(":"))
    return report


def _functions(index, prefix, totals):
    functions = (s for s in index.symbols if s.type in ("FUNC", "IFUNC") and s.section != "UND"
                 and s.name.startswith(prefix))
    for name, group in itertools.groupby(functions, key=lambda s: s.name):
        sizes = sorted(s.size_bytes for s in group)
        totals["functions"] += len(sizes)
        totals["declared_bytes"] += sum(sizes)
        yield name, sizes


def _changes(left, right):
    a, b = next(left, None), next(right, None)
    while a or b:
        if not b or (a and a[0] < b[0]):
            yield a[0], "removed", a[1], []
            a = next(left, None)
        elif not a or b[0] < a[0]:
            yield b[0], "added", [], b[1]
            b = next(right, None)
        else:
            if a[1] != b[1]:
                yield a[0], "changed", a[1], b[1]
            a, b = next(left, None), next(right, None)


def _section_totals(index):
    totals = Counter()
    for section in index.sections:
        totals[section["name"]] += section["size_bytes"]
    return totals


def _patch_context(snapshot, digest):
    """Keep SQL outcomes distinct from inventory membership. Not every patch has SQL."""
    inventory = set(snapshot["inventory_patch_ids"])
    sql = {}
    if snapshot["sha256"].lower() != digest:
        raise ToolError("patch snapshot SHA-256 does not match the selected ELF")
    for row in snapshot["sqlpatch"]:
        key = row["patch_id"]
        if key in sql:
            raise ToolError("supply only the latest SQL action per patch ID and container")
        sql[key] = row
    return [{"patch_id": key, "in_inventory": key in inventory,
             "latest_sql_action": sql.get(key, {}).get("action"),
             "latest_sql_status": sql.get(key, {}).get("status")}
            for key in sorted(inventory | sql.keys())]


def compare(before, args):
    path = binary_path(args["other_file"])
    after = load(path)
    left, right = before.info, after.info
    dependencies = set(left["needed"]), set(right["needed"])
    a, b = _section_totals(before), _section_totals(after)
    section_diff = [{"name": n, "before_bytes": a.get(n), "after_bytes": b.get(n)}
                    for n in sorted(a.keys() | b.keys()) if a.get(n) != b.get(n)]
    report = {"other_file": str(path), "before": left, "after": right,
              "identical": left["sha256"] == right["sha256"],
              "same_architecture": all(left[k] == right[k] for k in ("machine", "elf_class", "byte_order")),
              "needed_added": sorted(dependencies[1] - dependencies[0]),
              "needed_removed": sorted(dependencies[0] - dependencies[1]),
              "hardening_changes": {k: [v, after.hardening[k]] for k, v in before.hardening.items()
                                    if v != after.hardening[k]},
              "section_changes": section_diff[:100], "section_change_count": len(section_diff)}
    for key, build in (("before_patches", left), ("after_patches", right)):
        if key in args:
            report[key] = _patch_context(args[key], build["sha256"])
    if not left["symbol_table"] or not right["symbol_table"]:
        return dict(report, function_changes=None, reason="Missing symbol table")
    start, limit = args.get("offset", 0), args.get("limit", 50)
    counts, items, total = Counter(), [], 0
    prefix = args.get("prefix", "")
    old_stats = {"functions": 0, "declared_bytes": 0}
    new_stats = old_stats.copy()
    for name, change, old, new in _changes(_functions(before, prefix, old_stats),
                                           _functions(after, prefix, new_stats)):
        counts[change] += 1
        if start <= total < start + limit:
            items.append(dict(name=name, change=change, before_count=len(old), after_count=len(new),
                              before_bytes=sum(old), after_bytes=sum(new)))
        total += 1
    report["function_changes"] = {**_result(items, start, total), "counts": dict(counts),
                                  "prefix": prefix, "before": old_stats, "after": new_stats,
                                  "same_table_type": left["symbol_table"] == right["symbol_table"],
                                  "scope": "Names and declared sizes of visible defined functions only."}
    return report


def _validate_value(key, value, spec):
    kind = spec["type"]
    if kind == "object":
        _validate(value, spec["properties"], spec.get("required", ()))
    elif kind == "array":
        if not isinstance(value, list) or not spec.get("minItems", 0) <= len(value) <= spec["maxItems"]:
            raise ToolError("invalid list for " + key)
        for item in value:
            _validate_value(key, item, spec["items"])
    elif kind == "integer":
        if type(value) is not int or not spec["minimum"] <= value <= spec.get("maximum", 2**63 - 1):
            raise ToolError("invalid integer for " + key)
    elif kind == "string":
        if (not isinstance(value, str) or not value or "\x00" in value or
                len(value) > spec.get("maxLength", 4096) or
                ("enum" in spec and value not in spec["enum"]) or
                ("pattern" in spec and not re.fullmatch(spec["pattern"], value))):
            raise ToolError("invalid value for " + key)


def _validate(args, properties, required):
    if not isinstance(args, dict) or args.keys() - properties.keys() or not set(required) <= args.keys():
        raise ToolError("missing or unexpected arguments, see tools/list")
    for key, value in args.items():
        _validate_value(key, value, properties[key])


def _add(registry, name, description, function, fields=None, required=()):
    properties = {"file": FILE, **(fields or {})}

    def handle(args):
        _validate(args, properties, required)
        with _capacity:
            try:
                if function is analyze:
                    return json.dumps(analyze(args))
                path = binary_path(args.get("file"))
                return json.dumps({"file": str(path), **function(load(path), args)})
            except (OSError, OverflowError, RuntimeError, UnicodeError) as exc:
                raise ToolError("ELF diagnostic failed: " + str(exc)) from exc

    registry.register(name, description, {"type": "object", "properties": properties,
                      "additionalProperties": False, "required": list(required)}, handle)


def register(registry):
    _add(registry, "elf_info", "Identify an ELF file by SHA-256, Build ID, ABI, compiler comments, "
         "debug sections, dependencies and symbol counts. Never executes it.", info)
    _add(registry, "elf_sections", "Page through ELF sections, flags, alignment and byte sizes "
         "in the file and allocated image.", sections, PAGE)
    _add(registry, "elf_symbols", "List named ELF symbols in name order. Filters combine by AND. "
         "Sizes are bytes. Prefer SYMTAB, fall back to DYNSYM.", symbols,
         {**PAGE, "name": {"type": "string"}, "prefix": PREFIX,
          "regex": {"type": "string", "maxLength": 128, "description": "POSIX extended regex (C locale)"},
          "type": {"type": "string", "enum": [*SYMBOL_TYPES.values(), "OTHER"]},
          "min_size": SIZE, "max_size": SIZE})
    _add(registry, "elf_hardening_report", "Audit static protection declarations and import evidence. "
         "Optionally compare SHA-256 and literal loader search paths against a trusted baseline.", hardening,
         {"expected_sha256": SHA256,
          "approved_paths": {"type": "array", "maxItems": 64, "items": {"type": "string"}}})
    _add(registry, "oracle_elf_compare", "Compare two builds by metadata, sections, dependencies, "
         "hardening and paged function name/size differences. Prefix filters functions only.", compare,
         {"other_file": {"type": "string", "description": "Absolute path of the second ELF."},
          "prefix": PREFIX, "before_patches": PATCH_CONTEXT, "after_patches": PATCH_CONTEXT,
          **PAGE}, ("other_file",))
    _add(registry, "oracle_errorstack_analyze", "Group Oracle ORA-00600/07445 stacks by ordered function "
         "names and resolve against the matching ELF. Provide text, trace_file or a batch in traces.", analyze,
         TRACE_ARGS)
