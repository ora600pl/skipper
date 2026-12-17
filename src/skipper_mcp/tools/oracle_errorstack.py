"""Summarize Oracle call stacks without echoing trace or SQL text."""
from bisect import bisect_left
import hashlib
import re
import subprocess

from skipper_mcp.registry import ToolError
from skipper_mcp.tools._elf import binary_path, load
from skipper_mcp.tools.oracle_files import regular_path

_WINDOW = 2 << 20
_SINGLE = {"text": {"type": "string", "maxLength": 131072},
           "trace_file": {"type": "string", "description": "Absolute path of a local Oracle trace."},
           "trace_offset": {"type": "integer", "minimum": 0, "default": 0}}
TRACE_ARGS = {**_SINGLE, "traces": {"type": "array", "minItems": 1, "maxItems": 8,
              "items": {"type": "object", "properties": {**_SINGLE, "file": {"type": "string"}},
                        "additionalProperties": False}}}
_ERROR = re.compile(r"\bORA-(00600|07445)\b")
_FRAME = re.compile(r"([a-zA-Z_.$][\w.$]{0,255})(?:\(\))?\s*\+\s*(0[xX][0-9A-Fa-f]{1,16}|[0-9]{1,18})\b", re.ASCII)
_HEADER = re.compile(r"^[- ]*(?:(?:abridged )?call stack trace|short stack(?: dump)?)\b", re.I)


def _read(item):
    if ("text" in item) == ("trace_file" in item):
        raise ToolError("supply exactly one of text and trace_file per trace")
    if "text" in item:
        if "trace_offset" in item:
            raise ToolError("trace_offset applies only to trace_file")
        return item["text"], None
    path = regular_path(item["trace_file"])
    offset = item.get("trace_offset", 0)
    with path.open("rb") as stream:
        stream.seek(offset)
        chunk = stream.read(_WINDOW + 1)
    return chunk[:_WINDOW].decode("utf-8", "replace"), offset + _WINDOW if len(chunk) > _WINDOW else None


def _parse(text):
    errors, fallback, frames = [], [], []
    in_stack = False
    for raw in text.splitlines():
        line = raw.strip()[:4096]
        error = _ERROR.search(line)
        if error:
            if frames:
                break
            if error[0] not in errors:
                errors.append(error[0])
            if error[1] == "07445":
                match = _FRAME.search(line[error.end():])
                if match:
                    fallback = [match.groups()]
        if _HEADER.match(line):
            if frames:
                break
            in_stack = True
            line = _HEADER.sub("", line).lstrip(" -:")
        elif line.startswith("-----") and line.strip("- \t"):
            # The column headings in a full Oracle stack end in dashed rulers.
            if frames:
                break
            in_stack = False
        if not in_stack:
            continue
        # The second function on a detailed "calling ... entry" row is the callee.
        for part in line.split("<-"):
            match = _FRAME.match(part.strip())
            if match:
                frames.append(match.groups())
                if len(frames) > 128:
                    return errors, frames[:128], "stack", True
    source = "stack" if frames else "exception" if fallback else "none"
    return errors, frames or fallback, source, False


def _resolve(index, name, offset):
    symbols = index.symbols
    start = bisect_left(symbols, (name,))
    found = None
    frame = {"function": name, "offset_bytes": offset, "resolution": "unknown"}
    for pos in range(start, len(symbols)):
        symbol = symbols[pos]
        if symbol.name != name:
            break
        if symbol.type in ("FUNC", "IFUNC") and symbol.section != "UND":
            if found is not None:
                frame["resolution"] = "ambiguous"
                return frame
            found = symbol
    if found is not None:
        size = found.size_bytes
        frame.update(resolution="matched" if not size or offset < size else "outside_symbol_size",
                     size_bytes=size, section=found.section)
    return frame


def _source_lines(path, index, frames):
    if index.line_symbols is None:
        return "no_line_table"
    if index.info["elf_type"] == "ET_REL":
        return "relocatable_object"
    selected = [f for f in frames if f["resolution"] == "matched"]
    if not selected:
        return "no_matches"
    # Accept only source locations where the resolver confirms the function.
    # Binutils 2.30 on OL8 requires numeric input even for named functions.
    query = "".join(f"{index.line_symbols[f['function']] + f['offset_bytes']:x}\n" for f in selected)
    try:
        proc = subprocess.run(["/usr/bin/addr2line", "-f", "-e", str(path)], input=query,
                              capture_output=True, text=True, errors="replace", timeout=5,
                              env={"LC_ALL": "C", "DEBUGINFOD_URLS": ""})
    except (OSError, subprocess.TimeoutExpired):
        return "resolver_unavailable"
    lines = proc.stdout.splitlines()
    if proc.returncode or len(lines) != 2 * len(selected) or load(path) is not index:
        return "unresolved"
    for frame, name, location in zip(selected, lines[::2], lines[1::2]):
        if name == frame["function"] and not location.startswith("??"):
            frame["source"] = location[:512]
    return "resolved" if any("source" in f for f in selected) else "unresolved"


def analyze(args):
    if "traces" in args and any(k in args for k in _SINGLE):
        raise ToolError("use traces or a single input, never both")
    batch = args.get("traces", [args])
    results, groups = [], {}
    for number, item in enumerate(batch):
        text, next_offset = _read(item)
        errors, stack, source, truncated = _parse(text)
        path = binary_path(item.get("file", args.get("file")))
        current = load(path)
        frames = [_resolve(current, name, int(offset, 16 if offset.lower().startswith("0x") else 10))
                  for name, offset in stack]
        signature = None
        if frames:
            names = [f["function"] for f in frames]
            key = "\n".join(errors + [source] + names)
            signature = hashlib.sha256(key.encode()).hexdigest()
            groups.setdefault(signature, []).append(number)
        results.append({"input": number, "file": str(path), "sha256": current.info["sha256"],
                        "errors": errors, "frame_source": source, "frames": frames,
                        "frames_truncated": truncated, "next_trace_offset": next_offset,
                        "source_lookup": _source_lines(path, current, frames), "signature": signature})
    return {"incidents": results, "groups": [{"signature": key, "inputs": ids}
                                              for key, ids in groups.items()]}
