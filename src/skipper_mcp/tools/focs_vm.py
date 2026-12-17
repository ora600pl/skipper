import json
import os
import re
import signal
import subprocess

from skipper_mcp.registry import ToolError


_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kmgt]i?b?|b)?\s*$", re.I)
_UNITS = {
    None: 1,
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "m": 1024 ** 2,
    "mb": 1024 ** 2,
    "mib": 1024 ** 2,
    "g": 1024 ** 3,
    "gb": 1024 ** 3,
    "gib": 1024 ** 3,
    "t": 1024 ** 4,
    "tb": 1024 ** 4,
    "tib": 1024 ** 4,
}


def parse_size(value):
    if isinstance(value, bool):
        raise ToolError("memory_size must be a byte count or size such as 6G")
    if isinstance(value, int):
        if value <= 0:
            raise ToolError("memory_size must be positive")
        return value, True
    if not isinstance(value, str):
        raise ToolError("memory_size must be a byte count or size such as 6G")
    match = _SIZE_RE.match(value)
    if not match:
        raise ToolError("invalid memory_size: {0}".format(value))
    unit = match.group(2)
    unit = unit.lower() if unit else None
    size = int(float(match.group(1)) * _UNITS[unit])
    # A plain integer is an exact SysV byte count. Human units describe an SGA target.
    return size, unit is None


def mapped_sysv_segments(pid, maps_path=None):
    path = maps_path or "/proc/{0}/maps".format(pid)
    segments = {}
    try:
        with open(path, "r") as maps_file:
            for line in maps_file:
                if "/SYSV" not in line:
                    continue
                fields = line.split()
                start_text, end_text = fields[0].split("-", 1)
                shmid = int(fields[4])
                size = int(end_text, 16) - int(start_text, 16)
                segments[shmid] = segments.get(shmid, 0) + size
    except (IOError, OSError) as exc:
        raise ToolError("cannot read process maps for PID {0}: {1}".format(pid, exc))
    if not segments:
        raise ToolError("PID {0} has no mapped SysV shared-memory segments".format(pid))
    return segments


def resolve_memory_size(pid, requested=None, maps_path=None):
    segments = mapped_sysv_segments(pid, maps_path)
    sizes = sorted(set(segments.values()))
    if requested is None:
        return max(sizes), sizes

    target, exact = parse_size(requested)
    if target in sizes:
        return target, sizes
    if exact:
        raise ToolError(
            "memory_size {0} is not mapped by PID {1}; available SysV sizes: {2}".format(
                target, pid, ", ".join(str(size) for size in sizes)
            )
        )

    nearest = min(sizes, key=lambda size: abs(size - target))
    if abs(nearest - target) > max(16 * 1024 * 1024, int(target * 0.02)):
        raise ToolError(
            "no SysV segment is close to {0} bytes; available sizes: {1}".format(
                target, ", ".join(str(size) for size in sizes)
            )
        )
    return nearest, sizes


def _binary_path():
    configured = os.environ.get("FOCS_VM_BIN")
    if configured:
        return configured
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    return os.path.join(project_root, "tools", "focs_vm", "target", "release", "focs_vm")


def _run(command, timeout_seconds, max_output_bytes):
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            preexec_fn=os.setsid,
        )
    except OSError as exc:
        raise ToolError("cannot start focs_vm: {0}".format(exc))
    try:
        output = process.communicate(timeout=timeout_seconds)[0]
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            output = process.communicate(timeout=5)[0]
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            output = process.communicate()[0]
        raise ToolError(
            "focs_vm timed out after {0}s\n{1}".format(
                timeout_seconds, output[-max_output_bytes:].decode("utf-8", "replace")
            )
        )
    # focs_vm refreshes progress with carriage returns. Those updates are useful in
    # a terminal but can bury actual offsets and hex dumps in an MCP response.
    text = re.sub(r"\rScanned: \d+ %", "", output.decode("utf-8", "replace"))
    cleaned = text.encode("utf-8")
    if len(cleaned) > max_output_bytes:
        text = "[output truncated to last {0} bytes]\n".format(max_output_bytes) + cleaned[
            -max_output_bytes:
        ].decode("utf-8", "replace")
    if process.returncode != 0:
        raise ToolError("focs_vm exited with status {0}\n{1}".format(process.returncode, text))
    return text


def search(arguments):
    try:
        pid = int(arguments["pid"])
        pattern = arguments["pattern"]
    except (KeyError, TypeError, ValueError):
        raise ToolError("pid (integer) and pattern (string) are required")
    if pid <= 0 or not isinstance(pattern, str) or not pattern:
        raise ToolError("pid must be positive and pattern must be a non-empty string")

    pattern_type = arguments.get("pattern_type", "string")
    if pattern_type not in ("string", "hex"):
        raise ToolError("pattern_type must be 'string' or 'hex'")
    try:
        parallel = int(arguments.get("parallel", 4))
        buffer_size = int(arguments.get("buffer", 256))
        timeout_seconds = int(arguments.get("timeout_seconds", 900))
        max_output_bytes = int(arguments.get("max_output_bytes", 65536))
    except (TypeError, ValueError):
        raise ToolError("parallel, buffer, timeout_seconds and max_output_bytes must be integers")
    if parallel < 1 or parallel > 64:
        raise ToolError("parallel must be between 1 and 64")
    if buffer_size < 0 or buffer_size > 65536:
        raise ToolError("buffer must be between 0 and 65536")
    if timeout_seconds < 1 or timeout_seconds > 86400:
        raise ToolError("timeout_seconds must be between 1 and 86400")
    if max_output_bytes < 1024 or max_output_bytes > 1048576:
        raise ToolError("max_output_bytes must be between 1024 and 1048576")

    memory_size, available = resolve_memory_size(pid, arguments.get("memory_size"))
    binary = _binary_path()
    command = [binary, "--pid", str(pid), "--memory-size", str(memory_size)]
    if pattern_type == "string":
        encoded_pattern = " ".join("{0:02x}".format(byte) for byte in pattern.encode("utf-8"))
        command.extend(["--hex-pattern", encoded_pattern])
    else:
        command.extend(["--hex-pattern", pattern])
    command.extend(["--parallel", str(parallel), "--buffer", str(buffer_size)])
    if os.environ.get("SKIPPER_FOCS_USE_SUDO", "").lower() in ("1", "true", "yes"):
        command = ["sudo", "-n"] + command

    output = _run(command, timeout_seconds, max_output_bytes)
    header = "Resolved SysV segment: {0} bytes (mapped sizes: {1})\n".format(
        memory_size, ", ".join(str(size) for size in available)
    )
    return header + output


def watch(arguments):
    try:
        pid = int(arguments["pid"])
        address_input = arguments["address"]
        address = int(address_input, 0) if isinstance(address_input, str) else int(address_input)
        length = int(arguments["length"])
        seconds = int(arguments["duration_seconds"])
        interval = int(arguments.get("interval_ms", 500))
        max_events = int(arguments.get("max_events", 32))
        max_change_bytes = int(arguments.get("max_change_bytes", 64))
    except (KeyError, TypeError, ValueError):
        raise ToolError("pid, address, length and duration_seconds are required integers")
    bounds = (
        ("pid", pid, 1, 2**31 - 1),
        ("address", address, 1, 2**64 - 1),
        ("length", length, 1, 65536),
        ("duration_seconds", seconds, 1, 300),
        ("interval_ms", interval, 50, 5000),
        ("max_events", max_events, 1, 32),
        ("max_change_bytes", max_change_bytes, 1, 256),
    )
    for name, value, minimum, maximum in bounds:
        if isinstance(value, bool) or not minimum <= value <= maximum:
            raise ToolError("{0} must be between {1} and {2}".format(name, minimum, maximum))
    if address + length > 2**64:
        raise ToolError("watch address range overflows 64 bits")

    command = [
        _binary_path(), "--pid", str(pid), "--watch", str(address),
        "--watch-length", str(length), "--watch-seconds", str(seconds),
        "--watch-interval-ms", str(interval), "--watch-max-events", str(max_events),
        "--watch-max-change-bytes", str(max_change_bytes),
    ]
    if os.environ.get("SKIPPER_FOCS_USE_SUDO", "").lower() in ("1", "true", "yes"):
        command = ["sudo", "-n"] + command
    output = _run(command, seconds + 10, 1048576)
    try:
        records = [json.loads(line) for line in output.splitlines()]
    except ValueError:
        raise ToolError("focs_vm returned an invalid bounded-watch report")
    if not records or records[-1].get("type") != "summary":
        raise ToolError("focs_vm did not complete the bounded watch")
    return json.dumps({
        "pid": pid, "address": "0x{0:x}".format(address), "length": length,
        "duration_seconds": seconds, "interval_ms": interval,
        "events": records[:-1], "summary": records[-1],
    }, indent=2)


def register(registry):
    registry.register(
        "focs_vm",
        "Search a process' mapped SysV shared-memory segment (including an Oracle SGA) "
        "for a UTF-8 string or hexadecimal byte pattern. If memory_size is omitted, "
        "the largest mapped SysV segment is selected; values such as 6G are matched "
        "to the nearest actual Oracle segment size.",
        {
            "type": "object",
            "properties": {
                "pid": {"type": "integer", "minimum": 1, "description": "Oracle process PID, e.g. PMON"},
                "pattern": {"type": "string", "minLength": 1},
                "pattern_type": {"type": "string", "enum": ["string", "hex"], "default": "string"},
                "memory_size": {
                    "description": "Exact SysV bytes or an SGA target such as 6G; omit to use the largest segment",
                    "oneOf": [{"type": "integer", "minimum": 1}, {"type": "string"}],
                },
                "parallel": {"type": "integer", "minimum": 1, "maximum": 64, "default": 4},
                "buffer": {"type": "integer", "minimum": 0, "maximum": 65536, "default": 256,
                           "description": "Preview bytes per match. Use 0 to omit the matched contents."},
                "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 86400, "default": 900},
                "max_output_bytes": {"type": "integer", "minimum": 1024, "maximum": 1048576, "default": 65536},
            },
            "required": ["pid", "pattern"],
            "additionalProperties": False,
        },
        search,
    )
    registry.register(
        "focs_vm_watch",
        "Sample a selected Oracle SGA byte range with FOCS_VM for a bounded time. "
        "Return changed byte offsets and their before/after hex values. The entire range "
        "must fit in one writable SysV mapping of an Oracle server process. "
        "Sampling may miss changes that occur and revert between samples. "
        "The report identifies an SGA mapping, not its buffer-cache or shared-pool subregion.",
        {
            "type": "object",
            "properties": {
                "pid": {"type": "integer", "minimum": 1, "description": "Oracle process PID mapping the SGA"},
                "address": {"oneOf": [{"type": "integer", "minimum": 1}, {"type": "string"}],
                            "description": "Start virtual address, decimal integer or 0x-prefixed hex string"},
                "length": {"type": "integer", "minimum": 1, "maximum": 65536,
                           "description": "Number of bytes to sample within one SGA mapping"},
                "duration_seconds": {"type": "integer", "minimum": 1, "maximum": 300},
                "interval_ms": {"type": "integer", "minimum": 50, "maximum": 5000, "default": 500},
                "max_events": {"type": "integer", "minimum": 1, "maximum": 32, "default": 32},
                "max_change_bytes": {"type": "integer", "minimum": 1, "maximum": 256, "default": 64,
                                     "description": "Changed bytes with before/after values per event; omitted count is reported"},
            },
            "required": ["pid", "address", "length", "duration_seconds"],
            "additionalProperties": False,
        },
        watch,
    )
