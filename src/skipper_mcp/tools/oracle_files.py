"""Bounded diagnostic file transfer and managed ASM exports (no shell commands)."""
import base64
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.oracle_sysdba import _run_sqlplus_script


def integer(arguments, name, default, low=0, high=2**63-1):
    value = arguments.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ToolError("{0} must be an integer between {1} and {2}".format(name, low, high))
    return value


def regular_path(value):
    if not isinstance(value, str) or not value.startswith("/") or "\x00" in value:
        raise ToolError("file must be an absolute regular-file path")
    path = Path(value).resolve()
    try:
        if not path.is_file():
            raise ToolError("file is not a regular file: {0}".format(path))
    except OSError as exc:
        raise ToolError(str(exc))
    return path


def file_position(arguments):
    if "rba" not in arguments:
        return integer(arguments, "offset", 0), None
    if "offset" in arguments:
        raise ToolError("rba and offset are mutually exclusive")
    rba = arguments["rba"]
    if not isinstance(rba, str) or not re.fullmatch(r"[0-9a-fA-F]{1,8}\.[0-9a-fA-F]{1,8}\.[0-9a-fA-F]{1,4}", rba):
        raise ToolError("rba must be sequence.block.offset, all components hexadecimal")
    sequence, block, offset = [int(x, 16) for x in rba.split(".")]
    size = integer(arguments, "block_size", 512, 512, 4096)
    if size not in (512, 1024, 4096) or block < 2 or not 16 <= offset < size:
        raise ToolError("invalid RBA block/offset or block_size")
    return block * size + offset, (sequence, block, size)


def read_file(arguments):
    path = regular_path(arguments.get("file"))
    offset, rba = file_position(arguments)
    length = integer(arguments, "length", 65536, 1, 1048576)
    encoding = arguments.get("encoding", "base64")
    if encoding not in ("base64", "hex", "text"):
        raise ToolError("encoding must be base64, hex, or text")
    try:
        with path.open("rb") as source:
            metadata = os.fstat(source.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise ToolError("file must be regular")
            if rba:
                source.seek(rba[1] * rba[2])
                header = source.read(16)
                if len(header) != 16 or header[:2] != b"\x01\x22" or int.from_bytes(header[8:12], "little") != rba[0]:
                    raise ToolError("RBA sequence does not match the redo block")
            source.seek(offset)
            data = source.read(length)
    except OSError as exc:
        raise ToolError("file read failed: {0}".format(exc))
    content = (base64.b64encode(data).decode("ascii") if encoding == "base64" else
               data.hex() if encoding == "hex" else data.decode("utf-8", "replace"))
    return json.dumps({"file": str(path), "offset": offset, "bytes_read": len(data),
                       "next_offset": offset + len(data), "size_bytes": metadata.st_size,
                       "eof": offset + len(data) >= metadata.st_size, "encoding": encoding,
                       "data": content, "physical_bytes": True})


def trace_list(arguments):
    directory = arguments.get("directory")
    if directory is None:
        directory = _run_sqlplus_script(
            "whenever sqlerror exit sql.sqlcode\nset heading off\nset feedback off\nset pagesize 0\n"
            "select value from v$diag_info where name='Diag Trace';\nexit\n",
            "trace directory lookup", 30, 8192).strip()
    if not isinstance(directory, str) or not directory.startswith("/"):
        raise ToolError("directory must be absolute")
    limit = integer(arguments, "limit", 100, 1, 1000)
    after = arguments.get("after", "")
    if not isinstance(after, str) or "/" in after:
        raise ToolError("after must be a filename cursor")
    spid = arguments.get("spid")
    if spid is not None and (not isinstance(spid, (int, str)) or not str(spid).isdigit()):
        raise ToolError("spid must be numeric")
    try:
        paths = sorted(p for p in Path(directory).iterdir()
                       if p.name > after and p.suffix in (".trc", ".trm", ".log")
                       and p.is_file() and (spid is None or "_" + str(spid) + "." in p.name))
        files = [{"file": str(p), "name": p.name, "size_bytes": p.stat().st_size,
                  "mtime_ns": p.stat().st_mtime_ns} for p in paths[:limit]]
    except OSError as exc:
        raise ToolError("trace listing failed: {0}".format(exc))
    return json.dumps({"directory": directory, "files": files,
                       "next_after": files[-1]["name"] if len(paths) > limit else None})


def asm_export(arguments):
    source = arguments.get("source")
    if not isinstance(source, str) or not re.fullmatch(r"\+[A-Za-z0-9_./$#-]+", source) or ".." in source.split("/"):
        raise ToolError("source must be a single ASM file path beginning with +")
    timeout = integer(arguments, "timeout_seconds", 120, 1, 3600)
    root = Path(os.environ.get("SKIPPER_EXPORT_DIR", "/tmp/skipper-exports"))
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = Path(tempfile.mkdtemp(prefix="asm-", dir=str(root))) / "redo.bin"
    env = os.environ.copy()
    env["ORACLE_SID"] = env.get("SKIPPER_ASM_SID", "+ASM")
    if env.get("SKIPPER_ASM_HOME"):
        env["ORACLE_HOME"] = env["SKIPPER_ASM_HOME"]
    binary = env.get("ASMCMD_BIN") or str(Path(env.get("ORACLE_HOME", "")) / "bin/asmcmd")
    try:
        result = subprocess.run([binary, "cp", source, str(destination)], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        if result.returncode or not destination.is_file():
            raise ToolError("ASM export failed: {0}".format(result.stdout.decode("utf-8", "replace")[-4096:]))
        destination.chmod(0o600)
    except (OSError, subprocess.TimeoutExpired, ToolError) as exc:
        destination.unlink(missing_ok=True)
        destination.parent.rmdir()
        raise ToolError(str(exc))
    return json.dumps({"source": source, "file": str(destination), "size_bytes": destination.stat().st_size,
                       "next_tool": "oracle_file_read"})


def register(registry):
    registry.register("oracle_file_read", "Read a bounded page of physical bytes from a regular file. "
                      "Use successive next_offset values to download trace or redo without SSH. RBA is hexadecimal; "
                      "reads include physical continuation-block headers.",
                      {"type": "object", "properties": {
                          "file": {"type": "string"}, "offset": {"type": "integer", "minimum": 0},
                          "rba": {"type": "string"}, "block_size": {"type": "integer", "enum": [512, 1024, 4096]},
                          "length": {"type": "integer", "minimum": 1, "maximum": 1048576, "default": 65536},
                          "encoding": {"type": "string", "enum": ["base64", "hex", "text"], "default": "base64"}},
                       "required": ["file"], "additionalProperties": False}, read_file)
    registry.register("oracle_trace_list", "List diagnostic trace/log files with a filename cursor. "
                      "Defaults to V$DIAG_INFO Diag Trace; download files with oracle_file_read.",
                      {"type": "object", "properties": {"directory": {"type": "string"},
                          "after": {"type": "string"}, "spid": {"type": "integer", "minimum": 1},
                          "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100}},
                       "additionalProperties": False}, trace_list)
    registry.register("oracle_asm_export", "Copy one ASM file into a unique managed regular-file export. "
                      "The source is read-only; use the returned file with oracle_file_read or redo tools. "
                      "Exports persist in SKIPPER_EXPORT_DIR until removed by the administrator.",
                      {"type": "object", "properties": {"source": {"type": "string"},
                          "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 3600, "default": 120}},
                       "required": ["source"], "additionalProperties": False}, asm_export)
