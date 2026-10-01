import atexit
import json
import os
import re
import select
import signal
import subprocess
import threading
import tempfile
import time
import uuid

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.oracle_view import _sqlplus_path
from skipper_mcp.tools.oracle_container import CONTAINER_SCHEMA, container_sql


_SYMBOL_PATTERN = r"[A-Za-z_$][A-Za-z0-9_.$@]*"
_OFFSET_PATTERN = r"(?:0[xX][0-9A-Fa-f]+|[0-9]+)"
_BREAKPOINT_PATTERN = (
    r"^(?:{0}(?:\+{1})?|0[xX][0-9A-Fa-f]+)$".format(_SYMBOL_PATTERN, _OFFSET_PATTERN)
)
_GDB_EXPRESSION_PATTERN = r"^[A-Za-z0-9_$@.+\-*/%&|^~!<>=?:(),\[\]{} \t]+$"
_CONVENIENCE_VARIABLE_PATTERN = r"^\$?[A-Za-z_][A-Za-z0-9_]*$"
_SYMBOL = re.compile(r"^{0}$".format(_SYMBOL_PATTERN))
_BREAKPOINT = re.compile(_BREAKPOINT_PATTERN)
_GDB_EXPRESSION = re.compile(_GDB_EXPRESSION_PATTERN)
_GDB_ASSIGNMENT = re.compile(r"(?<![=!<>])=(?!=)")
_CONVENIENCE_VARIABLE = re.compile(_CONVENIENCE_VARIABLE_PATTERN)
_GDB_REGISTER_VARIABLE = re.compile(
    r"^(?:pc|sp|fp|lr|cpsr|eflags|rflags|"
    r"x(?:[0-9]|[12][0-9]|30)|w(?:[0-9]|[12][0-9]|30)|"
    r"v(?:[0-9]|[12][0-9]|3[01])|q(?:[0-9]|[12][0-9]|3[01])|"
    r"r(?:[abcd]x|[sd]i|[sb]p|ip|[89]|1[0-5]))$",
    re.IGNORECASE,
)
_SESSION_ID = re.compile(r"^[0-9a-f]{12}$")
_SID_SPID = re.compile(r"SKIPPER_IDS:([0-9]+):([0-9]+)")
_PROMPT = re.compile(r"\(gdb\)\s*$", re.M)
_BREAK_CREATED = re.compile(r"\bBreakpoint\s+[0-9]+\b", re.I)
_BREAK_HIT = re.compile(r"(?:Breakpoint|Temporary breakpoint)\s+[0-9]+,", re.I)

_PRINT_FORMATS = {
    "natural": "",
    "hex": "x",
    "signed": "d",
    "unsigned": "u",
    "octal": "o",
    "binary": "t",
    "address": "a",
    "char": "c",
    "float": "f",
}
_MEMORY_FORMATS = {
    "hex": "x",
    "signed": "d",
    "unsigned": "u",
    "octal": "o",
    "binary": "t",
    "address": "a",
    "char": "c",
    "float": "f",
    "string": "s",
    "instruction": "i",
}
_MEMORY_UNITS = {"byte": "b", "halfword": "h", "word": "w", "giant": "g"}
_STOPPED_STATES = (
    "breakpoint_armed_process_stopped",
    "breakpoint_hit",
    "process_stopped_unknown",
)


def _positive_int(arguments, name, default, maximum):
    try:
        value = int(arguments.get(name, default))
    except (TypeError, ValueError):
        raise ToolError("{0} must be an integer".format(name))
    if value < 1 or value > maximum:
        raise ToolError("{0} must be between 1 and {1}".format(name, maximum))
    return value


def _process_command(binary, arguments, use_sudo_env):
    command = [binary] + list(arguments)
    if os.environ.get(use_sudo_env, "").lower() in ("1", "true", "yes", "on"):
        command = ["sudo", "-n"] + command
    return command


class _InteractiveProcess(object):
    def __init__(self, command, label):
        self.label = label
        try:
            self.process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                preexec_fn=os.setsid,
                bufsize=0,
            )
        except OSError as exc:
            raise ToolError("cannot start {0}: {1}".format(label, exc))
        self._pending = b""
        self.output_log = None

    def write(self, text):
        if self.process.poll() is not None:
            raise ToolError("{0} exited with status {1}".format(self.label, self.process.returncode))
        try:
            self.process.stdin.write(text.encode("utf-8"))
            self.process.stdin.flush()
        except (IOError, OSError) as exc:
            raise ToolError("cannot write to {0}: {1}".format(self.label, exc))

    def read_until(self, predicate, timeout_seconds, max_output_bytes=1024 * 1024):
        deadline = time.monotonic() + timeout_seconds
        data = self._pending
        self._pending = b""
        discarded = 0
        while True:
            # Predicates recognize ASCII protocol markers. Latin-1 preserves
            # byte indexes even when Oracle/GDB emits invalid UTF-8.
            text = data.decode("latin-1")
            match = predicate(text)
            if match:
                end = match.end() if hasattr(match, "end") else len(data)
                self._pending = data[end:]
                output = data[:end]
                if discarded or len(output) > max_output_bytes:
                    return output[:max_output_bytes].decode("utf-8", "replace") + "\n[output truncated; fully drained to marker/prompt]\n"
                return output.decode("utf-8", "replace")
            # Keep a bounded prefix for delivery and a rolling tail for marker
            # recognition. Never abandon a command halfway through its output.
            if len(data) > max_output_bytes + 65536:
                discarded += len(data) - max_output_bytes - 65536
                data = data[:max_output_bytes] + data[-65536:]
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._pending = data
                raise ToolError("{0} timed out after {1}s".format(self.label, timeout_seconds))
            ready = select.select([self.process.stdout], [], [], min(remaining, 0.25))[0]
            if not ready:
                if self.process.poll() is not None:
                    tail = data.decode("utf-8", "replace")[-4096:]
                    raise ToolError("{0} exited with status {1}: {2}".format(
                        self.label, self.process.returncode, tail))
                continue
            chunk = os.read(self.process.stdout.fileno(), 65536)
            if not chunk:
                tail = data.decode("utf-8", "replace")[-4096:]
                raise ToolError("{0} closed its output: {1}".format(self.label, tail))
            data += chunk
            if self.output_log is not None:
                self.output_log.write(chunk)
                self.output_log.flush()

    def terminate(self):
        if self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
                self.process.wait(timeout=3)
            except Exception:
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                    self.process.wait(timeout=3)
                except Exception:
                    pass
        for stream in (self.process.stdin, self.process.stdout):
            if stream is not None:
                stream.close()
        if self.output_log is not None:
            self.output_log.close()
            self.output_log = None


class _DebugSession(object):
    def __init__(self, session_id, sqlplus, sid, spid):
        self.session_id = session_id
        self.sqlplus = sqlplus
        self.sid = sid
        self.spid = spid
        self.gdb = None
        self.breakpoint = None
        self.state = "sqlplus_ready"
        self.lock = threading.RLock()
        self.created_at = time.time()
        self.pending_sql_marker = None
        self.job_done = None
        self.job_output = ""
        self.job_error = None
        self.gdb_log_file = None

    def close(self):
        if self.gdb is not None and self.state == "process_running":
            try:
                os.kill(self.gdb.process.pid, signal.SIGINT)
                if self.job_done:
                    self.job_done.wait(5)
            except OSError:
                pass
        with self.lock:
            if self.gdb is not None:
                try:
                    if self.gdb.process.poll() is None:
                        self.gdb.write("set confirm off\ndetach\nquit\n")
                except Exception:
                    pass
                self.gdb.terminate()
            try:
                if self.sqlplus is not None and self.sqlplus.process.poll() is None:
                    self.sqlplus.write("exit rollback\n")
            except Exception:
                pass
            if self.sqlplus is not None:
                self.sqlplus.terminate()
            self.state = "closed"


class _SessionManager(object):
    def __init__(self):
        self._sessions = {}
        self._lock = threading.RLock()

    def add(self, session):
        with self._lock:
            self._sessions[session.session_id] = session

    def get(self, session_id):
        if not isinstance(session_id, str) or not _SESSION_ID.match(session_id):
            raise ToolError("invalid debug_session_id")
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None:
            raise ToolError("unknown or closed debug session: {0}".format(session_id))
        return session

    def remove(self, session_id):
        with self._lock:
            return self._sessions.pop(session_id, None)

    def close_all(self):
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for session in sessions:
            session.close()


_MANAGER = _SessionManager()
atexit.register(_MANAGER.close_all)


def _marker_predicate(marker):
    return lambda text: re.search(re.escape(marker) + r"\s*$", text, re.M)


def _gdb_prompt(text):
    return _PROMPT.search(text)


def _gdb_command(session, command, timeout_seconds, max_output_bytes=1024 * 1024):
    # GDB emits a prompt after every interactive command.  Sending a batch
    # and waiting for the first prompt leaves subsequent output in the
    # process buffer, which can make the next operation (notably `continue`)
    # return before the inferior actually reaches the breakpoint.  Consume
    # one prompt per line and return the complete transcript.
    transcript = []
    for line in command.splitlines():
        if not line.strip():
            continue
        session.gdb.write(line + "\n")
        try:
            transcript.append(session.gdb.read_until(_gdb_prompt, timeout_seconds, max_output_bytes))
        except ToolError:
            session.state = "gdb_unsynchronized"
            raise
    return "".join(transcript)


def _breakpoint_command(location):
    if not isinstance(location, str) or not _BREAKPOINT.match(location):
        raise ToolError(
            "breakpoint must be a C symbol, symbol+offset, or absolute hexadecimal address"
        )
    if _SYMBOL.match(location):
        return "break {0}".format(location)
    return "break *{0}".format(location)


def _gdb_expression(value, name="expression"):
    if not isinstance(value, str):
        raise ToolError("{0} must be a string".format(name))
    value = value.strip()
    if not value:
        raise ToolError("{0} must not be empty".format(name))
    if len(value.encode("utf-8")) > 512:
        raise ToolError("{0} must not exceed 512 bytes".format(name))
    if not _GDB_EXPRESSION.match(value):
        raise ToolError("{0} contains unsupported GDB expression characters".format(name))
    if _GDB_ASSIGNMENT.search(value) or "++" in value or "--" in value:
        raise ToolError("{0} must not modify the stopped process".format(name))
    return value


def _optional_frame(arguments):
    if "frame" not in arguments:
        return None
    if isinstance(arguments["frame"], bool):
        raise ToolError("frame must be an integer")
    try:
        frame = int(arguments["frame"])
    except (TypeError, ValueError):
        raise ToolError("frame must be an integer")
    if frame < 0 or frame > 4096:
        raise ToolError("frame must be between 0 and 4096")
    return frame


def _with_frame(command, frame):
    if frame is None:
        return command
    return "frame {0}\n{1}".format(frame, command)


def _backtrace_command(full=False, max_frames=None):
    if not isinstance(full, bool):
        raise ToolError("full must be a boolean")
    command = "backtrace full" if full else "backtrace"
    if max_frames is not None:
        if isinstance(max_frames, bool):
            raise ToolError("max_frames must be an integer")
        try:
            max_frames = int(max_frames)
        except (TypeError, ValueError):
            raise ToolError("max_frames must be an integer")
        if max_frames < 1 or max_frames > 4096:
            raise ToolError("max_frames must be between 1 and 4096")
        command += " {0}".format(max_frames)
    return command


def _evaluate_command(expression, output_format="natural"):
    expression = _gdb_expression(expression)
    suffix = _PRINT_FORMATS.get(output_format)
    if suffix is None:
        raise ToolError("format must be one of: {0}".format(", ".join(sorted(_PRINT_FORMATS))))
    return "print{0} {1}".format("/" + suffix if suffix else "", expression)


def _set_variable_command(name, expression):
    if not isinstance(name, str) or not _CONVENIENCE_VARIABLE.match(name):
        raise ToolError("name must be a GDB convenience variable such as $new_nls")
    name = name if name.startswith("$") else "$" + name
    if _GDB_REGISTER_VARIABLE.match(name[1:]):
        raise ToolError("name must be a GDB convenience variable, not a register")
    expression = _gdb_expression(expression)
    return name, "set {0} = {1}".format(name, expression)


def _memory_command(address, count=1, output_format="hex", unit="byte"):
    address = _gdb_expression(address, "address")
    if isinstance(count, bool):
        raise ToolError("count must be an integer")
    try:
        count = int(count)
    except (TypeError, ValueError):
        raise ToolError("count must be an integer")
    if count < 1 or count > 65536:
        raise ToolError("count must be between 1 and 65536")
    format_letter = _MEMORY_FORMATS.get(output_format)
    if format_letter is None:
        raise ToolError("format must be one of: {0}".format(", ".join(sorted(_MEMORY_FORMATS))))
    unit_letter = _MEMORY_UNITS.get(unit)
    if unit_letter is None:
        raise ToolError("unit must be one of: {0}".format(", ".join(sorted(_MEMORY_UNITS))))
    return "x/{0}{1}{2} {3}".format(count, unit_letter, format_letter, address)


def _require_stopped_gdb(session):
    if session.gdb is None:
        raise ToolError("GDB is not attached")
    if session.state not in _STOPPED_STATES:
        raise ToolError("GDB must be attached with the Oracle process stopped")


def _run_inspection_command(session, command, frame, timeout_seconds, max_output_bytes):
    _require_stopped_gdb(session)
    transcript = ""
    if frame is not None:
        selected = _gdb_command(
            session, "frame {0}".format(frame), timeout_seconds, max_output_bytes
        )
        if re.search(r"(?:No frame at level|Invalid frame|No stack)", selected, re.I):
            raise ToolError("GDB could not select frame {0}: {1}".format(frame, selected[-2048:]))
        transcript += selected
    return transcript + _gdb_command(session, command, timeout_seconds, max_output_bytes)


def start_session(arguments):
    timeout = _positive_int(arguments, "timeout_seconds", 30, 600)
    container = container_sql(arguments)
    connection = arguments.get("connection", "/ as sysdba")
    if not isinstance(connection, str) or not connection.strip() or "\n" in connection or "\r" in connection:
        raise ToolError("connection must be a non-empty single line")
    command = [_sqlplus_path(), "-R", "3", "-s"] + connection.split()
    sqlplus = _InteractiveProcess(command, "sqlplus")
    marker = "SKIPPER_READY_{0}".format(uuid.uuid4().hex)
    initialization = (
        "whenever oserror exit failure rollback\n"
        "whenever sqlerror exit sql.sqlcode rollback\n"
        "set define off\nset sqlblanklines on\nset serveroutput on size unlimited\n"
        "set heading off\nset feedback off\nset pagesize 0\nset verify off\nset echo off\nset termout off\nset trimspool on\n"
        + container + "set serveroutput on size unlimited\n" +
        "select 'SKIPPER_IDS:' || sys_context('USERENV','SID') || ':' || p.spid "
        "from v$process p join v$session s on s.paddr=p.addr "
        "where s.sid=to_number(sys_context('USERENV','SID'));\n"
        "prompt {0}\n"
    ).format(marker)
    try:
        sqlplus.write(initialization)
        output = sqlplus.read_until(_marker_predicate(marker), timeout)
        match = _SID_SPID.search(output)
        if not match:
            raise ToolError("SQL*Plus did not return SID/SPID: {0}".format(output[-4096:]))
        session_id = uuid.uuid4().hex[:12]
        session = _DebugSession(session_id, sqlplus, int(match.group(1)), int(match.group(2)))
        _MANAGER.add(session)
    except Exception:
        sqlplus.terminate()
        raise
    return json.dumps({
        "debug_session_id": session.session_id,
        "sid": session.sid,
        "spid": session.spid,
        "state": session.state,
        "next_tool": "oracle_debug_attach",
    }, indent=2, sort_keys=True)


def attach_gdb(arguments):
    external = "spid" in arguments
    if external:
        if "debug_session_id" in arguments:
            raise ToolError("spid and debug_session_id are mutually exclusive")
        spid = _positive_int(arguments, "spid", None, 2**31-1)
        # Verify this is an Oracle server executable, not an arbitrary OS task.
        try:
            executable = os.path.basename(os.readlink("/proc/{0}/exe".format(spid)))
        except OSError as exc:
            command = _process_command("/usr/bin/readlink", ["/proc/{0}/exe".format(spid)], "SKIPPER_GDB_USE_SUDO")
            if command[0] != "sudo":
                raise ToolError("cannot inspect target SPID: {0}".format(exc))
            try:
                executable = os.path.basename(subprocess.check_output(command, stderr=subprocess.STDOUT, timeout=10).decode().strip())
            except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as fallback:
                raise ToolError("cannot inspect target SPID through sudo readlink: {0}".format(fallback))
        if executable != "oracle":
            raise ToolError("target SPID must run the Oracle server executable")
        session = _DebugSession(uuid.uuid4().hex[:12], None, None, spid)
    else:
        session = _MANAGER.get(arguments.get("debug_session_id"))
    breakpoint = arguments.get("breakpoint")
    breakpoint_command = _breakpoint_command(breakpoint) if breakpoint else ""
    timeout = _positive_int(arguments, "timeout_seconds", 60, 600)
    with session.lock:
        if session.gdb is not None:
            raise ToolError("GDB is already attached to this debug session")
        gdb_bin = os.environ.get("GDB_BIN", "gdb")
        oracle_bin = os.environ.get("ORACLE_BIN")
        gdb_args = ["-q"]
        if oracle_bin:
            gdb_args.append(oracle_bin)
        gdb_args.extend(["-p", str(session.spid)])
        command = _process_command(gdb_bin, gdb_args, "SKIPPER_GDB_USE_SUDO")
        gdb = _InteractiveProcess(command, "gdb")
        fd, session.gdb_log_file = tempfile.mkstemp(prefix="skipper-gdb-", suffix=".log")
        gdb.output_log = os.fdopen(fd, "ab", buffering=0)
        session.gdb = gdb
        try:
            startup = gdb.read_until(_gdb_prompt, timeout)
            if re.search(r"(?:ptrace:|Operation not permitted|No such process|Could not attach)", startup, re.I):
                raise ToolError("GDB attach failed: " + startup[-4096:])
            setup = _gdb_command(
                session,
                "set pagination off\nset confirm off\nset print elements 64\n"
                "set may-call-functions off\n"
                "set breakpoint pending on\n{0}".format(breakpoint_command),
                timeout,
            )
            if breakpoint and not _BREAK_CREATED.search(setup):
                raise ToolError("GDB did not create breakpoint: {0}".format(setup[-4096:]))
            session.breakpoint = breakpoint
            session.state = "breakpoint_armed_process_stopped" if breakpoint else "process_stopped_unknown"
            if external:
                _MANAGER.add(session)
        except Exception:
            session.gdb = None
            gdb.terminate()
            raise
    return json.dumps({
        "debug_session_id": session.session_id,
        "sid": session.sid,
        "spid": session.spid,
        "breakpoint": breakpoint,
        "state": session.state,
        "message": "GDB attached. The Oracle process remains stopped until oracle_debug_control or oracle_debug_trigger.",
        "gdb_startup_tail": startup[-2048:],
        "gdb_log_file": session.gdb_log_file,
    }, indent=2, sort_keys=True)


def _hard_parse_sql(sql, token):
    if not isinstance(sql, str):
        raise ToolError("sql must be a string")
    sql = sql.strip()
    if not sql:
        raise ToolError("sql must not be empty")
    if len(sql.encode("utf-8")) > 1024 * 1024:
        raise ToolError("sql must not exceed 1048576 bytes")
    from skipper_mcp.tools.oracle_select import _sql_code, _validate_select, _SQLPLUS_COMMAND
    from skipper_mcp.tools.oracle_sysdba import _validate_statement, _PLSQL_START, _STORED_PLSQL_START
    # Accept the normal SQL*Plus terminator for one PL/SQL unit, then restore
    # it after tagging. No SQL*Plus host/include/connection commands are run.
    code = _sql_code(sql)
    if _PLSQL_START.match(code) or _STORED_PLSQL_START.match(code):
        sql = re.sub(r"\n\s*/\s*$", "", sql).rstrip()
        statement, unused = _validate_statement(sql)
        return "/* skipper_hard_parse_{0} */\n{1}\n/\n".format(token, statement)
    if _SQLPLUS_COMMAND.search(code) or re.search(r"^\s*(?:oradebug|whenever)\b", code, re.I | re.M):
        raise ToolError("SQL*Plus commands are not allowed in SQL/PLSQL units")
    first = re.search(r"[A-Za-z]+", code)
    if first and first.group(0).upper() in ("SELECT", "WITH"):
        sql = _validate_select(sql)
    elif first:
        sql, unused = _validate_statement(sql)
    while sql.endswith(";"):
        sql = sql[:-1].rstrip()
    # A string consisting only of terminators/whitespace is still empty after
    # normalisation (``;`` is a common SQL*Plus input mistake).  Reject it
    # before appending the marker so callers get a deterministic ToolError.
    if not sql:
        raise ToolError("sql must not be empty")
    # A trailing -- comment must not swallow the generated terminator.
    separator = "\n" if "--" in sql.splitlines()[-1] else " "
    return "{0}{2}/* skipper_hard_parse_{1} */;\n".format(sql, token, separator)


def trigger_sql(arguments):
    from skipper_mcp.tools.oracle_debug_control import _submit_sql, _start_execution, _execution_result
    session = _MANAGER.get(arguments.get("debug_session_id"))
    sql = arguments.get("sql")
    if not isinstance(sql, str):
        raise ToolError("sql must be a string")
    timeout = _positive_int(arguments, "timeout_seconds", 120, 3600)
    with session.lock:
        _require_stopped_gdb(session)
        token = _submit_sql(session, sql)
        _start_execution(session, "continue")
    result = _execution_result(session, timeout)
    result["hard_parse_token"] = token
    return json.dumps(result, indent=2)


def _architecture_registers(architecture_output):
    lowered = architecture_output.lower()
    if "aarch64" in lowered or "arm64" in lowered:
        return ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
    if "i386:x86-64" in lowered or "x86-64" in lowered:
        return ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
    return []


def inspect_breakpoint(arguments):
    session = _MANAGER.get(arguments.get("debug_session_id"))
    timeout = _positive_int(arguments, "timeout_seconds", 30, 600)
    max_output = _positive_int(arguments, "max_output_bytes", 262144, 4 * 1024 * 1024)
    with session.lock:
        _require_stopped_gdb(session)
        architecture = _gdb_command(session, "show architecture", timeout)
        registers = _architecture_registers(architecture)
        commands = ["bt full", "info args", "info registers"]
        # Oracle production binaries often lack parameter debug information.
        # Show ABI argument registers plus conservative pointer/string probes.
        for register in registers:
            commands.extend([
                "p/x ${0}".format(register),
                "x/gx ${0}".format(register),
                "x/32bx ${0}".format(register),
                "x/s ${0}".format(register),
            ])
        transcript = _gdb_command(session, "\n".join(commands), timeout, max_output)
    return json.dumps({
        "debug_session_id": session.session_id,
        "breakpoint": session.breakpoint,
        "state": session.state,
        "abi_argument_registers": registers,
        "architecture": architecture,
        "inspection": transcript,
        "note": "info args is authoritative when debug symbols exist; register memory probes are best-effort ABI decoding.",
    }, indent=2, sort_keys=True)


def backtrace(arguments):
    session = _MANAGER.get(arguments.get("debug_session_id"))
    command = _backtrace_command(arguments.get("full", False), arguments.get("max_frames"))
    timeout = _positive_int(arguments, "timeout_seconds", 30, 600)
    max_output = _positive_int(arguments, "max_output_bytes", 262144, 4 * 1024 * 1024)
    with session.lock:
        transcript = _run_inspection_command(session, command, None, timeout, max_output)
    return json.dumps({
        "debug_session_id": session.session_id,
        "breakpoint": session.breakpoint,
        "state": session.state,
        "command": command,
        "backtrace": transcript,
    }, indent=2, sort_keys=True)


def evaluate_expression(arguments):
    session = _MANAGER.get(arguments.get("debug_session_id"))
    expression = _gdb_expression(arguments.get("expression"))
    output_format = arguments.get("format", "natural")
    frame = _optional_frame(arguments)
    operation = _evaluate_command(expression, output_format)
    command = _with_frame(operation, frame)
    timeout = _positive_int(arguments, "timeout_seconds", 30, 600)
    max_output = _positive_int(arguments, "max_output_bytes", 262144, 4 * 1024 * 1024)
    with session.lock:
        transcript = _run_inspection_command(session, operation, frame, timeout, max_output)
    return json.dumps({
        "debug_session_id": session.session_id,
        "breakpoint": session.breakpoint,
        "state": session.state,
        "expression": expression,
        "format": output_format,
        "command": command,
        "value": transcript,
    }, indent=2, sort_keys=True)


def set_convenience_variable(arguments):
    session = _MANAGER.get(arguments.get("debug_session_id"))
    expression = _gdb_expression(arguments.get("expression"))
    name, assignment = _set_variable_command(arguments.get("name"), expression)
    frame = _optional_frame(arguments)
    command = _with_frame(assignment, frame)
    timeout = _positive_int(arguments, "timeout_seconds", 30, 600)
    max_output = _positive_int(arguments, "max_output_bytes", 262144, 4 * 1024 * 1024)
    with session.lock:
        transcript = _run_inspection_command(session, assignment, frame, timeout, max_output)
    return json.dumps({
        "debug_session_id": session.session_id,
        "breakpoint": session.breakpoint,
        "state": session.state,
        "variable": name,
        "expression": expression,
        "command": command,
        "result": transcript,
    }, indent=2, sort_keys=True)


def examine_memory(arguments):
    session = _MANAGER.get(arguments.get("debug_session_id"))
    address = _gdb_expression(arguments.get("address"), "address")
    count = arguments.get("count", 1)
    output_format = arguments.get("format", "hex")
    unit = arguments.get("unit", "byte")
    memory_command = _memory_command(address, count, output_format, unit)
    frame = _optional_frame(arguments)
    command = _with_frame(memory_command, frame)
    timeout = _positive_int(arguments, "timeout_seconds", 30, 600)
    max_output = _positive_int(arguments, "max_output_bytes", 262144, 4 * 1024 * 1024)
    with session.lock:
        transcript = _run_inspection_command(session, memory_command, frame, timeout, max_output)
    return json.dumps({
        "debug_session_id": session.session_id,
        "breakpoint": session.breakpoint,
        "state": session.state,
        "address": address,
        "count": int(count),
        "format": output_format,
        "unit": unit,
        "command": command,
        "memory": transcript,
    }, indent=2, sort_keys=True)


def disassemble_function(arguments):
    session = _MANAGER.get(arguments.get("debug_session_id"))
    function = arguments.get("function") or session.breakpoint
    if not isinstance(function, str) or not _SYMBOL.match(function):
        raise ToolError("function must be a simple C symbol name")
    timeout = _positive_int(arguments, "timeout_seconds", 30, 600)
    max_output = _positive_int(arguments, "max_output_bytes", 262144, 4 * 1024 * 1024)
    flavor = arguments.get("flavor", "intel")
    if flavor not in ("intel", "att"):
        raise ToolError("flavor must be intel or att")
    with session.lock:
        _require_stopped_gdb(session)
        transcript = _gdb_command(
            session,
            "set disassembly-flavor {0}\ndisassemble /r {1}".format(flavor, function),
            timeout,
            max_output,
        )
    return json.dumps({
        "debug_session_id": session.session_id,
        "function": function,
        "flavor": flavor,
        "disassembly": transcript,
    }, indent=2, sort_keys=True)


def close_session(arguments):
    session_id = arguments.get("debug_session_id")
    session = _MANAGER.get(session_id)
    _MANAGER.remove(session_id)
    session.close()
    return json.dumps({"debug_session_id": session_id, "state": "closed"}, indent=2, sort_keys=True)


def register(registry):
    session_property = {
        "debug_session_id": {
            "type": "string",
            "pattern": "^[0-9a-f]{12}$",
            "description": "Identifier returned by oracle_debug_start_session",
        }
    }
    registry.register(
        "oracle_debug_start_session",
        "Start a persistent SQL*Plus session and return its Oracle SID and server-process SPID. "
        "Use this first when tracing an Oracle C function.",
        {
            "type": "object",
            "properties": {
                "connection": {"type": "string", "default": "/ as sysdba"},
                "container": CONTAINER_SCHEMA,
                "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 600, "default": 30},
            },
            "additionalProperties": False,
        },
        start_session,
    )
    attach_properties = dict(session_property)
    attach_properties.update({
        "spid": {"type": "integer", "minimum": 1, "description": "Attach an existing Oracle process instead of a private SQL*Plus session"},
        "breakpoint": {
            "type": "string",
            "pattern": _BREAKPOINT_PATTERN,
            "description": (
                "GDB location: C symbol, symbol plus a decimal/hex offset "
                "(for example kksLoadChild+0x2a), or an absolute hex address"
            ),
        },
        "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 600, "default": 60},
    })
    registry.register(
        "oracle_debug_attach",
        "Attach persistent GDB to a private SQL*Plus session or an existing Oracle SPID (including background processes). "
        "Optionally arm a breakpoint at a C symbol, symbol+offset instruction, or absolute address. The process stays stopped to avoid "
        "racing the SQL trigger.",
        {"type": "object", "properties": attach_properties,
         "oneOf": [{"required": ["debug_session_id"]}, {"required": ["spid"]}], "additionalProperties": False},
        attach_gdb,
    )
    trigger_properties = dict(session_property)
    trigger_properties.update({
        "sql": {"type": "string", "description": "SQL to execute with a unique comment, forcing a new text/hash and hard parse"},
        "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 3600, "default": 120},
    })
    registry.register(
        "oracle_debug_trigger",
        "Submit uniquely tagged SQL/PLSQL to the stopped SQL*Plus session, continue GDB, and wait for a stop. "
        "A timeout returns running=true; use oracle_debug_control to wait/interrupt and oracle_debug_output to collect SQL completion.",
        {"type": "object", "properties": trigger_properties,
         "required": ["debug_session_id", "sql"], "additionalProperties": False},
        trigger_sql,
    )
    inspect_properties = dict(session_property)
    inspect_properties.update({
        "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 600, "default": 30},
        "max_output_bytes": {"type": "integer", "minimum": 1, "maximum": 4194304, "default": 262144},
    })
    registry.register(
        "oracle_debug_inspect",
        "At a breakpoint, collect bt full, symbolic arguments, all registers, and best-effort ABI argument decoding.",
        {"type": "object", "properties": inspect_properties,
         "required": ["debug_session_id"], "additionalProperties": False},
        inspect_breakpoint,
    )
    backtrace_properties = dict(inspect_properties)
    backtrace_properties.update({
        "full": {"type": "boolean", "default": False,
                 "description": "Include local variables for every stack frame"},
        "max_frames": {"type": "integer", "minimum": 1, "maximum": 4096,
                       "description": "Optional maximum number of frames"},
    })
    registry.register(
        "oracle_debug_backtrace",
        "Return a focused GDB backtrace from the stopped Oracle process. Use full=true to include locals.",
        {"type": "object", "properties": backtrace_properties,
         "required": ["debug_session_id"], "additionalProperties": False},
        backtrace,
    )
    interaction_properties = dict(inspect_properties)
    interaction_properties.update({
        "frame": {"type": "integer", "minimum": 0, "maximum": 4096,
                  "description": "Optional stack frame to select before evaluating the operation"},
    })
    expression_schema = {
        "type": "string",
        "pattern": _GDB_EXPRESSION_PATTERN,
        "maxLength": 512,
        "description": "Single-line, non-command GDB expression such as $x0, $sp+0x20, or *(unsigned long*)$x1",
    }
    evaluate_properties = dict(interaction_properties)
    evaluate_properties.update({
        "expression": expression_schema,
        "format": {"type": "string", "enum": list(_PRINT_FORMATS), "default": "natural"},
    })
    registry.register(
        "oracle_debug_evaluate",
        "Evaluate a read-only GDB expression in the stopped process, optionally in a selected stack frame. "
        "Supports registers, convenience variables, symbols, casts, dereferences, and pointer arithmetic.",
        {"type": "object", "properties": evaluate_properties,
         "required": ["debug_session_id", "expression"], "additionalProperties": False},
        evaluate_expression,
    )
    variable_properties = dict(interaction_properties)
    variable_properties.update({
        "name": {"type": "string", "pattern": _CONVENIENCE_VARIABLE_PATTERN,
                 "description": "Convenience variable name, with or without $, for example $new_nls"},
        "expression": expression_schema,
    })
    registry.register(
        "oracle_debug_set_variable",
        "Save a register, pointer, or expression in a GDB convenience variable for later investigation; "
        "for example name=$new_nls and expression=$x0.",
        {"type": "object", "properties": variable_properties,
         "required": ["debug_session_id", "name", "expression"], "additionalProperties": False},
        set_convenience_variable,
    )
    memory_properties = dict(interaction_properties)
    memory_properties.update({
        "address": dict(expression_schema, description=(
            "Address expression such as $new_nls+0xa0, $sp, or 0xffff83573190"
        )),
        "count": {"type": "integer", "minimum": 1, "maximum": 65536, "default": 1},
        "format": {"type": "string", "enum": list(_MEMORY_FORMATS), "default": "hex"},
        "unit": {"type": "string", "enum": list(_MEMORY_UNITS), "default": "byte"},
    })
    registry.register(
        "oracle_debug_memory",
        "Examine memory in the stopped Oracle process using GDB x/nfu semantics. Select string+byte "
        "for x/1bs-style NLS strings, giant+hex for pointers, or instruction for code.",
        {"type": "object", "properties": memory_properties,
         "required": ["debug_session_id", "address"], "additionalProperties": False},
        examine_memory,
    )
    disassemble_properties = dict(inspect_properties)
    disassemble_properties.update({
        "function": {"type": "string", "pattern": "^[A-Za-z_$][A-Za-z0-9_.$@]*$"},
        "flavor": {"type": "string", "enum": ["intel", "att"], "default": "intel"},
    })
    registry.register(
        "oracle_debug_disassemble",
        "Disassemble an Oracle C function with instruction bytes when backtrace or argument semantics need clarification.",
        {"type": "object", "properties": disassemble_properties,
         "required": ["debug_session_id"], "additionalProperties": False},
        disassemble_function,
    )
    registry.register(
        "oracle_debug_close",
        "Detach GDB, terminate SQL*Plus, and remove a persistent Oracle debug session.",
        {"type": "object", "properties": session_property,
         "required": ["debug_session_id"], "additionalProperties": False},
        close_session,
    )
    from skipper_mcp.tools.oracle_debug_control import register as register_control
    register_control(registry, session_property, inspect_properties)
