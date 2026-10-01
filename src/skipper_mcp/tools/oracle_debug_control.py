"""Structured process control, watchpoints and persistent SQL execution."""
import json
import os
import re
import signal
import threading
import uuid

from skipper_mcp.registry import ToolError
from skipper_mcp.tools import oracle_debug as debug


def _submit_sql(session, sql=None, statements=None):
    if session.sqlplus is None:
        raise ToolError("this SPID attachment has no SQL*Plus session")
    if session.pending_sql_marker:
        raise ToolError("read previous SQL completion with oracle_debug_output before submitting more SQL")
    if statements is None:
        statements = [sql]
    if not isinstance(statements, list) or not 1 <= len(statements) <= 100:
        raise ToolError("statements must be an array of 1..100 SQL/PLSQL units")
    token = uuid.uuid4().hex
    if any(not isinstance(statement, str) for statement in statements):
        raise ToolError("every statement must be a string")
    from skipper_mcp.tools.oracle_select import _sql_code
    units = []
    for statement in statements:
        units.append(debug._hard_parse_sql(statement, token))
        if re.match(r"^\s*alter\s+session\s+set\s+container\b", _sql_code(statement), re.I):
            units.append("set serveroutput on size unlimited\n")
    script = "".join(units)
    if len(script.encode("utf-8")) > 1024 * 1024:
        raise ToolError("script must not exceed 1048576 bytes")
    marker = "SKIPPER_SQL_DONE_" + token
    session.sqlplus.write(script + "prompt " + marker + "\n")
    session.pending_sql_marker = marker
    return token


def _start_execution(session, command):
    debug._require_stopped_gdb(session)
    if session.job_done is not None and not session.job_done.is_set():
        raise ToolError("GDB execution is already pending")
    session.job_done = threading.Event()
    session.job_output = ""
    session.job_error = None
    session.state = "process_running"

    def run():
        try:
            session.job_output = debug._gdb_command(session, command, 3600, 1048576)
            session.state = "breakpoint_hit" if debug._BREAK_HIT.search(session.job_output) else "process_stopped_unknown"
        except Exception as exc:
            session.job_error = str(exc)
            # A timeout never grants permission to issue new GDB commands until
            # we interrupt and consume the pending command's final prompt.
            try:
                os.kill(session.gdb.process.pid, signal.SIGINT)
                session.job_output = session.gdb.read_until(debug._gdb_prompt, 10)
                session.state = "process_stopped_unknown"
            except Exception:
                session.state = "gdb_unsynchronized"
        finally:
            session.job_done.set()

    threading.Thread(target=run, name="skipper-gdb-" + session.session_id, daemon=True).start()


def _execution_result(session, timeout):
    if session.job_done is not None:
        session.job_done.wait(timeout)
    return {"debug_session_id": session.session_id, "state": session.state,
            "gdb_stop": session.job_output, "error": session.job_error,
            "gdb_log_file": session.gdb_log_file,
            "running": session.state == "process_running"}


def control(arguments):
    session = debug._MANAGER.get(arguments.get("debug_session_id"))
    action = arguments.get("action")
    timeout = debug._positive_int(arguments, "timeout_seconds", 5, 600)
    with session.lock:
        if session.gdb is None:
            raise ToolError("GDB is not attached")
        if action in ("continue", "finish"):
            _start_execution(session, action)
        elif action == "interrupt":
            if session.gdb is None or session.state != "process_running":
                raise ToolError("GDB must be running before interrupt")
            os.kill(session.gdb.process.pid, signal.SIGINT)
        elif action != "wait":
            raise ToolError("action must be continue, interrupt, finish, or wait")
    return json.dumps(_execution_result(session, timeout))


def execute(arguments):
    session = debug._MANAGER.get(arguments.get("debug_session_id"))
    if ("sql" in arguments) == ("statements" in arguments):
        raise ToolError("supply exactly one of sql or statements")
    with session.lock:
        if session.state == "gdb_unsynchronized":
            raise ToolError("GDB stream is unsynchronized; close this session")
        token = _submit_sql(session, arguments.get("sql"), arguments.get("statements"))
    return json.dumps({"debug_session_id": session.session_id, "token": token,
                       "state": session.state, "submitted": True,
                       "next_tool": "oracle_debug_control" if session.gdb else "oracle_debug_output"})


def sql_output(arguments):
    session = debug._MANAGER.get(arguments.get("debug_session_id"))
    timeout = debug._positive_int(arguments, "timeout_seconds", 30, 600)
    maximum = debug._positive_int(arguments, "max_output_bytes", 262144, 4194304)
    with session.lock:
        if session.sqlplus is None or not session.pending_sql_marker:
            raise ToolError("no pending SQL completion")
        output = session.sqlplus.read_until(debug._marker_predicate(session.pending_sql_marker), timeout, maximum)
        output = output.replace(session.pending_sql_marker, "").rstrip()
        session.pending_sql_marker = None
    return json.dumps({"debug_session_id": session.session_id, "output": output, "completed": True})


def _breakpoint_id(arguments):
    return debug._positive_int(arguments, "number", None, 2**31-1)


def _hit_commands(arguments, number):
    on_hit = arguments.get("on_hit", {})
    if not isinstance(on_hit, dict) or set(on_hit) - {"backtrace", "registers", "memory", "auto_continue", "max_hits"}:
        raise ToolError("on_hit accepts backtrace, registers, memory, auto_continue, max_hits")
    for key in ("registers", "auto_continue"):
        if key in on_hit and not isinstance(on_hit[key], bool):
            raise ToolError("on_hit.{0} must be boolean".format(key))
    commands = ["silent", "set $skipper_hits_{0} = $skipper_hits_{0}+1".format(number)]
    commands.append('printf "SKIPPER_HIT {0} %d\\n", $skipper_hits_{0}'.format(number))
    if "backtrace" in on_hit:
        commands.append(debug._backtrace_command(False, on_hit["backtrace"]))
    if on_hit.get("registers"):
        commands.append("info registers")
    memory = on_hit.get("memory", [])
    if not isinstance(memory, list) or len(memory) > 16:
        raise ToolError("on_hit.memory must be an array of at most 16 probes")
    for probe in memory:
        if not isinstance(probe, dict) or set(probe) - {"address", "count", "format", "unit"}:
            raise ToolError("invalid on_hit.memory probe")
        commands.append(debug._memory_command(probe.get("address"), probe.get("count", 1),
                                             probe.get("format", "hex"), probe.get("unit", "byte")))
    if "max_hits" in on_hit:
        maximum = on_hit["max_hits"]
        if isinstance(maximum, bool) or not isinstance(maximum, int) or not 1 <= maximum <= 1000000:
            raise ToolError("on_hit.max_hits must be an integer from 1 to 1000000")
        commands.extend(["if $skipper_hits_{0} >= {1}".format(number, maximum), "disable {0}".format(number), "end"])
    if on_hit.get("auto_continue"):
        commands.append("continue")
    return "commands {0}\n{1}\nend\n".format(number, "\n".join(commands))


def watchpoint(arguments):
    session = debug._MANAGER.get(arguments.get("debug_session_id"))
    mode = arguments.get("mode", "write")
    if mode not in ("read", "write", "access"):
        raise ToolError("mode must be read, write, or access")
    size = arguments.get("size", 8)
    types = {1: "unsigned char", 2: "unsigned short", 4: "unsigned int", 8: "unsigned long long"}
    if isinstance(size, bool) or size not in types:
        raise ToolError("size must be 1, 2, 4, or 8")
    address = debug._gdb_expression(arguments.get("address"), "address")
    command = {"read": "rwatch", "write": "watch", "access": "awatch"}[mode]
    command += " -location *({0}*)({1})".format(types[size], address)
    # Validate all action fields before creating anything in GDB.
    _hit_commands(arguments, 1)
    with session.lock:
        debug._require_stopped_gdb(session)
        output = debug._gdb_command(session, command, 30)
        match = re.search(r"Hardware (?:read |access (?:\(read/write\) )?)?watchpoint\s+(\d+)", output, re.I)
        if not match:
            fallback = re.search(r"Watchpoint\s+(\d+)", output, re.I)
            if fallback:
                debug._gdb_command(session, "delete " + fallback.group(1), 30)
            raise ToolError("GDB did not create a hardware watchpoint: " + output[-4096:])
        number = int(match.group(1))
        debug._gdb_command(session, "set $skipper_hits_{0} = 0".format(number), 30)
        # GDB's commands/end block emits only ONE final prompt.
        session.gdb.write(_hit_commands(arguments, number))
        setup = session.gdb.read_until(debug._gdb_prompt, 30)
    return json.dumps({"debug_session_id": session.session_id, "number": number, "mode": mode,
                       "address": address, "size": size, "counter": "$skipper_hits_{0}".format(number),
                       "output": output + setup})


def breakpoint(arguments):
    session = debug._MANAGER.get(arguments.get("debug_session_id"))
    action = arguments.get("action", "list")
    if action == "list":
        command = "info breakpoints"
    elif action == "add":
        command = debug._breakpoint_command(arguments.get("location"))
        if "on_hit" in arguments:
            _hit_commands(arguments, 1)
        temporary = arguments.get("temporary", False)
        if not isinstance(temporary, bool):
            raise ToolError("temporary must be boolean")
        if temporary:
            command = "t" + command
    elif action in ("delete", "enable", "disable"):
        command = "{0} {1}".format(action, _breakpoint_id(arguments))
    else:
        raise ToolError("invalid breakpoint action")
    with session.lock:
        debug._require_stopped_gdb(session)
        output = debug._gdb_command(session, command, 30)
        if re.search(r"(?:No breakpoint|not defined|not found|Undefined command|Cannot)", output, re.I):
            raise ToolError(output[-4096:])
        number = None
        if action == "add":
            match = re.search(r"\bBreakpoint\s+(\d+)", output, re.I)
            if not match:
                raise ToolError("GDB did not create a breakpoint: " + output[-4096:])
            number = int(match.group(1))
            if "on_hit" in arguments:
                debug._gdb_command(session, "set $skipper_hits_{0} = 0".format(number), 30)
                session.gdb.write(_hit_commands(arguments, number))
                output += session.gdb.read_until(debug._gdb_prompt, 30)
    return json.dumps({"debug_session_id": session.session_id, "command": command, "output": output,
                       "number": number, "counter": "$skipper_hits_{0}".format(number) if number else None})


def register(registry, session_properties, inspection_properties):
    def add(name, description, handler, properties, required=()):
        props = dict(session_properties)
        props.update(properties)
        registry.register(name, description, {"type": "object", "properties": props,
                          "required": ["debug_session_id"] + list(required), "additionalProperties": False}, handler)
    timeout = {"type": "integer", "minimum": 1, "maximum": 600, "default": 5}
    add("oracle_debug_control", "Continue/finish without new SQL, interrupt a running inferior, or wait for its stop. "
        "A wait timeout returns running=true and preserves the execution; use wait/interrupt to collect "
        "the stop transcript (including automatic watchpoint output).", control,
        {"action": {"type": "string", "enum": ["continue", "interrupt", "finish", "wait"]},
         "timeout_seconds": timeout}, ["action"])
    add("oracle_debug_execute", "Queue one SQL/PLSQL unit or an ordered statements array in the persistent "
        "session. PL/SQL accepts its slash terminator. No implicit commit. Resume stopped GDB with "
        "oracle_debug_control, then collect SQL completion with oracle_debug_output.", execute,
        {"sql": {"type": "string"}, "statements": {"type": "array", "minItems": 1, "maxItems": 100,
          "items": {"type": "string"}}})
    add("oracle_debug_output", "Collect pending SQL*Plus completion. Bounded output is fully drained to its "
        "unique completion marker; a timeout preserves unread output for retry.", sql_output,
        {"timeout_seconds": dict(timeout, default=30), "max_output_bytes": inspection_properties["max_output_bytes"]})
    on_hit_schema = {"type": "object", "properties": {
             "backtrace": {"type": "integer", "minimum": 1, "maximum": 4096},
             "registers": {"type": "boolean"}, "auto_continue": {"type": "boolean"},
             "max_hits": {"type": "integer", "minimum": 1, "maximum": 1000000},
             "memory": {"type": "array", "maxItems": 16, "items": {"type": "object", "properties": {
                 "address": {"type": "string"}, "count": {"type": "integer", "minimum": 1, "maximum": 65536},
                 "format": {"type": "string", "enum": list(debug._MEMORY_FORMATS)},
                 "unit": {"type": "string", "enum": list(debug._MEMORY_UNITS)}},
                 "required": ["address"], "additionalProperties": False}}}, "additionalProperties": False}
    add("oracle_debug_breakpoint", "List, add, delete, enable or disable numbered GDB breakpoints/watchpoints "
        "while stopped.", breakpoint,
        {"action": {"type": "string", "enum": ["list", "add", "delete", "enable", "disable"], "default": "list"},
         "location": {"type": "string", "pattern": debug._BREAKPOINT_PATTERN},
         "number": {"type": "integer", "minimum": 1}, "temporary": {"type": "boolean", "default": False},
         "on_hit": on_hit_schema})
    add("oracle_debug_watchpoint", "Create a hardware read/write/access watchpoint on 1/2/4/8 bytes. "
        "Each hit increments $skipper_hits_NUMBER. Optional structured on_hit actions capture stacks, "
        "registers and memory, with auto_continue. Read the counter while stopped using oracle_debug_evaluate.", watchpoint,
        {"address": {"type": "string"}, "size": {"type": "integer", "enum": [1, 2, 4, 8], "default": 8},
         "mode": {"type": "string", "enum": ["read", "write", "access"], "default": "write"},
         "on_hit": on_hit_schema}, ["address"])
