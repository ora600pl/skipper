import os
import re
import signal
import subprocess

from skipper_mcp.registry import ToolError
from skipper_mcp.tools.oracle_select import _sql_code
from skipper_mcp.tools.oracle_view import _decode_output, _sqlplus_path
from skipper_mcp.tools.oracle_container import CONTAINER_SCHEMA, container_sql


_ERROR_LINE = re.compile(r"(?:ORA-|SP2-|TNS-)[0-9A-Z-]+", re.I)
_SLASH_COMMAND = re.compile(r"^\s*/\s*$", re.M)
_PLSQL_START = re.compile(r"^\s*(?:BEGIN|DECLARE)\b", re.I)
_STORED_PLSQL_START = re.compile(
    r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:EDITIONABLE\s+|NONEDITIONABLE\s+)?"
    r"(?:PROCEDURE|FUNCTION|PACKAGE(?:\s+BODY)?|TRIGGER|TYPE\s+BODY|JAVA\s+SOURCE)\b",
    re.I,
)
_ACTION_WORDS = {
    "ALTER",
    "ANALYZE",
    "ASSOCIATE",
    "AUDIT",
    "BEGIN",
    "CALL",
    "COMMENT",
    "COMMIT",
    "CREATE",
    "DECLARE",
    "DELETE",
    "DISASSOCIATE",
    "DROP",
    "EXPLAIN",
    "FLASHBACK",
    "GRANT",
    "INSERT",
    "LOCK",
    "MERGE",
    "NOAUDIT",
    "PURGE",
    "RENAME",
    "REVOKE",
    "ROLLBACK",
    "TRUNCATE",
    "UPDATE",
}


def _positive_int(arguments, name, default, maximum):
    try:
        value = int(arguments.get(name, default))
    except (TypeError, ValueError):
        raise ToolError("{0} must be an integer".format(name))
    if value < 1 or value > maximum:
        raise ToolError("{0} must be between 1 and {1}".format(name, maximum))
    return value


def _validate_statement(statement):
    if not isinstance(statement, str) or not statement.strip():
        raise ToolError("statement must be a non-empty string")
    if len(statement.encode("utf-8")) > 1024 * 1024:
        raise ToolError("statement must not exceed 1048576 bytes")

    code = _sql_code(statement)
    if _SLASH_COMMAND.search(code):
        raise ToolError("statement must not contain a SQL*Plus slash command")
    first_word = re.search(r"[A-Za-z]+", code)
    if first_word is None:
        raise ToolError("statement must contain a SQL or PL/SQL action")
    action = first_word.group(0).upper()
    if action not in _ACTION_WORDS:
        if action == "SELECT" or action == "WITH":
            raise ToolError("read-only queries must use oracle_select")
        if action == "ORADEBUG":
            raise ToolError("ORADEBUG commands must use oracle_oradebug")
        raise ToolError("unsupported SYSDBA action: {0}".format(action))

    is_plsql = bool(_PLSQL_START.match(code) or _STORED_PLSQL_START.match(code))
    if not is_plsql:
        semicolons = [match.start() for match in re.finditer(r";", code)]
        if len(semicolons) > 1 or (
            semicolons and code[semicolons[0] + 1:].strip()
        ):
            raise ToolError("statement must contain only one SQL action")
        if semicolons:
            statement = statement[:semicolons[0]]
        statement = statement.rstrip()
        if not statement:
            raise ToolError("statement must contain a SQL action")
    else:
        statement = statement.rstrip()
        while statement.endswith("/"):
            statement = statement[:-1].rstrip()
        if not statement:
            raise ToolError("statement must contain a PL/SQL action")
    return statement, is_plsql


def _normalise_oradebug_commands(commands):
    if isinstance(commands, str):
        commands = [commands]
    if not isinstance(commands, list) or not commands:
        raise ToolError("commands must be a non-empty string or array of strings")
    if len(commands) > 64:
        raise ToolError("commands must contain at most 64 ORADEBUG commands")

    normalised = []
    for index, command in enumerate(commands):
        if not isinstance(command, str):
            raise ToolError("commands[{0}] must be a string".format(index))
        if any(character in command for character in ("\r", "\n", "\x00")):
            raise ToolError("commands[{0}] must be a single line".format(index))
        command = command.strip()
        prefix = re.match(r"^oradebug(?:\s+|$)", command, re.I)
        if prefix:
            command = command[prefix.end():].lstrip()
        if not command:
            raise ToolError("commands[{0}] must not be empty".format(index))
        if len(command.encode("utf-8")) > 4096:
            raise ToolError("commands[{0}] must not exceed 4096 bytes".format(index))
        normalised.append(command)
    return normalised


def _run_sqlplus_script(script, label, timeout_seconds, max_output_bytes):
    process = None
    try:
        process = subprocess.Popen(
            [_sqlplus_path(), "-R", "3", "-s", "/", "as", "sysdba"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            preexec_fn=os.setsid,
        )
        output = process.communicate(script.encode("utf-8"), timeout=timeout_seconds)[0]
    except subprocess.TimeoutExpired:
        if process is not None:
            os.killpg(process.pid, signal.SIGTERM)
        raise ToolError("{0} timed out after {1}s".format(label, timeout_seconds))
    except OSError as exc:
        raise ToolError("cannot start sqlplus: {0}".format(exc))

    text = _decode_output(output)
    if process.returncode != 0 or _ERROR_LINE.search(text):
        raise ToolError("{0} failed: {1}".format(label, text[-4096:]))
    encoded = text.encode("utf-8")
    if len(encoded) > max_output_bytes:
        text = encoded[:max_output_bytes].decode("utf-8", "replace")
        text += "\n[result truncated to {0} bytes]".format(max_output_bytes)
    return text


def execute_sysdba(arguments):
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")
    statement, is_plsql = _validate_statement(arguments.get("statement"))
    timeout_seconds = _positive_int(arguments, "timeout_seconds", 120, 3600)
    max_output_bytes = _positive_int(
        arguments, "max_output_bytes", 1048576, 16 * 1024 * 1024
    )
    commit = arguments.get("commit", False)
    if not isinstance(commit, bool):
        raise ToolError("commit must be a boolean")

    terminator = "\n/\n" if is_plsql else ";\n"
    transaction = "commit" if commit else "rollback"
    script = (
        "whenever oserror exit failure rollback\n"
        "whenever sqlerror exit sql.sqlcode rollback\n"
        "set define off\nset sqlblanklines on\nset heading on\nset feedback on\nset pagesize 50000\nset "
        "verify off\nset echo off\nset termout off\nset linesize 32767\nset long 1000000\nset "
        "longchunksize 1000000\nset trimspool on\nset tab off\nset serveroutput on size unlimited\n"
        + container_sql(arguments)
        + "set serveroutput on size unlimited\n"
        + statement
        + terminator
        + "exit success {0}\n".format(transaction)
    )
    text = _run_sqlplus_script(
        script, "SQL*Plus SYSDBA action", timeout_seconds, max_output_bytes
    )
    if text:
        return text
    return "<SYSDBA action completed; transaction {0} requested>".format(transaction)


def execute_oradebug(arguments):
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")
    commands = _normalise_oradebug_commands(arguments.get("commands"))
    timeout_seconds = _positive_int(arguments, "timeout_seconds", 120, 3600)
    max_output_bytes = _positive_int(
        arguments, "max_output_bytes", 1048576, 16 * 1024 * 1024
    )
    script = (
        "whenever oserror exit failure rollback\n"
        "whenever sqlerror exit sql.sqlcode rollback\n"
        "set define off\nset heading off\nset feedback off\nset pagesize 0\nset verify off\nset echo off\nset "
        "termout off\nset linesize 32767\nset long 1000000\nset longchunksize 1000000\nset "
        "trimspool on\nset tab off\n"
        + container_sql(arguments)
        + "".join("oradebug {0}\n".format(command) for command in commands)
        + "exit success\n"
    )
    text = _run_sqlplus_script(
        script, "SQL*Plus ORADEBUG action", timeout_seconds, max_output_bytes
    )
    return text or "<ORADEBUG commands completed without output>"


def register(registry):
    registry.register(
        "oracle_sysdba_execute",
        "Execute one SQL or PL/SQL action in the local Oracle database through "
        "OS-authenticated SQL*Plus (/ as sysdba). SQL*Plus commands, ORADEBUG, "
        "and read-only SELECT statements are rejected. DML is rolled back by "
        "default; set commit=true to request a commit. Oracle DDL may commit "
        "implicitly regardless of this option.",
        {
            "type": "object",
            "properties": {
                "container": CONTAINER_SCHEMA,
                "statement": {
                    "type": "string",
                    "description": "One SQL or PL/SQL action to execute as SYSDBA",
                },
                "commit": {
                    "type": "boolean",
                    "default": False,
                    "description": "Commit the transaction on successful completion",
                },
                "timeout_seconds": {
                    "type": "integer", "minimum": 1, "maximum": 3600, "default": 120
                },
                "max_output_bytes": {
                    "type": "integer", "minimum": 1, "maximum": 16777216,
                    "default": 1048576
                },
            },
            "required": ["statement"],
            "additionalProperties": False,
        },
        execute_sysdba,
    )
    registry.register(
        "oracle_oradebug",
        "Run one ORADEBUG command or an ordered command array in one local "
        "OS-authenticated SQL*Plus session (/ as sysdba). Supply command bodies "
        "such as 'setmypid', 'setospid 1234', and 'tracefile_name'; the optional "
        "ORADEBUG prefix is accepted.",
        {
            "type": "object",
            "properties": {
                "container": CONTAINER_SCHEMA,
                "commands": {
                    "oneOf": [
                        {"type": "string"},
                        {
                            "type": "array",
                            "items": {"type": "string"},
                            "minItems": 1,
                            "maxItems": 64,
                        },
                    ],
                    "description": "One ORADEBUG command body or an ordered command array",
                },
                "timeout_seconds": {
                    "type": "integer", "minimum": 1, "maximum": 3600, "default": 120
                },
                "max_output_bytes": {
                    "type": "integer", "minimum": 1, "maximum": 16777216,
                    "default": 1048576
                },
            },
            "required": ["commands"],
            "additionalProperties": False,
        },
        execute_oradebug,
    )
