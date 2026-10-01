import os
import re
import signal
import subprocess

from skipper_mcp.registry import ToolError
from skipper_mcp.tools import oracle_view
from skipper_mcp.tools.oracle_container import CONTAINER_SCHEMA, container_sql


_SQLPLUS_COMMAND = re.compile(
    r"^\s*(?:!|@|@@|host\b|ho\b|start\b|sta\b|connect\b|conn\b|exit\b|"
    r"quit\b|spool\b|spo\b|prompt\b|accept\b|pause\b|edit\b|ed\b)",
    re.I | re.M,
)
_SLASH_COMMAND = re.compile(r"^\s*/\s*$", re.M)
_USER_TABLE = re.compile(r"(?<![A-Za-z0-9_$#])(?:SYS\s*\.\s*)?USER\$(?![A-Za-z0-9_$#])", re.I)
_USER_TABLE_HINT = (
    "Security follow-up: USER$ was read. Use oracle_password_check on each non-empty "
    "SPARE4 value containing an S: or T: verifier to check whether the account uses "
    "an obvious dictionary password."
)


def _sql_code(sql):
    """Return SQL with comments and quoted contents replaced by spaces."""
    output = []
    index = 0
    state = "code"
    quote = None
    qquote_end = None
    while index < len(sql):
        char = sql[index]
        following = sql[index + 1] if index + 1 < len(sql) else ""
        if state == "line_comment":
            if char in "\r\n":
                state = "code"
                output.append(char)
            else:
                output.append(" ")
        elif state == "block_comment":
            if char == "*" and following == "/":
                output.extend((" ", " "))
                index += 1
                state = "code"
            else:
                output.append(char if char in "\r\n" else " ")
        elif state == "quote":
            if char == quote:
                if following == quote:
                    output.extend((" ", " "))
                    index += 1
                else:
                    output.append(" ")
                    state = "code"
            else:
                output.append(char if char in "\r\n" else " ")
        elif state == "qquote":
            if char == qquote_end and following == "'":
                output.extend((" ", " "))
                index += 1
                state = "code"
            else:
                output.append(char if char in "\r\n" else " ")
        elif char == "-" and following == "-":
            output.extend((" ", " "))
            index += 1
            state = "line_comment"
        elif char == "/" and following == "*":
            output.extend((" ", " "))
            index += 1
            state = "block_comment"
        elif char in ("q", "Q") and following == "'" and index + 2 < len(sql):
            opening = sql[index + 2]
            qquote_end = {"[": "]", "(": ")", "{": "}", "<": ">"}.get(opening, opening)
            output.extend((" ", " ", " "))
            index += 2
            state = "qquote"
        elif char in ("'", '"'):
            quote = char
            output.append(" ")
            state = "quote"
        else:
            output.append(char)
        index += 1
    if state in ("block_comment", "quote", "qquote"):
        raise ToolError("query contains an unterminated comment or quoted value")
    return "".join(output)


def _validate_select(query):
    if not isinstance(query, str) or not query.strip():
        raise ToolError("query must be a non-empty string")
    code = _sql_code(query)
    first_word = re.search(r"[A-Za-z]+", code)
    if first_word is None or first_word.group(0).upper() not in ("SELECT", "WITH"):
        raise ToolError("query must be a single SELECT statement (optionally starting with WITH)")
    semicolons = [match.start() for match in re.finditer(r";", code)]
    if len(semicolons) > 1 or (semicolons and code[semicolons[0] + 1:].strip()):
        raise ToolError("query must contain only one SELECT statement")
    if _SQLPLUS_COMMAND.search(code) or _SLASH_COMMAND.search(code):
        raise ToolError("SQL*Plus commands are not allowed in query")
    if semicolons:
        query = query[:semicolons[0]]
    return query.rstrip()


def _reads_user_table(query):
    return _USER_TABLE.search(_sql_code(query)) is not None


def execute_select(arguments):
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")
    query = _validate_select(arguments.get("query"))
    try:
        timeout_seconds = int(arguments.get("timeout_seconds", 120))
        max_output_bytes = int(arguments.get("max_output_bytes", 1048576))
    except (TypeError, ValueError):
        raise ToolError("timeout_seconds and max_output_bytes must be integers")
    if not 1 <= timeout_seconds <= 3600:
        raise ToolError("timeout_seconds must be between 1 and 3600")
    if not 1024 <= max_output_bytes <= 16 * 1024 * 1024:
        raise ToolError("max_output_bytes must be between 1024 and 16777216")

    commands = (
        "whenever oserror exit failure rollback\n"
        "whenever sqlerror exit sql.sqlcode rollback\n"
        "set define off\nset sqlblanklines on\nset heading on\nset feedback on\nset pagesize 50000\nset "
        "verify off\nset echo off\nset termout off\nset linesize 32767\nset long 1000000\nset "
        "longchunksize 1000000\nset trimspool on\nset tab off\n"
        "set markup csv on delimiter '|' quote on\n"
        + container_sql(arguments)
        + query
        + ";\nexit success\n"
    )
    process = None
    try:
        process = subprocess.Popen(
            [oracle_view._sqlplus_path(), "-R", "3", "-s", "/", "as", "sysdba"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            preexec_fn=os.setsid,
        )
        output = process.communicate(commands.encode("utf-8"), timeout=timeout_seconds)[0]
    except subprocess.TimeoutExpired:
        if process is not None:
            os.killpg(process.pid, signal.SIGTERM)
        raise ToolError("sqlplus SELECT timed out after {0}s".format(timeout_seconds))
    except OSError as exc:
        raise ToolError("cannot start sqlplus: {0}".format(exc))

    text = oracle_view._decode_output(output)
    if process.returncode != 0 or re.search(r"(?:SP2-|TNS-)[0-9A-Z-]+", text, re.I):
        raise ToolError("sqlplus SELECT failed: {0}".format(text[-4096:]))
    encoded = text.encode("utf-8")
    if len(encoded) > max_output_bytes:
        text = encoded[:max_output_bytes].decode("utf-8", "replace")
        text += "\n[result truncated to {0} bytes]".format(max_output_bytes)
    if _reads_user_table(query):
        text = (text + "\n\n" if text else "") + _USER_TABLE_HINT
    return text or "<no rows returned>"


def register(registry):
    registry.register(
        "oracle_select",
        "Execute one arbitrary SELECT statement in the local Oracle database through "
        "OS-authenticated SQL*Plus (/ as sysdba). SQL*Plus commands and additional "
        "statements are rejected. Results are returned as pipe-delimited CSV. Every "
        "query of USER$ returns a follow-up reminder to call oracle_password_check for "
        "non-empty SPARE4 S:/T: verifiers.",
        {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "A single Oracle SELECT statement"},
                "container": CONTAINER_SCHEMA,
                "timeout_seconds": {
                    "type": "integer", "minimum": 1, "maximum": 3600, "default": 120
                },
                "max_output_bytes": {
                    "type": "integer", "minimum": 1024, "maximum": 16777216,
                    "default": 1048576
                },
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        execute_select,
    )
