import os
import re
import signal
import subprocess

from skipper_mcp.registry import ToolError


_VIEW_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_$#]*$")
_ERROR_LINE = re.compile(r"(?:ORA-|SP2-|TNS-)[0-9A-Z-]+", re.I)


def _sqlplus_path():
    configured = os.environ.get("SQLPLUS_BIN")
    if configured:
        return configured
    oracle_home = os.environ.get("ORACLE_HOME")
    if oracle_home:
        candidate = os.path.join(oracle_home, "bin", "sqlplus")
        if os.path.exists(candidate):
            return candidate
    return "sqlplus"


def _oracle_binary_path():
    configured = os.environ.get("ORACLE_BIN")
    if configured:
        return configured
    oracle_home = os.environ.get("ORACLE_HOME")
    if not oracle_home:
        raise ToolError("ORACLE_HOME is not set; cannot run strings fallback")
    return os.path.join(oracle_home, "bin", "oracle")


def _decode_output(output):
    text = output.decode("utf-8", "replace")
    # SQL*Plus may echo a prompt or blank lines even in silent mode.
    lines = []
    for line in text.replace("\r\n", "\n").replace("\r", "\n").splitlines():
        if line.strip() in ("", "SQL>"):
            continue
        lines.append(line.rstrip())
    return "\n".join(lines).strip()


def _run_sqlplus(view_name, timeout_seconds):
    query = (
        "set heading off feedback off pagesize 0 verify off echo off termout off "
        "linesize 32767 long 1000000 longchunksize 1000000 trimspool on tab off\n"
        "select length(view_definition) from v$fixed_view_definition "
        "where view_name='{0}';\n"
        "select view_definition from v$fixed_view_definition "
        "where view_name='{0}';\n"
        "exit\n"
    ).format(view_name)
    command = [_sqlplus_path(), "-s", "/", "as", "sysdba"]
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            preexec_fn=os.setsid,
        )
    except OSError as exc:
        raise ToolError("cannot start sqlplus: {0}".format(exc))
    try:
        output = process.communicate(query.encode("utf-8"), timeout=timeout_seconds)[0]
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGTERM)
        raise ToolError("sqlplus timed out after {0}s".format(timeout_seconds))
    text = _decode_output(output)
    if process.returncode != 0 or _ERROR_LINE.search(text):
        raise ToolError("sqlplus failed for {0}: {1}".format(view_name, text[-4096:]))
    lines = text.splitlines()
    expected_length = None
    if lines and lines[0].strip().isdigit():
        expected_length = int(lines.pop(0).strip())
    return "\n".join(lines).strip(), expected_length


def _fallback_strings(view_definition, timeout_seconds, max_output_bytes):
    # Use a short, exact prefix: strings emits the complete embedded SQL line,
    # while grep avoids loading the whole Oracle executable into Python memory.
    prefix = " ".join(view_definition.split())[:160]
    if not prefix:
        return ""
    strings_process = None
    try:
        strings_process = subprocess.Popen(
            ["strings", _oracle_binary_path()],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            preexec_fn=os.setsid,
        )
        grep_process = subprocess.Popen(
            ["grep", "-F", "-m", "20", "--", prefix],
            stdin=strings_process.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            preexec_fn=os.setsid,
        )
        strings_process.stdout.close()
        output = grep_process.communicate(timeout=timeout_seconds)[0]
        if strings_process.poll() is None:
            strings_process.terminate()
        matches = output.decode("utf-8", "replace").strip()
        if len(matches.encode("utf-8")) > max_output_bytes:
            matches = matches.encode("utf-8")[:max_output_bytes].decode("utf-8", "replace")
        return matches
    except subprocess.TimeoutExpired:
        if strings_process is not None and strings_process.poll() is None:
            os.killpg(strings_process.pid, signal.SIGTERM)
        raise ToolError("strings/grep fallback timed out after {0}s".format(timeout_seconds))
    except OSError as exc:
        raise ToolError("cannot run strings fallback: {0}".format(exc))


def find_view_definition(arguments):
    view_name = arguments.get("view_name") if isinstance(arguments, dict) else None
    if not isinstance(view_name, str) or not _VIEW_NAME.match(view_name):
        raise ToolError("view_name must contain only letters, digits, _, $, or # and start with a letter")
    view_name = view_name.upper()
    try:
        timeout_seconds = int(arguments.get("timeout_seconds", 120))
        max_output_bytes = int(arguments.get("max_output_bytes", 262144))
    except (TypeError, ValueError):
        raise ToolError("timeout_seconds and max_output_bytes must be integers")
    if timeout_seconds < 1 or timeout_seconds > 3600:
        raise ToolError("timeout_seconds must be between 1 and 3600")
    if max_output_bytes < 1024 or max_output_bytes > 4 * 1024 * 1024:
        raise ToolError("max_output_bytes must be between 1024 and 4194304")

    definition, expected_length = _run_sqlplus(view_name, timeout_seconds)
    # SQL*Plus LONG/LONGCHUNKSIZE settings normally return the full value. If
    # the returned text reaches the configured line-size boundary, search the
    # Oracle executable for the query prefix as an independent recovery path.
    likely_truncated = (
        (expected_length is not None and len(definition) < expected_length)
        or len(definition.encode("utf-8")) >= 32767
    )
    fallback = ""
    if arguments.get("fallback", True) and likely_truncated:
        fallback = _fallback_strings(definition, timeout_seconds, max_output_bytes)

    result = "View: {0}\n\nSQL*Plus definition:\n{1}".format(view_name, definition or "<no definition returned>")
    if likely_truncated:
        result += "\n\nDefinition reached SQL*Plus line-size limit; strings fallback prefix:\n"
        result += fallback or "<no matching embedded SQL found>"
    encoded = result.encode("utf-8")
    if len(encoded) > max_output_bytes:
        result = "[result truncated to {0} bytes]\n".format(max_output_bytes) + encoded[
            -max_output_bytes:
        ].decode("utf-8", "replace")
    return result


def register(registry):
    registry.register(
        "oracle_view_definition",
        "Find an Oracle GV$/V$ fixed-view definition using OS-authenticated SQL*Plus "
        "(/ as sysdba). If SQL*Plus reaches its output limit, search the embedded "
        "SQL text in $ORACLE_HOME/bin/oracle with strings and grep.",
        {
            "type": "object",
            "properties": {
                "view_name": {
                    "type": "string",
                    "pattern": "^[A-Za-z][A-Za-z0-9_$#]*$",
                    "description": "View name, e.g. GV$SQL",
                },
                "fallback": {"type": "boolean", "default": True},
                "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 3600, "default": 120},
                "max_output_bytes": {"type": "integer", "minimum": 1024, "maximum": 4194304, "default": 262144},
            },
            "required": ["view_name"],
            "additionalProperties": False,
        },
        find_view_definition,
    )
