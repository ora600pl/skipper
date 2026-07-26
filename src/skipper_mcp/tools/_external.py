import os
import re
import signal
import subprocess

from skipper_mcp.registry import ToolError


_PROGRESS_RE = re.compile(r"\rScanned: \d+ ?%")


def run_external(command, tool_name, timeout_seconds, max_output_bytes, clean_progress=False):
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            preexec_fn=os.setsid,
        )
    except OSError as exc:
        raise ToolError("cannot start {0}: {1}".format(tool_name, exc))

    try:
        output = process.communicate(timeout=timeout_seconds)[0]
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            output = process.communicate(timeout=5)[0]
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            output = process.communicate()[0]
        tail = output[-max_output_bytes:].decode("utf-8", "replace")
        raise ToolError(
            "{0} timed out after {1}s\n{2}".format(tool_name, timeout_seconds, tail)
        )

    text = output.decode("utf-8", "replace")
    if clean_progress:
        text = _PROGRESS_RE.sub("", text)
    encoded = text.encode("utf-8")
    if len(encoded) > max_output_bytes:
        text = "[output truncated to last {0} bytes]\n".format(max_output_bytes)
        text += encoded[-max_output_bytes:].decode("utf-8", "replace")
    if process.returncode != 0:
        raise ToolError(
            "{0} exited with status {1}\n{2}".format(tool_name, process.returncode, text)
        )
    return text
