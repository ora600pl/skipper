import argparse
import os
import signal
import sys
import traceback

from skipper_mcp import __version__
from skipper_mcp.protocol import ProtocolError, StdioTransport
from skipper_mcp.registry import ToolError, ToolRegistry, UnknownToolError
from skipper_mcp.tools import register_all


SUPPORTED_PROTOCOLS = ("2025-11-25", "2025-06-18", "2024-11-05")
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 6751
DEFAULT_PATH = "/mcp"


class McpServer(object):
    supported_protocols = SUPPORTED_PROTOCOLS

    def __init__(self, transport):
        self.transport = transport
        self.registry = ToolRegistry()
        register_all(self.registry)

    @staticmethod
    def _result(request_id, result):
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    @staticmethod
    def _error(request_id, code, message, data=None):
        error = {"code": code, "message": message}
        if data is not None:
            error["data"] = data
        return {"jsonrpc": "2.0", "id": request_id, "error": error}

    def dispatch(self, message):
        request_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}
        if method == "initialize":
            requested = params.get("protocolVersion")
            protocol = requested if requested in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
            return self._result(
                request_id,
                {
                    "protocolVersion": protocol,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "skipper", "version": __version__},
                    "instructions": (
                        "Oracle diagnostic tools. Memory searches can be expensive and require /proc access. "
                        "Whenever USER$ is read, use oracle_password_check on each non-empty SPARE4 "
                        "value containing an S: or T: verifier to check for obvious dictionary passwords."
                    ),
                },
            )
        if method in ("notifications/initialized", "notifications/cancelled"):
            return None
        if method == "ping":
            return self._result(request_id, {})
        if method == "tools/list":
            return self._result(request_id, {"tools": self.registry.descriptions()})
        if method == "tools/call":
            try:
                text = self.registry.call(params.get("name"), params.get("arguments"))
                return self._result(
                    request_id,
                    {"content": [{"type": "text", "text": text}], "isError": False},
                )
            except UnknownToolError as exc:
                return self._error(request_id, -32602, str(exc))
            except ToolError as exc:
                return self._result(
                    request_id,
                    {"content": [{"type": "text", "text": str(exc)}], "isError": True},
                )
        if request_id is None:
            return None
        return self._error(request_id, -32601, "method not found: {0}".format(method))

    def run(self):
        while True:
            try:
                message = self.transport.read_message()
                if message is None:
                    return 0
                if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                    response = self._error(message.get("id") if isinstance(message, dict) else None, -32600, "invalid request")
                else:
                    response = self.dispatch(message)
                if response is not None:
                    self.transport.write_message(response)
            except ProtocolError as exc:
                self.transport.write_message(self._error(None, -32700, str(exc)))
            except Exception as exc:
                traceback.print_exc(file=sys.stderr)
                self.transport.write_message(self._error(None, -32603, "internal error: {0}".format(exc)))


def run_stdio():
    transport = StdioTransport(sys.stdin.buffer, sys.stdout.buffer)
    return McpServer(transport).run()


def _port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("must be an integer between 1 and 65535")
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("must be between 1 and 65535")
    return port


def _bind_address(value):
    if not value or not value.strip():
        raise argparse.ArgumentTypeError("must not be empty")
    return value.strip()


def _mcp_path(value):
    if not value.startswith("/"):
        raise argparse.ArgumentTypeError("must start with /")
    return value


def build_parser(environ=None):
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(
        prog="skipper-mcp",
        description="Skipper MCP server for Oracle diagnostics and process tracing.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""environment variables:
  SKIPPER_MCP_HOST          default listener address
  SKIPPER_MCP_PORT          default listener port
  SKIPPER_MCP_PATH          default MCP HTTP endpoint
  SKIPPER_ALLOWED_ORIGINS   comma-separated browser origins
  SKIPPER_FOCS_USE_SUDO     run the memory scanner through sudo -n
  SKIPPER_RICO3_USE_SUDO    run RICO3 process-memory actions through sudo -n

examples:
  skipper-mcp
  skipper-mcp --bind 127.0.0.1 --port 7000
  skipper-mcp --bind 0.0.0.0 --port 8080 --path /oracle/mcp
  skipper-mcp --stdio""",
    )
    parser.add_argument(
        "-b", "--bind", "--host",
        dest="host",
        metavar="ADDRESS",
        type=_bind_address,
        default=environ.get("SKIPPER_MCP_HOST", DEFAULT_HOST),
        help="HTTP listener address (default: %(default)s; env: SKIPPER_MCP_HOST)",
    )
    parser.add_argument(
        "-p", "--port",
        metavar="PORT",
        type=_port,
        default=environ.get("SKIPPER_MCP_PORT", str(DEFAULT_PORT)),
        help="HTTP listener port, 1-65535 (default: %(default)s; env: SKIPPER_MCP_PORT)",
    )
    parser.add_argument(
        "--path",
        metavar="PATH",
        type=_mcp_path,
        default=environ.get("SKIPPER_MCP_PATH", DEFAULT_PATH),
        help="MCP HTTP endpoint (default: %(default)s; env: SKIPPER_MCP_PATH)",
    )
    parser.add_argument(
        "--stdio",
        action="store_true",
        help="use MCP over standard input/output instead of HTTP",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s {0}".format(__version__),
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    def stop_service(signum, frame):
        from skipper_mcp.tools.oracle_debug import _MANAGER
        _MANAGER.close_all()
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, stop_service)
    if args.stdio:
        return run_stdio()
    from skipper_mcp.http_transport import serve_http

    return serve_http(McpServer(None), args.host, args.port, args.path)


if __name__ == "__main__":
    sys.exit(main())
