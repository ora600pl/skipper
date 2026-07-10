import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from skipper_mcp.protocol import ProtocolError


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class McpHttpServer(ThreadingHTTPServer):
    def __init__(self, address, handler, mcp_server, mcp_path="/mcp"):
        self.mcp_server = mcp_server
        self.mcp_path = mcp_path
        super(McpHttpServer, self).__init__(address, handler)


class McpHttpHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SkipperMCP/0.1"
    max_body_size = 1024 * 1024

    def log_message(self, message, *args):
        # HTTP diagnostics belong on stderr; stdout remains clean for --stdio mode.
        super(McpHttpHandler, self).log_message(message, *args)

    def _json_response(self, status, body=None, extra_headers=None):
        payload = b"" if body is None else json.dumps(
            body, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def _allowed_origin(self):
        origin = self.headers.get("Origin")
        if not origin:
            return True
        configured = os.environ.get("SKIPPER_ALLOWED_ORIGINS", "")
        allowed = [item.strip() for item in configured.split(",") if item.strip()]
        return origin in allowed

    def _protocol_supported(self):
        version = self.headers.get("MCP-Protocol-Version")
        if not version:
            return True
        return version in self.server.mcp_server.supported_protocols

    def do_POST(self):
        if self.path != self.server.mcp_path:
            self._json_response(404, {"error": "not found"})
            return
        if not self._allowed_origin():
            self._json_response(403, {"error": "origin not allowed"})
            return
        if not self._protocol_supported():
            self._json_response(400, {"error": "unsupported MCP-Protocol-Version"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._json_response(400, {"error": "invalid Content-Length"})
            return
        if length <= 0 or length > self.max_body_size:
            self._json_response(413, {"error": "request body size is invalid"})
            return
        try:
            message = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            self._json_response(
                400,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "invalid JSON: {0}".format(exc)}},
            )
            return

        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            self._json_response(
                400,
                {"jsonrpc": "2.0", "id": message.get("id") if isinstance(message, dict) else None,
                 "error": {"code": -32600, "message": "invalid request"}},
            )
            return
        try:
            response = self.server.mcp_server.dispatch(message)
        except ProtocolError as exc:
            self._json_response(
                400,
                {"jsonrpc": "2.0", "id": message.get("id"), "error": {"code": -32600, "message": str(exc)}},
            )
            return
        if response is None:
            self._json_response(202)
        else:
            self._json_response(200, response)

    def do_GET(self):
        if self.path == "/health":
            self._json_response(200, {"status": "ok", "server": "skipper"})
            return
        if self.path == self.server.mcp_path:
            self._json_response(405, {"error": "SSE stream not supported"}, {"Allow": "POST"})
            return
        self._json_response(404, {"error": "not found"})

    def do_DELETE(self):
        if self.path == self.server.mcp_path:
            self._json_response(405, {"error": "session termination not supported"}, {"Allow": "POST"})
            return
        self._json_response(404, {"error": "not found"})


def serve_http(mcp_server, host, port, mcp_path):
    httpd = McpHttpServer((host, port), McpHttpHandler, mcp_server, mcp_path)
    print(
        "Skipper MCP listening on http://{0}:{1}{2}".format(host, httpd.server_port, mcp_path),
        file=__import__("sys").stderr,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
