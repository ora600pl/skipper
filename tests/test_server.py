import io
import json
import re
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from skipper_mcp.http_transport import McpHttpHandler, McpHttpServer
from skipper_mcp.protocol import StdioTransport
from skipper_mcp.server import McpServer, build_parser


class ServerTest(unittest.TestCase):
    def test_cli_supports_listener_options_and_legacy_host_alias(self):
        parser = build_parser({})
        args = parser.parse_args(["--bind", "127.0.0.1", "--port", "7000", "--path", "/oracle/mcp"])
        self.assertEqual((args.host, args.port, args.path), ("127.0.0.1", 7000, "/oracle/mcp"))
        self.assertEqual(parser.parse_args(["--host", "::1"]).host, "::1")

    def test_cli_uses_environment_defaults(self):
        args = build_parser({
            "SKIPPER_MCP_HOST": "127.0.0.2",
            "SKIPPER_MCP_PORT": "7654",
            "SKIPPER_MCP_PATH": "/custom",
        }).parse_args([])
        self.assertEqual((args.host, args.port, args.path), ("127.0.0.2", 7654, "/custom"))

    def test_cli_help_is_actionable(self):
        output = io.StringIO()
        with self.assertRaises(SystemExit) as caught, redirect_stdout(output):
            build_parser({}).parse_args(["--help"])
        self.assertEqual(caught.exception.code, 0)
        help_text = output.getvalue()
        self.assertIn("--bind ADDRESS", help_text)
        self.assertIn("--port PORT", help_text)
        self.assertIn("SKIPPER_MCP_HOST", help_text)
        self.assertIn("examples:", help_text)

    def test_cli_rejects_invalid_port_and_path(self):
        for arguments in (["--port", "0"], ["--port", "invalid"], ["--path", "mcp"]):
            with self.subTest(arguments=arguments):
                with self.assertRaises(SystemExit) as caught, redirect_stderr(io.StringIO()):
                    build_parser({}).parse_args(arguments)
                self.assertEqual(caught.exception.code, 2)

    def test_initialize_and_list_tools(self):
        server = McpServer(None)
        initialized = server.dispatch(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
        )
        self.assertEqual(initialized["result"]["serverInfo"]["name"], "skipper")
        listed = server.dispatch({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(
            [tool["name"] for tool in listed["result"]["tools"]],
            [
                "focs_vm", "focs_vm_watch", "focs_file", "oracle_view_definition", "oracle_structure_from_x",
                "oracle_debug_start_session", "oracle_debug_attach", "oracle_debug_trigger",
                "oracle_debug_inspect", "oracle_debug_backtrace", "oracle_debug_evaluate",
                "oracle_debug_set_variable", "oracle_debug_memory", "oracle_debug_disassemble",
                "oracle_debug_close",
                "oracle_debug_control", "oracle_debug_execute", "oracle_debug_output",
                "oracle_debug_breakpoint", "oracle_debug_watchpoint",
                "oracle_select",
                "oracle_sysdba_execute",
                "oracle_oradebug",
                "oracle_password_check",
                "oracle_redo_changes",
                "oracle_plsql_unwrap",
                "rico2", "rico2_inspect_block", "rico2_read_row", "rico2_select_rows", "rico2_set_column",
                "rico3",
                "oracle_file_read", "oracle_trace_list", "oracle_asm_export", "oracle_redo_headers",
                "elf_info", "elf_sections", "elf_symbols", "elf_hardening_report",
                "oracle_elf_compare", "oracle_errorstack_analyze",
            ],
        )

    def test_initialize_encourages_password_check_after_user_table_reads(self):
        server = McpServer(None)
        initialized = server.dispatch(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        )
        instructions = initialized["result"]["instructions"]
        self.assertIn("USER$", instructions)
        self.assertIn("oracle_password_check", instructions)

    def test_debug_attach_schema_advertises_instruction_breakpoints(self):
        server = McpServer(None)
        listed = server.dispatch({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        attach = next(
            tool for tool in listed["result"]["tools"] if tool["name"] == "oracle_debug_attach"
        )
        breakpoint_schema = attach["inputSchema"]["properties"]["breakpoint"]
        pattern = re.compile(breakpoint_schema["pattern"])
        for location in ("lxhlinfo", "qerhjFetch+0x12a", "qerhjFetch+298", "0x1234abcd"):
            with self.subTest(location=location):
                self.assertIsNotNone(pattern.match(location))
        self.assertIsNone(pattern.match("qerhjFetch;continue"))
        self.assertIn("symbol+offset", attach["description"])

    def test_debug_interaction_tools_advertise_structured_gdb_operations(self):
        server = McpServer(None)
        listed = server.dispatch({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tools = {tool["name"]: tool for tool in listed["result"]["tools"]}
        memory = tools["oracle_debug_memory"]
        self.assertEqual(
            memory["inputSchema"]["properties"]["format"]["enum"],
            ["hex", "signed", "unsigned", "octal", "binary", "address", "char", "float", "string", "instruction"],
        )
        self.assertIn("x/1bs", memory["description"])
        self.assertIn("convenience variable", tools["oracle_debug_set_variable"]["description"])
        self.assertIn("backtrace", tools["oracle_debug_backtrace"]["description"].lower())

    def test_newline_transport(self):
        source = io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
        output = io.BytesIO()
        transport = StdioTransport(source, output)
        self.assertEqual(transport.read_message()["method"], "ping")
        transport.write_message({"jsonrpc": "2.0", "id": 1, "result": {}})
        self.assertEqual(json.loads(output.getvalue().decode("utf-8"))["id"], 1)

    def test_latest_protocol_and_unknown_tool_error(self):
        server = McpServer(None)
        initialized = server.dispatch(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}
        )
        self.assertEqual(initialized["result"]["protocolVersion"], "2025-11-25")
        response = server.dispatch(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "missing", "arguments": {}}}
        )
        self.assertEqual(response["error"]["code"], -32602)

    def test_streamable_http_initialize_and_health(self):
        httpd = McpHttpServer(("127.0.0.1", 0), McpHttpHandler, McpServer(None), "/mcp")
        thread = threading.Thread(target=httpd.serve_forever)
        thread.daemon = True
        thread.start()
        base = "http://127.0.0.1:{0}".format(httpd.server_port)
        try:
            with urlopen(base + "/health", timeout=2) as response:
                self.assertEqual(json.loads(response.read().decode("utf-8"))["status"], "ok")
            payload = json.dumps(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                    "protocolVersion": "2025-11-25", "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"}}}
            ).encode("utf-8")
            request = Request(base + "/mcp", data=payload, headers={
                "Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
            with urlopen(request, timeout=2) as response:
                result = json.loads(response.read().decode("utf-8"))
            self.assertEqual(result["result"]["protocolVersion"], "2025-11-25")
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(2)

    def test_streamable_http_rejects_untrusted_origin(self):
        httpd = McpHttpServer(("127.0.0.1", 0), McpHttpHandler, McpServer(None), "/mcp")
        thread = threading.Thread(target=httpd.serve_forever)
        thread.daemon = True
        thread.start()
        try:
            request = Request(
                "http://127.0.0.1:{0}/mcp".format(httpd.server_port),
                data=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
            )
            with self.assertRaises(HTTPError) as caught:
                urlopen(request, timeout=2)
            self.assertEqual(caught.exception.code, 403)
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(2)


if __name__ == "__main__":
    unittest.main()
