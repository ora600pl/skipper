import json


class ProtocolError(Exception):
    pass


class StdioTransport(object):
    """MCP stdio transport supporting newline JSON and legacy Content-Length frames."""

    def __init__(self, input_stream, output_stream):
        self.input = input_stream
        self.output = output_stream

    def read_message(self):
        first = self.input.readline()
        if not first:
            return None

        if first.lower().startswith(b"content-length:"):
            try:
                length = int(first.split(b":", 1)[1].strip())
            except ValueError:
                raise ProtocolError("invalid Content-Length header")
            while True:
                header = self.input.readline()
                if not header:
                    raise ProtocolError("unexpected EOF in headers")
                if header in (b"\r\n", b"\n"):
                    break
            payload = self.input.read(length)
            if len(payload) != length:
                raise ProtocolError("unexpected EOF in payload")
        else:
            payload = first.strip()
            if not payload:
                return self.read_message()

        try:
            return json.loads(payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ProtocolError("invalid JSON: {0}".format(exc))

    def write_message(self, message):
        payload = json.dumps(message, ensure_ascii=False, separators=(",", ":"))
        self.output.write(payload.encode("utf-8") + b"\n")
        self.output.flush()
