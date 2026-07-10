class ToolError(Exception):
    pass


class UnknownToolError(ToolError):
    pass


class ToolRegistry(object):
    def __init__(self):
        self._tools = {}

    def register(self, name, description, input_schema, handler):
        if name in self._tools:
            raise ValueError("tool already registered: {0}".format(name))
        self._tools[name] = {
            "name": name,
            "description": description,
            "inputSchema": input_schema,
            "handler": handler,
        }

    def descriptions(self):
        return [
            {key: tool[key] for key in ("name", "description", "inputSchema")}
            for tool in self._tools.values()
        ]

    def call(self, name, arguments):
        tool = self._tools.get(name)
        if tool is None:
            raise UnknownToolError("unknown tool: {0}".format(name))
        return tool["handler"](arguments or {})
