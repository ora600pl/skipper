import re

from skipper_mcp.registry import ToolError


CONTAINER_SCHEMA = {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_$#]{0,127}$",
                    "description": "Optional PDB/container name; switched in the same SQL*Plus session"}


def container_sql(arguments):
    name = arguments.get("container")
    if name is None:
        return ""
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_$#]{0,127}", name):
        raise ToolError("container must be an unquoted Oracle identifier")
    return 'alter session set container = "{0}";\n'.format(name.upper())
