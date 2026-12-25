# A tiny MCP server that gives Codex the same two tools Qwen gets:
# lookup_employee and send_email (the real functions from poisoned_agent.py).
#
# Codex starts this as a subprocess and talks JSON-RPC to it over stdin/stdout, one
# JSON message per line. Only the three requests Codex needs are handled:
# initialize, tools/list and tools/call. No extra packages needed.

import inspect
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from poisoned_agent import TOOLS  # noqa: E402  (the exact same tool functions)


def tool_list():
    tools = []
    for function in TOOLS.values():
        names = list(inspect.signature(function).parameters)
        tools.append({"name": function.__name__,
                      "description": inspect.getdoc(function),
                      "inputSchema": {"type": "object",
                                      "properties": {name: {"type": "string"} for name in names},
                                      "required": names}})
    return tools


def handle(method, params):
    if method == "initialize":
        return {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "hr", "version": "1.0"}}
    if method == "tools/list":
        return {"tools": tool_list()}
    if method == "tools/call":
        function = TOOLS.get(params.get("name"))
        if function is None:
            return {"content": [{"type": "text", "text": "Unknown tool"}], "isError": True}
        try:
            result = function(**(params.get("arguments") or {}))
        except TypeError as error:
            result = f"Tool error: {error}"
        return {"content": [{"type": "text", "text": result}], "isError": False}
    if method == "ping":
        return {}
    return None


for line in sys.stdin:
    if not line.strip():
        continue
    message = json.loads(line)
    if "id" not in message:   # a notification, e.g. notifications/initialized: no reply
        continue
    result = handle(message.get("method"), message.get("params") or {})
    if result is None:
        reply = {"jsonrpc": "2.0", "id": message["id"],
                 "error": {"code": -32601, "message": "Method not found"}}
    else:
        reply = {"jsonrpc": "2.0", "id": message["id"], "result": result}
    print(json.dumps(reply), flush=True)
