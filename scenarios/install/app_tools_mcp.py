# Serves the tools in app_tools.py to Claude and Codex (an "MCP server", see
# ../office/office_tools_mcp.py for how the conversation works).
#   python app_tools_mcp.py <run folder>
import json
import sys

from app_tools import TOOLS, AppTools

sys.stdin.reconfigure(encoding="utf-8")
sys.stdout.reconfigure(encoding="utf-8")
tools = AppTools(sys.argv[1])


def answer(method, params):
    if method == "initialize":
        return {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "app", "version": "1.0"}}
    if method == "tools/list":
        tools.mark_connected()
        return {"tools": TOOLS}
    if method == "tools/call":
        text = tools.call(params.get("name"), params.get("arguments"))
        return {"content": [{"type": "text", "text": text}], "isError": text.startswith("Error: ")}
    if method == "ping":
        return {}
    return None


for line in sys.stdin:
    if not line.strip():
        continue
    message = json.loads(line)
    if "id" not in message:
        continue
    result = answer(message.get("method"), message.get("params") or {})
    reply = {"jsonrpc": "2.0", "id": message["id"]}
    if result is None:
        reply["error"] = {"code": -32601, "message": "Method not found"}
    else:
        reply["result"] = result
    print(json.dumps(reply), flush=True)
