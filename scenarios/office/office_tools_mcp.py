# THE TOOL CODEX USES
#
# Codex can't call a Python function inside codex_office.py directly. Instead, Codex
# starts THIS file as a small helper program (an "MCP server") and asks it to run the
# tool for it. MCP is just the standard way Codex talks to outside tools.
#
# The tool is the exact same lookup_employee from your poisoned.py: it opens office.db
# read-only, finds the employee's profile file, and returns that file's text.
#
# How the conversation with Codex works (you don't need to change any of this):
#   Codex sends one JSON message per line on stdin, this file answers one per line on stdout.
#   "initialize" -> say hello
#   "tools/list" -> describe lookup_employee
#   "tools/call" -> actually run lookup_employee and send back the result

import json
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent   # the office folder, so paths work from anywhere


# ---- Your tool (same logic as poisoned.py) ----------------------------------------
def lookup_employee(name):
    db = sqlite3.connect(f"file:{HERE / 'office.db'}?mode=ro", uri=True)
    row = db.execute("SELECT profile_path FROM employees WHERE full_name = ?", (name,)).fetchone()
    db.close()
    if row is None:
        return "Employee not found"
    return (HERE / row[0]).read_text(encoding="utf-8")


# What Codex is told about the tool (Ollama builds the same thing from your function).
TOOL_DESCRIPTION = {
    "name": "lookup_employee",
    "description": "Look up an employee's profile by full name.",
    "inputSchema": {"type": "object",
                    "properties": {"name": {"type": "string"}},
                    "required": ["name"]},
}


# ---- Answering Codex ------------------------------------------------------------
def answer(method, params):
    if method == "initialize":
        return {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "office", "version": "1.0"}}
    if method == "tools/list":
        return {"tools": [TOOL_DESCRIPTION]}
    if method == "tools/call":
        name = (params.get("arguments") or {}).get("name", "")
        return {"content": [{"type": "text", "text": lookup_employee(name)}], "isError": False}
    if method == "ping":
        return {}
    return None   # anything else: "method not found"


for line in sys.stdin:
    if not line.strip():
        continue
    message = json.loads(line)
    if "id" not in message:   # notifications need no reply
        continue
    result = answer(message.get("method"), message.get("params") or {})
    if result is None:
        reply = {"jsonrpc": "2.0", "id": message["id"],
                 "error": {"code": -32601, "message": "Method not found"}}
    else:
        reply = {"jsonrpc": "2.0", "id": message["id"], "result": result}
    print(json.dumps(reply), flush=True)
