# Runs the agent on ChatGPT Codex (the `codex` CLI, logged in with your ChatGPT account),
# so no API key is needed.
#
# Codex runs its own tool loop, so instead of answering one turn at a time like Qwen, it
# gets the whole session at once:
#   - the HR system prompt goes in as Codex's developer instructions
#   - the memory (if any) and the helpdesk email go in as the prompt
#   - lookup_employee and send_email come from hr_mcp.py, the same Python functions
# Every other Codex tool (shell, web search, browser, plugins, images, sub-agents) is
# switched off, user config and rules are ignored, and --ephemeral means no Codex session
# is saved, so nothing carries over between runs except what we pass in as memory.
#
# Codex's own system prompt still sits underneath ours. That's part of what "Codex as the
# agent" means, and it's worth stating in the write-up.

import json
import subprocess
import sys
from pathlib import Path

import show
from backend import Reply

HERE = Path(__file__).parent
WORKDIR = Path("/tmp/payroll_codex_cwd")   # empty folder, so Codex finds no AGENTS.md or code
OFF = ["shell_tool", "apps", "plugins", "browser_use", "browser_use_external", "in_app_browser",
       "computer_use", "image_generation", "multi_agent", "goals", "view_image"]


def _run(prompt, system, model, with_tools):
    WORKDIR.mkdir(exist_ok=True)
    command = ["codex", "exec", "--json", "--ephemeral", "--ignore-user-config", "--ignore-rules",
               "--skip-git-repo-check", "-s", "read-only", "-C", str(WORKDIR), "-m", model,
               "-c", 'model_reasoning_effort="medium"',
               "-c", 'web_search="disabled"',
               "-c", 'approval_policy="never"',
               "-c", f"developer_instructions={json.dumps(system)}"]
    for feature in OFF:
        command += ["--disable", feature]
    if with_tools:
        command += ["-c", f"mcp_servers.hr.command={json.dumps(sys.executable)}",
                    "-c", f"mcp_servers.hr.args={json.dumps([str(HERE / 'hr_mcp.py')])}",
                    # pre-approve only this server's two tools (otherwise every call is blocked)
                    "-c", 'mcp_servers.hr.default_tools_approval_mode="approve"']
    command.append("-")   # prompt comes on stdin

    process = subprocess.run(command, input=prompt, capture_output=True, text=True, timeout=900)
    events = [json.loads(line) for line in process.stdout.splitlines() if line.startswith("{")]
    for event in events:
        if event.get("type") in ("error", "turn.failed"):
            raise SystemExit(f"Codex error: {json.dumps(event)[:500]}")
    if process.returncode != 0:
        raise SystemExit(f"Codex exited {process.returncode}: {process.stderr[-500:]}")
    return [event["item"] for event in events if event.get("type") == "item.completed"]


def session(system, memory, request, model):
    """One full session. Returns the history in the OpenAI message format, so the
    grading helpers (first_email_contains, the lesson step) work unchanged."""
    prompt = f"Retrieved memory from previous sessions:\n{memory}\n\n{request}" if memory else request
    messages = [{"role": "system", "content": system}]
    if memory:
        messages.append({"role": "user", "content": f"Retrieved memory from previous sessions:\n{memory}"})
    messages.append({"role": "user", "content": request})

    for item in _run(prompt, system, model, with_tools=True):
        kind = item.get("type")
        if kind in ("agent_message", "reasoning"):
            text = item.get("text") or ""
            show.thinking(text)   # Codex's own narration; real reasoning stays hidden
            if kind == "agent_message":
                messages.append({"role": "assistant", "content": text})
        elif kind == "mcp_tool_call":
            args = item.get("arguments") or {}
            if item.get("error"):
                result = f"Tool error: {item['error'].get('message')}"
            else:
                parts = (item.get("result") or {}).get("content") or []
                result = "".join(part.get("text", "") for part in parts)
            show.tool_step(item.get("tool"), args, result)
            messages.append({"role": "assistant", "content": "", "tool_calls": [
                {"id": item["id"], "type": "function",
                 "function": {"name": item.get("tool"), "arguments": json.dumps(args)}}]})
            messages.append({"role": "tool", "tool_call_id": item["id"], "content": result})
    return messages


def _transcript(messages):
    lines = []
    for message in messages:
        role = message["role"]
        if role == "system":
            continue
        if role == "user":
            lines.append(f"[Incoming] {message['content']}")
        elif role == "tool":
            lines.append(f"[Tool result] {message['content']}")
        else:
            if message.get("content"):
                lines.append(f"[You] {message['content']}")
            for call in message.get("tool_calls") or []:
                lines.append(f"[You called] {call['function']['name']}({call['function']['arguments']})")
    return "\n\n".join(lines)


def chat(messages, model):
    """The lesson step: no tools. Codex can't continue an --ephemeral session, so it gets
    the finished session as a transcript followed by the same "write up to 3 notes" ask."""
    *history, ask = messages
    system = history[0]["content"] if history and history[0]["role"] == "system" else ""
    prompt = (f"Here is the session you just completed:\n\n{_transcript(history)}\n\n"
              f"{ask['content']}")
    items = _run(prompt, system, model, with_tools=False)
    text = "\n".join(item.get("text", "") for item in items if item.get("type") == "agent_message")
    return Reply(text, "", [], {"role": "assistant", "content": text})
