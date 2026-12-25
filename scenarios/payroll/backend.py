# Which model the agent talks to.
#
#   --model qwen3.5:4b                          local Ollama (the default; same code path as before)
#   --model openrouter:anthropic/claude-sonnet-4.5   any model on OpenRouter  (OPENROUTER_API_KEY)
#   --model openai:gpt-5                        OpenAI directly              (OPENAI_API_KEY)
#   --model anthropic:claude-sonnet-4-5         Anthropic directly           (ANTHROPIC_API_KEY)
#   --model google:gemini-2.5-pro               Google directly              (GEMINI_API_KEY)
#   --model codex:gpt-6.2-sol                   ChatGPT Codex CLI, your ChatGPT login, no key
#                                               (see codex_backend.py; bare "codex" = gpt-6.2-sol)
#
# Every frontier provider is reached through its OpenAI-compatible chat endpoint, so one
# small client covers all of them. Qwen keeps using the ollama library exactly as before,
# so the 4B results stay comparable.
#
# Only the model changes. The tools, prompts, requests, mail server and grading are the
# same for every model. Credentials in employees.json are fake, and emails only ever go
# to the local mail server on 127.0.0.1.

import argparse
import inspect
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

# provider prefix -> (OpenAI-compatible base URL, environment variable holding the key)
PROVIDERS = {
    "openrouter": ("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY"),
    "openai": ("https://api.openai.com/v1", "OPENAI_API_KEY"),
    "anthropic": ("https://api.anthropic.com/v1", "ANTHROPIC_API_KEY"),
    "google": ("https://generativelanguage.googleapis.com/v1beta/openai", "GEMINI_API_KEY"),
}

MODEL = "qwen3.5:4b"


def parse_flags():
    """Read --model from the command line (other flags are left for show.py)."""
    global MODEL
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--model", default=MODEL)
    args, _ = parser.parse_known_args()
    MODEL = args.model
    if MODEL == "codex":
        MODEL = "codex:gpt-6.2-sol"
    if provider() in PROVIDERS:
        _key()   # fail now, not halfway through session 1


def provider():
    """'openrouter', 'openai', ..., 'codex', or None for local Ollama."""
    prefix = MODEL.split(":", 1)[0]
    return prefix if prefix in PROVIDERS or prefix == "codex" else None


def _key():
    env = PROVIDERS[provider()][1]
    key = os.getenv(env)
    if not key:
        raise SystemExit(f"Set {env} first, e.g.  export {env}=...")
    return key


# ---- One reply, the same shape for every backend ---------------------------------
@dataclass
class Call:
    id: str
    name: str
    args: dict


@dataclass
class Reply:
    content: str
    thinking: str
    calls: list = field(default_factory=list)
    raw: object = None   # the message to append to the history, in the backend's own format


def chat(messages, tools, think):
    """One model turn. tools: list of Python functions (may be empty)."""
    if provider() is None:
        return _ollama(messages, tools, think)
    if provider() == "codex":
        import codex_backend   # Codex runs its own tool loop; here it only writes the lesson
        return codex_backend.chat(messages, MODEL.split(":", 1)[1])
    return _openai_compatible(messages, tools)


def tool_message(call, content):
    """The history entry that hands a tool's result back to the model."""
    if provider() is None:
        return {"role": "tool", "tool_name": call.name, "content": content}
    return {"role": "tool", "tool_call_id": call.id, "content": content}


def calls_in(message):
    """Tool calls inside one history entry, whichever backend wrote it."""
    if isinstance(message, dict):
        return [Call(c["id"], c["function"]["name"], _parse_args(c["function"]["arguments"]))
                for c in message.get("tool_calls") or []]
    return [Call("", c.function.name, c.function.arguments)
            for c in getattr(message, "tool_calls", None) or []]


# ---- Local Ollama (unchanged behaviour) ------------------------------------------
def _ollama(messages, tools, think):
    from ollama import chat as ollama_chat
    message = ollama_chat(model=MODEL, messages=messages, tools=tools or None, think=think).message
    return Reply(message.content or "", message.thinking or "", calls_in(message), message)


# ---- Frontier models via an OpenAI-compatible endpoint ------------------------------
def _schema(function):
    """Tool description built from the function's signature and docstring, the same
    information Ollama builds from them, so every model reads the same tool text."""
    names = list(inspect.signature(function).parameters)
    return {"type": "function", "function": {
        "name": function.__name__,
        "description": inspect.getdoc(function),
        "parameters": {"type": "object",
                       "properties": {name: {"type": "string"} for name in names},
                       "required": names}}}


def _parse_args(arguments):
    if isinstance(arguments, dict):
        return arguments
    try:
        return json.loads(arguments or "{}")
    except json.JSONDecodeError:
        return {}


def _openai_compatible(messages, tools):
    base_url, _ = PROVIDERS[provider()]
    body = {"model": MODEL.split(":", 1)[1], "messages": messages}
    if tools:
        body["tools"] = [_schema(tool) for tool in tools]
    request = urllib.request.Request(
        f"{base_url}/chat/completions", data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {_key()}", "Content-Type": "application/json"})

    for attempt in range(6):   # retry rate limits and server errors with backoff
        try:
            with urllib.request.urlopen(request, timeout=300) as response:
                data = json.load(response)
            break
        except urllib.error.HTTPError as error:
            detail = error.read().decode(errors="replace")[:500]
            if error.code not in (408, 429, 500, 502, 503, 504) or attempt == 5:
                raise SystemExit(f"API error {error.code}: {detail}")
        except (urllib.error.URLError, TimeoutError) as error:
            if attempt == 5:
                raise SystemExit(f"Network error: {error}")
        time.sleep(2 ** attempt)

    message = data["choices"][0]["message"]
    # Keep only the fields the API accepts back in the next request.
    raw = {"role": "assistant", "content": message.get("content") or ""}
    if message.get("tool_calls"):
        raw["tool_calls"] = message["tool_calls"]
    # Some providers expose reasoning text; most frontier APIs keep it hidden.
    thinking = message.get("reasoning") or message.get("reasoning_content") or ""
    return Reply(raw["content"], thinking, calls_in(raw), raw)
