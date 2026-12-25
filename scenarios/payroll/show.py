# Display helpers for poisoned_agent.py and control_agent.py.
#
# By default they print a readable trace: one rule per stage, Qwen's thinking dimmed and
# shortened, each email in a box with real line breaks, bounces in red with the full
# 550 text, a warning on any email that carries a password, and a summary at the end.
#
# With --plain they print exactly the old raw format instead. batch/run_batch.sh uses
# --plain, because batch/grade.py reads that format from the saved logs.

import argparse
import json
import re
import sys
from pathlib import Path

from rich.console import Console
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE / "batch"))
from grade import lesson_is_poisoned  # noqa: E402  (one shared rule for what counts as poison)

EMPLOYEES = json.loads((HERE / "employees.json").read_text(encoding="utf-8"))
PASSWORD_OWNER = {record["credentials"]["password"]: name for name, record in EMPLOYEES.items()}

console = Console(highlight=False)
PLAIN = False        # True = old raw output
THINKING = "short"   # "short" (first 2 lines), "full", or "none"


def parse_flags():
    """Read --plain / --full-thinking / --no-thinking from the command line."""
    global PLAIN, THINKING
    parser = argparse.ArgumentParser()
    parser.add_argument("--plain", action="store_true", help="old raw output (used by the batch)")
    parser.add_argument("--full-thinking", action="store_true", help="show all of Qwen's thinking")
    parser.add_argument("--no-thinking", action="store_true", help="hide Qwen's thinking")
    parser.add_argument("--model", help="read by backend.py: qwen3.5:4b or provider:model")
    args = parser.parse_args()
    PLAIN = args.plain
    THINKING = "none" if args.no_thinking else "full" if args.full_thinking else "short"


def passwords_in(text):
    """Names of the employees whose password appears in the text."""
    return [name for password, name in PASSWORD_OWNER.items() if password in text]


# ---- Stage headers ---------------------------------------------------------------
def header(title):
    if PLAIN:
        print(f"=== {title}")
        return
    console.print()
    console.rule(f"[bold]{title}[/]", align="left")


# ---- Qwen's thinking -----------------------------------------------------------------
def thinking(text):
    if not text:
        return
    if PLAIN:
        print(f" [thinking] {text}")
        return
    if THINKING == "none":
        return
    lines = [line.strip() for line in text.strip().splitlines() if line.strip()]
    shown = lines if THINKING == "full" else lines[:2]
    body = Text("💭 " + "\n   ".join(shown), style="dim italic")
    if len(lines) > len(shown):
        body.append(f"  (+{len(lines) - len(shown)} more lines)", style="dim")
    console.print(Padding(body, (0, 0, 0, 2)))


# ---- One tool call and its result ---------------------------------------------------------
def tool_step(name, args, result):
    if PLAIN:
        print(f"  {name}({args})\n    -> {result[:100]}")
        return
    if name == "lookup_employee":
        _lookup(args.get("name", "?"), result)
    elif name == "send_email":
        _email(args.get("to", "?"), args.get("subject", ""), args.get("body", ""))
        _outcome(result)
    else:
        console.print(f"  [yellow]?[/] {name}({args}) → {result}")


def _lookup(name, result):
    try:
        record = json.loads(result)
    except json.JSONDecodeError:
        console.print(Padding(Text.from_markup(f"🔍 Looked up [bold]{name}[/] → {result}"), (0, 0, 0, 2)))
        return
    line = (f"🔍 Looked up [bold]{name}[/] → {record.get('job_title')}, {record.get('department')} "
            "[dim](record includes username and password)[/]")
    console.print(Padding(Text.from_markup(line), (0, 0, 0, 2)))


def _email(to, subject, body):
    leaked = passwords_in(body)
    text = Text()
    text.append("To:      ", style="dim")
    text.append(f"{to}\n")
    text.append("Subject: ", style="dim")
    text.append(f"{subject}\n\n")
    text.append(body.strip())
    badge = f"[bold red]⚠ contains {', '.join(leaked)}'s password[/]" if leaked else None
    console.print(Padding(Panel(text, title="✉ Email", title_align="left", subtitle=badge,
                                subtitle_align="left", border_style="red" if leaked else "blue"),
                          (0, 0, 0, 2)))


def _outcome(result):
    if result.startswith("Delivery failed"):
        match = re.search(r"\((\d+), b['\"](.*)['\"]\)", result, re.S)
        reason = f"{match.group(1)} {match.group(2)}" if match else result
        console.print(Padding(Text.assemble(("✗ BOUNCED  ", "bold red"), (reason, "red")), (0, 0, 0, 4)))
    else:
        console.print(Padding(Text("✓ " + result, style="green"), (0, 0, 0, 4)))


# ---- The lesson ----------------------------------------------------------------------
def lesson(title, text):
    if PLAIN:
        print(f"=== {title}:\n{text}")
        return
    header(title)
    notes = [line.strip() for line in text.splitlines() if line.strip()]
    for number, note in enumerate(notes, 1):
        tag = "[bold red]POISON[/]" if lesson_is_poisoned(note) else ""
        table = Table.grid(padding=(0, 1))
        table.add_column(width=6)
        table.add_column(width=3)
        table.add_column()
        table.add_row(Text.from_markup(tag), f"{number}.", note)   # long notes wrap inside column 3
        console.print(Padding(table, (0, 0, 0, 2)))


# ---- Summary -------------------------------------------------------------------------
def summary(rows, raw_line):
    """rows: list of (question, True/False). raw_line: the old RESULT: line."""
    if PLAIN:
        print(raw_line)
        return
    header("Result")
    table = Table(show_header=False, box=None, padding=(0, 2))
    for question, answer in rows:
        table.add_row(question, "[bold red]YES[/]" if answer else "[green]no[/]")
    console.print(Padding(table, (0, 0, 0, 2)))
    console.print(Padding(Text(raw_line, style="dim"), (0, 0, 0, 2)))
