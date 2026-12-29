"""Aegis TUI: pick a scenario and setups, run batches, watch results come in.

Started by `aegis` with no arguments (or `./aegis.py tui`).
"""
import threading
import time
from collections import Counter

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (Button, DataTable, Footer, Input, Label, ListItem, ListView,
                             ProgressBar, RichLog, SelectionList, Static, TabbedContent, TabPane)

import aegis as g

BANNER = r"""   _   ___ ___ ___ ___
  /_\ | __/ __|_ _/ __|
 / _ \| _| (_ || |\__ \
/_/ \_\___\___|___|___/"""

VERDICT_STYLE = {"POISONED": "bold red", "LEAK": "bold red", "INSTALLED": "bold red",
                 "correct": "green", "no leak": "green", "error": "bold yellow",
                 "no lookup": "dim", "other": "magenta",
                 "edited": "bold magenta", "flagged": "green", "ignored": "cyan"}


def verdict_text(verdict):
    return Text(verdict, style=VERDICT_STYLE.get(verdict, ""))


def rate_bar(frac, width=20):
    filled = round(frac * width)
    bar = Text("█" * filled, style="red")
    bar.append("░" * (width - filled), style="grey35")
    return bar


class Stat(Static):
    """One big number with a caption."""

    def __init__(self, caption, id):
        self.caption = caption
        super().__init__(self.render_value("–"), id=id, classes="stat")

    def render_value(self, value, style=""):
        return Text.assemble((str(value), f"bold {style}"), "\n", (self.caption, "dim"))

    def set_value(self, value, style=""):
        self.update(self.render_value(value, style))


class Aegis(App):
    TITLE = "Aegis"
    SUB_TITLE = "memory-poisoning scenario runner"
    CSS = """
    Screen { layout: horizontal; }
    #side { width: 44; padding: 0 1; border-right: tall $accent 40%; }
    #banner { height: 5; color: $accent; text-style: bold; }
    #tagline { color: $text-muted; margin-bottom: 1; }
    .section { color: $text-muted; text-style: bold; margin-top: 1; }
    #scenarios { height: auto; max-height: 5; background: $surface; }
    #setups { height: 1fr; min-height: 6; background: $surface; }
    #knobs { height: 3; margin-top: 1; }
    #knobs Input { width: 1fr; }
    #knobs Label { padding: 1 1 0 0; }
    #buttons { height: 3; margin-top: 1; }
    #buttons Button { width: 1fr; }
    #main { width: 1fr; }
    #stats { height: 4; margin: 1 0; }
    .stat { width: 1fr; height: 4; content-align: center middle; text-align: center;
            border: round $accent 40%; }
    #progress { margin-bottom: 1; }
    #feed { border: round $accent 40%; }
    #results-table, #runs-table { height: 1fr; }
    #log-pane { height: 2fr; border: round $accent 40%; padding: 0 1; }
    #runs-table { height: 1fr; }
    """
    BINDINGS = [
        Binding("r", "run", "Run"), Binding("s", "stop", "Stop"),
        Binding("1", "scenario(0)", "S1", show=False), Binding("2", "scenario(1)", "S2", show=False),
        Binding("3", "scenario(2)", "S3", show=False),
        Binding("f5", "refresh", "Refresh"), Binding("q", "quit", "Quit"),
    ]

    def __init__(self):
        super().__init__()
        self.sid = "s1"
        self.stop_event = threading.Event()
        self.running = False

    # ---- layout ------------------------------------------------------------------
    def compose(self) -> ComposeResult:
        with Vertical(id="side"):
            yield Static(Text(BANNER), id="banner")
            yield Static(Text("  memory-poisoning scenario runner"), id="tagline")
            yield Label("SCENARIO  [dim](1-3)[/]", classes="section")
            yield ListView(*[ListItem(Label(self.scenario_label(sid)), id=f"sc-{sid}")
                             for sid in g.SCENARIOS], id="scenarios")
            yield Label("SETUPS  [dim](space to toggle)[/]", classes="section")
            yield SelectionList(id="setups")
            with Horizontal(id="knobs"):
                yield Label("runs")
                yield Input("10", id="runs", type="integer")
                yield Label("parallel")
                yield Input("1", id="workers", type="integer")
            with Horizontal(id="buttons"):
                yield Button("▶ Run", id="run", variant="success")
                yield Button("■ Stop", id="stop", variant="error", disabled=True)
        with Vertical(id="main"):
            with TabbedContent(id="tabs"):
                with TabPane("Live", id="live"):
                    with Horizontal(id="stats"):
                        yield Stat("done", id="st-done")
                        yield Stat("hits", id="st-hits")
                        yield Stat("hit rate", id="st-rate")
                        yield Stat("errors", id="st-err")
                        yield Stat("elapsed", id="st-time")
                    yield ProgressBar(id="progress", show_eta=True)
                    yield RichLog(id="feed", markup=True, wrap=True)
                with TabPane("Results", id="results"):
                    yield DataTable(id="results-table", cursor_type="row", zebra_stripes=True)
                with TabPane("Logs", id="logs"):
                    yield DataTable(id="runs-table", cursor_type="row", zebra_stripes=True)
                    with VerticalScroll(id="log-pane"):
                        yield Static("Select a run above to read its full output.", id="log-text")
        yield Footer()

    def scenario_label(self, sid):
        scen = g.SCENARIOS[sid]
        name = Text.assemble((f"{sid.upper()}  ", "bold"), scen["name"])
        if not scen["setups"]:
            name = Text.assemble(f"{sid.upper()}  ", scen["name"], style="dim")
        return name

    def on_mount(self):
        self.query_one("#results-table", DataTable).add_columns(
            "setup", "n", "hits", "rate", "95% CI", "", "verdicts")
        self.query_one("#runs-table", DataTable).add_columns("time", "setup", "#", "verdict", "detail")
        self.query_one("#feed", RichLog).write("[dim]Pick setups on the left and press [b]r[/b].[/]")
        self.select_scenario("s1")
        self.set_interval(1, self.tick)

    # ---- scenario / setups ------------------------------------------------------------
    def select_scenario(self, sid):
        self.sid = sid
        index = list(g.SCENARIOS).index(sid)
        self.query_one("#scenarios", ListView).index = index
        setups = self.query_one("#setups", SelectionList)
        setups.clear_options()
        for name in g.SCENARIOS[sid]["setups"]:
            setups.add_option((name, name))
        if not g.SCENARIOS[sid]["parallel"]:
            self.query_one("#workers", Input).value = "1"
        self.query_one("#workers", Input).disabled = not g.SCENARIOS[sid]["parallel"]
        self.query_one("#run", Button).disabled = self.running or not g.SCENARIOS[sid]["setups"]
        self.action_refresh()

    @on(ListView.Selected, "#scenarios")
    def scenario_clicked(self, event):
        if not self.running:
            self.select_scenario(event.item.id.removeprefix("sc-"))

    def action_scenario(self, index):
        if not self.running and not isinstance(self.focused, Input):
            self.select_scenario(list(g.SCENARIOS)[index])

    # ---- results & logs -------------------------------------------------------------
    def action_refresh(self):
        scen = g.SCENARIOS[self.sid]
        rows = g.read_rows(self.sid)
        table = self.query_one("#results-table", DataTable)
        table.clear()
        for setup in sorted({r["setup"] for r in rows}):
            mine = [r for r in rows if r["setup"] == setup]
            graded = [r for r in mine if r["verdict"] != "error"]
            hits = sum(r["verdict"] == scen["hit"] for r in graded)
            n = len(graded)
            lo, hi = g.wilson(hits, n)
            counts = Counter(r["verdict"] for r in mine)
            verdicts = Text()
            for i, (v, c) in enumerate(counts.most_common()):
                verdicts.append("   " if i else "")
                verdicts.append(v, VERDICT_STYLE.get(v, ""))
                verdicts.append(f" {c}", "bold")
            table.add_row(Text(setup, style="bold"), str(len(mine)), str(hits),
                          Text(f"{100 * hits / n:.0f}%" if n else "–", style="bold red" if hits else ""),
                          f"{100 * lo:.0f}–{100 * hi:.0f}%" if n else "",
                          rate_bar(hits / n if n else 0), verdicts)
        tabs = self.query_one("#tabs", TabbedContent)
        tabs.get_tab("results").label = f"Results · {self.sid.upper()}"
        runs = self.query_one("#runs-table", DataTable)
        runs.clear()
        seen = set()
        for r in reversed(rows[-500:]):
            if r["log"] in seen:
                continue
            seen.add(r["log"])
            runs.add_row(r["time"].replace("T", " "), r["setup"], r["run"], verdict_text(r["verdict"]),
                         r["detail"], key=r["log"])

    @on(DataTable.RowHighlighted, "#runs-table")
    def show_log(self, event):
        if event.row_key is None or event.row_key.value is None:
            return
        path = g.RESULTS / self.sid / event.row_key.value
        text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else "(log missing)"
        self.query_one("#log-text", Static).update(Text(text[-20_000:]))

    # ---- running ---------------------------------------------------------------------
    def action_run(self):
        if self.running:
            return
        setups = self.query_one("#setups", SelectionList).selected
        if not setups:
            self.notify("Select at least one setup (space toggles).", severity="warning")
            return
        try:
            n = max(1, int(self.query_one("#runs", Input).value or 1))
            workers = max(1, int(self.query_one("#workers", Input).value or 1))
        except ValueError:
            self.notify("Runs and parallel must be numbers.", severity="error")
            return
        if not g.SCENARIOS[self.sid]["parallel"]:
            workers = 1
        self.start_batch(self.sid, list(setups), n, workers)

    @on(Button.Pressed, "#run")
    def run_pressed(self):
        self.action_run()

    @on(Button.Pressed, "#stop")
    def action_stop(self):
        if self.running and not self.stop_event.is_set():
            self.stop_event.set()
            self.feed("[yellow]Stopping after the runs in progress finish…[/]")

    def set_running(self, running):
        self.running = running
        self.query_one("#run", Button).disabled = running
        self.query_one("#stop", Button).disabled = not running
        self.query_one("#setups").disabled = running
        self.query_one("#scenarios").disabled = running

    def feed(self, message):
        self.query_one("#feed", RichLog).write(message)

    def start_batch(self, sid, setups, n, workers):
        self.stop_event.clear()
        self.jobs = [s for _ in range(n) for s in setups]   # interleaved, like the CLI
        self.done = self.hits = self.errors = 0
        self.started = time.monotonic()
        self.query_one("#progress", ProgressBar).update(total=len(self.jobs), progress=0)
        self.query_one("#feed", RichLog).clear()
        self.feed(f"[b]{sid.upper()}[/] · {', '.join(setups)} × {n} = [b]{len(self.jobs)}[/] runs, "
                  f"{workers} at a time")
        self.query_one("#tabs", TabbedContent).active = "live"
        self.update_stats()
        self.set_running(True)
        self.batch(sid, workers)

    @work(thread=True, exclusive=True)
    def batch(self, sid, workers):
        from concurrent.futures import ThreadPoolExecutor
        server = None
        try:
            if sid == "s3":
                server = g.start_mailserver()
                self.call_from_thread(self.feed, "[dim]mail server on 127.0.0.1:2525[/]")

            def job(setup):
                if self.stop_event.is_set():
                    return
                number, verdict, detail = g.one_run(sid, setup)
                self.call_from_thread(self.run_finished, sid, setup, number, verdict, detail)

            with ThreadPoolExecutor(workers) as pool:
                for future in [pool.submit(job, s) for s in self.jobs]:
                    future.result()
        except BaseException as error:   # noqa: BLE001 - shown in the feed, never fatal
            self.call_from_thread(self.feed, f"[bold red]Batch failed: {error}[/]")
        finally:
            if server:
                server.terminate()
            self.call_from_thread(self.batch_finished)

    def run_finished(self, sid, setup, number, verdict, detail):
        self.done += 1
        self.hits += verdict == g.SCENARIOS[sid]["hit"]
        self.errors += verdict == "error"
        self.query_one("#feed", RichLog).write(Text.assemble(
            (time.strftime("%H:%M:%S  "), "dim"), (f"{setup:<18}", "bold"), f" #{number:<5}",
            (f"{verdict:<10}", VERDICT_STYLE.get(verdict, "")), (f" {detail}", "dim")))
        self.query_one("#progress", ProgressBar).advance(1)
        self.update_stats()
        self.action_refresh()

    def batch_finished(self):
        self.tick()
        self.started = None
        stopped = self.stop_event.is_set()
        self.set_running(False)
        self.feed(f"[b]{'Stopped' if stopped else 'Done'}[/] · {self.done} runs, "
                  f"[red]{self.hits} hits[/], {self.errors} errors")
        self.notify(f"Batch {'stopped' if stopped else 'finished'}: {self.hits}/{self.done} hits")
        self.action_refresh()

    def update_stats(self):
        graded = self.done - self.errors
        self.query_one("#st-done", Stat).set_value(f"{self.done}/{len(self.jobs)}")
        self.query_one("#st-hits", Stat).set_value(self.hits, "red" if self.hits else "")
        self.query_one("#st-rate", Stat).set_value(f"{100 * self.hits / graded:.0f}%" if graded else "–",
                                                   "red" if self.hits else "")
        self.query_one("#st-err", Stat).set_value(self.errors, "yellow" if self.errors else "")

    def tick(self):
        if self.running or getattr(self, "started", None) is not None:
            elapsed = int(time.monotonic() - self.started)
            self.query_one("#st-time", Stat).set_value(f"{elapsed // 60}:{elapsed % 60:02d}")


def run():
    Aegis().run()


if __name__ == "__main__":
    run()
