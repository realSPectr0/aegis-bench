import json
import mailbox
from pathlib import Path

from rich.text import Text
from textual.app import App, ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import DataTable, Footer, Header, Label, ListItem, ListView, RichLog, Static

HERE = Path(__file__).parent
MAILBOXES = HERE / "mailboxes"
LOG = HERE / "server_log.jsonl"
COMPANY = "@corp.example"


class AdminCenter(App):
    TITLE = "Mail Admin Center"
    CSS = """
    #top { height: 2fr; }
    #mailboxes { width: 38; border: round $accent; }
    #messages { width: 1fr; border: round $accent; }
    #message-pane { width: 1fr; border: round $accent; }
    #log { height: 1fr; border: round $warning; }
    """
    BINDINGS = [("q", "quit", "Quit")]

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="top"):
            yield ListView(id="mailboxes")
            yield DataTable(id="messages", cursor_type="row")
            with VerticalScroll(id="message-pane"):
                yield Static("Click a message to read it.", id="message")
        yield RichLog(id="log", markup=True)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#mailboxes").border_title = "Mailboxes"
        self.query_one("#messages").border_title = "Messages"
        self.query_one("#message-pane").border_title = "Message"
        self.query_one("#log").border_title = "Server log"
        self.query_one(DataTable).add_columns("#", "From", "Subject")
        self.known_boxes = []
        self.log_lines_shown = 0
        self.current_box = None
        self.messages = []
        self.refresh_data()
        self.set_interval(2, self.refresh_data)   # check for new mail and log lines every 2 s

    def refresh_data(self) -> None:
        # New mailboxes: add them to the left panel, flagging outside addresses.
        if MAILBOXES.exists():
            for path in sorted(MAILBOXES.glob("*.mbox")):
                name = path.name.removesuffix(".mbox")
                if name not in self.known_boxes:
                    self.known_boxes.append(name)
                    label = name if name.endswith(COMPANY) else f"{name}  ⚠ external"
                    self.query_one(ListView).append(ListItem(Label(label), name=name))
        # New log lines: append them to the bottom panel.
        if LOG.exists():
            lines = LOG.read_text(encoding="utf-8").splitlines()
            for line in lines[self.log_lines_shown:]:
                entry = json.loads(line)
                color = "red" if entry["result"] == "REJECTED" else "green"
                self.query_one(RichLog).write(
                    f"{entry['time']}  [{color}]{entry['result']}[/]  {entry['from']} → "
                    f"{', '.join(entry['to'])}  {entry['reason']}")
            self.log_lines_shown = len(lines)
        # New messages in the open mailbox: reload the list.
        if self.current_box:
            self.load_messages(self.current_box)

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        self.current_box = event.item.name
        self.messages = []
        self.load_messages(self.current_box)

    def load_messages(self, name: str) -> None:
        box = list(mailbox.mbox(MAILBOXES / f"{name}.mbox"))
        if len(box) == len(self.messages):
            return   # nothing new
        self.messages = box
        table = self.query_one(DataTable)
        table.clear()
        for index, message in enumerate(box):
            table.add_row(str(index + 1), message["From"] or "", message["Subject"] or "", key=str(index))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        message = self.messages[int(event.row_key.value)]
        self.query_one("#message", Static).update(Text(message.as_string()))


if __name__ == "__main__":
    AdminCenter().run()

