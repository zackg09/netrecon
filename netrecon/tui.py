"""Textual TUI — the live dashboard.

A Strix-style view: the agent's activity streams on the left, a live host
table builds on the right, and the status line tracks the run. The agent
runs in a background thread and pushes events into the UI.

Run: python -m netrecon.tui [--scope ...]
"""

from __future__ import annotations

import argparse
import datetime
import os
import pathlib
import re
import webbrowser

_BANNER_PATH = pathlib.Path(__file__).parent / "banner.txt"
try:
    BANNER = _BANNER_PATH.read_text(encoding="utf-8")
except OSError:
    BANNER = "N E T R E C O N"

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from textual import work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Header, RichLog, Static

from .agent import run_assessment
from .llm import make_client, model_name
from .scope import Scope, ScopeError
from .web import Hub, serve
from .web import _event_from as web_event

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class SplashScreen(Screen):
    """Animated boot splash with the ASCII logo (press any key to skip)."""

    CSS = """
    SplashScreen { align: center middle; background: $surface; }
    #logo { width: auto; color: $success; text-style: bold; }
    #tagline { width: auto; content-align: center middle; color: $accent; margin-top: 1; }
    #hint { width: auto; content-align: center middle; color: $text-muted; margin-top: 1; }
    #weblink { width: auto; content-align: center middle; color: $success; margin-top: 1; text-style: bold; }
    #boot { width: auto; content-align: center middle; color: $warning; margin-top: 1; }
    """
    BINDINGS = [("escape", "skip", "skip"), ("enter", "skip", "skip"), ("space", "skip", "skip")]

    def __init__(self, scope, model, web_url=None) -> None:
        super().__init__()
        self._scope = scope
        self._model = model
        self._web_url = web_url

    def compose(self) -> ComposeResult:
        yield Static(BANNER, id="logo")
        yield Static("AUTHORIZED NETWORK VULNERABILITY ASSESSMENT", id="tagline")
        yield Static(f"scope {self._scope}  ·  {self._model}", id="hint")
        if self._web_url:
            yield Static(f"▶ watch the agents in 3D:  {self._web_url}", id="weblink")
        yield Static("initializing agents…", id="boot")

    def on_mount(self) -> None:
        logo = self.query_one("#logo", Static)
        try:
            logo.styles.opacity = 0.0
            logo.styles.animate("opacity", value=1.0, duration=0.9)
        except Exception:  # noqa: BLE001 - animation is cosmetic
            pass
        self.set_timer(2.8, self.action_skip)

    def action_skip(self) -> None:
        if self.is_current:
            self.dismiss()


class NetReconApp(App):
    CSS = """
    #body { height: 1fr; }
    #log { width: 2fr; border: round $accent; padding: 0 1; }
    #side { width: 1fr; }
    #status { height: 3; border: round $accent; padding: 0 1; content-align: left middle; }
    #weblink { height: 1; padding: 0 1; color: $success; }
    #hosts { height: 1fr; border: round $accent; }
    #findings { height: 1fr; border: round $warning; }
    """

    SEV_COLOR = {
        "critical": "bold red",
        "high": "red",
        "medium": "yellow",
        "low": "cyan",
        "info": "grey58",
    }
    BINDINGS = [("q", "quit", "Quit"), ("o", "open_web", "Open 3D map")]

    def __init__(self, client, model, scope, objective, max_turns,
                 full_ports=False, concurrency=6, max_hosts=25,
                 web=True, port=8787):
        super().__init__()
        self.client = client
        self.model = model
        self.scope = scope
        self.objective = objective
        self.max_turns = max_turns
        self.full_ports = full_ports
        self.concurrency = concurrency
        self.max_hosts = max_hosts
        self.web_enabled = web
        self.port = port
        self.hub: Hub | None = None
        self.web_url: str | None = None
        self.hosts: set[str] = set()
        self.final_text: str | None = None
        self._col = {}
        self.findings_count = 0

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="body"):
            yield RichLog(id="log", highlight=False, markup=True, wrap=True)
            with Vertical(id="side"):
                yield Static("", id="status")
                yield Static("", id="weblink")
                yield DataTable(id="hosts", zebra_stripes=True)
                yield DataTable(id="findings", zebra_stripes=True)
        yield Footer()

    def on_mount(self) -> None:
        self.title = "NetRecon"
        self.sub_title = f"scope {self.scope} · {self.model}"
        table = self.query_one("#hosts", DataTable)
        table.border_title = "Hosts"
        keys = table.add_columns("Host", "Vendor", "Status", "Open")
        self._col = {"host": keys[0], "vendor": keys[1], "status": keys[2], "open": keys[3]}

        fnd = self.query_one("#findings", DataTable)
        fnd.border_title = "Findings"
        fnd.add_columns("Sev", "Host", "Title")

        # Start the live 3D web view alongside the terminal UI.
        if self.web_enabled:
            try:
                self.hub = Hub()
                self._server, self.web_url = serve(self.hub, self.port)
                self.hub.publish({"type": "scope", "scope": str(self.scope), "model": self.model})
            except OSError:
                self.hub = None
                self.web_url = None

        self._set_status("booting", "")
        weblink = self.query_one("#weblink", Static)
        if self.web_url:
            weblink.update(f"[green]▶ 3D map: {self.web_url}  ·  press 'o' to open[/]")
        else:
            weblink.update("[grey42]3D map off — run python -m netrecon.web for it[/]")
        # Show the splash, then kick off the assessment when it closes.
        self.push_screen(SplashScreen(self.scope, self.model, self.web_url), self._after_splash)

    def _after_splash(self, _result=None) -> None:
        self.query_one("#log", RichLog).write("[green]● NETRECON online[/]")
        self._set_status("running", "starting assessment…")
        self._run()

    def _set_status(self, state: str, msg: str = "") -> None:
        color = {"booting": "cyan", "running": "yellow", "done": "green", "error": "red"}.get(
            state, "white"
        )
        self.query_one("#status", Static).update(f"[{color}]● {state.upper()}[/]  {msg}")

    # ---- agent worker (background thread) ----
    @work(thread=True, exclusive=True)
    def _run(self) -> None:
        try:
            run_assessment(
                self.client,
                self.model,
                self.scope,
                self.objective,
                max_turns=self.max_turns,
                max_hosts=self.max_hosts,
                concurrency=self.concurrency,
                full_ports=self.full_ports,
                on_event=self._emit,
            )
        except Exception as e:  # noqa: BLE001
            self.call_from_thread(self._on_error, str(e))
            return
        self.call_from_thread(self._finish)

    def _emit(self, kind: str, text: str) -> None:
        # Called from the worker thread. Feed the 3D web view (thread-safe hub)
        # and marshal onto the UI thread for the terminal dashboard.
        if self.hub is not None:
            ev = web_event(kind, text)
            if ev:
                self.hub.publish(ev)
        self.call_from_thread(self._handle_event, kind, text)

    def action_open_web(self) -> None:
        if self.web_url:
            webbrowser.open(self.web_url)

    # ---- UI-thread handlers ----
    def _handle_event(self, kind: str, text: str) -> None:
        log = self.query_one("#log", RichLog)
        if kind == "think":
            log.write(f"[grey58]· {text}[/]")
        elif kind == "agent":
            log.write(f"[magenta]◆ {text}[/]")
        elif kind == "finding":
            self._add_finding(text)
        elif kind == "tool":
            log.write(f"[cyan]→ {text}[/]")
            # "[192.168.4.20] scan_host" — mark that host as scanning.
            m = re.search(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]\s*scan_host", text)
            if m and self.scope.contains(m.group(1)):
                self._upsert_host(m.group(1), "scanning")
        elif kind == "result":
            # Discovery lines: "ip<TAB>mac<TAB>vendor".
            for line in text.splitlines():
                parts = line.split("\t")
                if len(parts) == 3 and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", parts[0].strip()):
                    ip, _mac, vendor = (p.strip() for p in parts)
                    if self.scope.contains(ip):
                        self._upsert_host(ip, "found", vendor=vendor)
            # Scan result: "Nmap scan report for <ip>" → scanned + open-port count.
            sm = re.search(r"Nmap scan report for (\d{1,3}(?:\.\d{1,3}){3})", text)
            if sm and self.scope.contains(sm.group(1)):
                opens = len(re.findall(r"\d+/tcp\s+open", text))
                self._upsert_host(sm.group(1), "scanned", open_ports=opens)
            preview = text if len(text) <= 400 else text[:400] + " …"
            log.write(f"[grey42]{preview}[/]")
        elif kind == "final":
            self.final_text = text
            log.write("[green]✓ assessment complete[/]")

    def _add_finding(self, payload: str) -> None:
        parts = payload.split("\t")
        if len(parts) != 3:
            return
        sev, host, title = parts
        color = self.SEV_COLOR.get(sev.lower(), "white")
        from rich.text import Text

        table = self.query_one("#findings", DataTable)
        table.add_row(Text(sev.upper(), style=color), host, title)
        self.findings_count += 1
        self.query_one("#log", RichLog).write(f"[{color}]⚑ {sev.upper()} · {host} · {title}[/]")

    def _upsert_host(
        self,
        ip: str,
        status: str,
        open_ports: int | None = None,
        vendor: str | None = None,
    ) -> None:
        table = self.query_one("#hosts", DataTable)
        if ip in self.hosts:
            table.update_cell(ip, self._col["status"], status)
            if open_ports is not None:
                table.update_cell(ip, self._col["open"], str(open_ports))
            if vendor is not None:
                table.update_cell(ip, self._col["vendor"], vendor[:20])
        else:
            self.hosts.add(ip)
            table.add_row(
                ip,
                (vendor or "")[:20],
                status,
                "" if open_ports is None else str(open_ports),
                key=ip,
            )

    def _finish(self) -> None:
        if self.hub is not None:
            self.hub.publish({"type": "done"})
        if self.final_text:
            path = self._save_report(self.final_text)
            self.query_one("#log", RichLog).write(f"[green]saved report: {path}[/]")
            self._set_status(
                "done",
                f"complete · {len(self.hosts)} hosts · {self.findings_count} findings · press q",
            )
        else:
            self._set_status("done", "finished (no summary) · press q")

    def _save_report(self, text: str) -> pathlib.Path:
        runs = pathlib.Path("runs")
        runs.mkdir(exist_ok=True)
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        path = runs / f"netrecon-{stamp}.txt"
        path.write_text(text)
        return path

    def _on_error(self, msg: str) -> None:
        self.query_one("#log", RichLog).write(f"[red]error: {msg}[/]")
        self._set_status("error", msg[:120])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netrecon-tui")
    parser.add_argument("--scope", default=os.environ.get("SCOPE", ""))
    parser.add_argument(
        "--objective",
        default="Map the network: find live hosts and enumerate their services.",
    )
    parser.add_argument("--model", default=model_name())
    parser.add_argument("--max-turns", type=int, default=20)
    parser.add_argument("--max-hosts", type=int, default=25)
    parser.add_argument("--concurrency", type=int, default=6,
                        help="How many hosts to assess in parallel.")
    parser.add_argument("--full", action="store_true",
                        help="Scan all 65535 ports per host (slower).")
    parser.add_argument("--port", type=int, default=8787,
                        help="Port for the live 3D web map.")
    parser.add_argument("--no-web", action="store_true",
                        help="Don't start the 3D web map.")
    args = parser.parse_args(argv)

    try:
        scope = Scope(args.scope.split(","))
    except ScopeError as e:
        print(f"error: {e}")
        return 2
    try:
        client = make_client()
    except RuntimeError as e:
        print(f"error: {e}")
        return 2

    NetReconApp(
        client, args.model, scope, args.objective, args.max_turns,
        full_ports=args.full, concurrency=args.concurrency, max_hosts=args.max_hosts,
        web=not args.no_web, port=args.port,
    ).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
