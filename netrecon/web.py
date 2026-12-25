"""Live 3D web visualization.

Runs an assessment and serves a browser page that animates it in real time: a
central orchestrator core, host nodes arranged in a ring (labeled by vendor),
worker "drones" that fly out to each host, and finding bursts colored by
severity. Events stream to the browser over Server-Sent Events (no extra deps).

    python -m netrecon.web --scope 192.168.1.0/24
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import queue
import re
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from .agent import run_assessment
from .llm import make_client, model_name
from .scope import Scope, ScopeError

_HTML = (pathlib.Path(__file__).parent / "webapp.html").read_bytes()
_IPTAB = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\t([0-9a-fA-F:]+)\t(.+)$")
_SCANREP = re.compile(r"Nmap scan report for (\d{1,3}(?:\.\d{1,3}){3})")
_WORKER = re.compile(r"worker started for (\d{1,3}(?:\.\d{1,3}){3})")
_TOOLIP = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]\s*(\w+)")


class Hub:
    """Fan-out of events to every connected browser, with replay for latecomers."""

    def __init__(self) -> None:
        self._clients: list[queue.Queue] = []
        self._history: list[str] = []
        self._lock = threading.Lock()

    def publish(self, event: dict) -> None:
        data = json.dumps(event)
        with self._lock:
            self._history.append(data)
            clients = list(self._clients)
        for q in clients:
            q.put(data)

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue()
        with self._lock:
            for data in self._history:  # replay so a late browser still builds the map
                q.put(data)
            self._clients.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._clients:
                self._clients.remove(q)


def _event_from(kind: str, text: str) -> dict | None:
    """Translate an agent (kind, text) event into a structured browser event."""
    if kind == "finding":
        parts = text.split("\t")
        if len(parts) == 3:
            return {"type": "finding", "sev": parts[0], "host": parts[1], "title": parts[2]}
        return None
    if kind == "agent":
        m = _WORKER.search(text)
        if m:
            return {"type": "worker", "ip": m.group(1)}
        return {"type": "log", "text": text}
    if kind == "tool":
        m = _TOOLIP.search(text)
        if m:
            return {"type": "activity", "ip": m.group(1), "tool": m.group(2)}
        return {"type": "log", "text": text}
    if kind == "result":
        # discovery table?
        hosts = []
        for line in text.splitlines():
            mm = _IPTAB.match(line.strip())
            if mm:
                hosts.append({"ip": mm.group(1), "vendor": mm.group(3)})
        if hosts:
            return {"type": "hosts", "hosts": hosts}
        sm = _SCANREP.search(text)
        if sm:
            opens = len(re.findall(r"\d+/tcp\s+open", text))
            return {"type": "scanned", "ip": sm.group(1), "open": opens}
        return None
    if kind == "think":
        return {"type": "log", "text": text[:140]}
    if kind == "final":
        return {"type": "final", "summary": text}
    return None


def serve(hub: Hub, port: int = 8787, host: str = "127.0.0.1"):
    """Start the live-map HTTP server in a daemon thread. Returns (server, url)."""
    server = ThreadingHTTPServer((host, port), _make_handler(hub))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://{host}:{port}"


def _make_handler(hub: Hub):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # silence default logging
            pass

        def do_GET(self):
            if self.path.startswith("/events"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                q = hub.subscribe()
                try:
                    while True:
                        try:
                            data = q.get(timeout=15)
                            self.wfile.write(f"data: {data}\n\n".encode())
                        except queue.Empty:
                            self.wfile.write(b": ping\n\n")  # keep-alive
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    hub.unsubscribe(q)
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(_HTML)

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netrecon-web")
    parser.add_argument("--scope", default=os.environ.get("SCOPE", ""))
    parser.add_argument(
        "--objective",
        default="Map the network: find live hosts and enumerate their services.",
    )
    parser.add_argument("--model", default=model_name())
    parser.add_argument("--max-turns", type=int, default=20)
    parser.add_argument("--max-hosts", type=int, default=25)
    parser.add_argument("--concurrency", type=int, default=6)
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--no-open", action="store_true", help="Don't auto-open the browser.")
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

    hub = Hub()
    server, url = serve(hub, args.port)
    print(f"NetRecon live map → {url}")
    hub.publish({"type": "scope", "scope": str(scope), "model": args.model})

    if not args.no_open:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    def emit(kind: str, text: str) -> None:
        ev = _event_from(kind, text)
        if ev:
            hub.publish(ev)

    try:
        final = run_assessment(
            client=client, model=args.model, scope=scope, objective=args.objective,
            max_turns=args.max_turns, max_hosts=args.max_hosts,
            concurrency=args.concurrency, full_ports=args.full, on_event=emit,
        )
    except KeyboardInterrupt:
        print("\nstopped.")
        return 0

    # save report + keep the page alive so the final state stays visible
    runs = pathlib.Path("runs")
    runs.mkdir(exist_ok=True)
    import datetime

    path = runs / f"netrecon-{datetime.datetime.now():%Y%m%d-%H%M%S}.txt"
    path.write_text(final)
    hub.publish({"type": "done"})
    print(f"\nAssessment complete. Report saved: {path}")
    print("Map still live — press Ctrl+C to stop the server.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nstopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
