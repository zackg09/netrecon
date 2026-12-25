"""The agent loop — root planner + parallel per-host worker sub-agents.

ROOT discovers live hosts and dispatches them to WORKERS that run concurrently
(a thread pool). Each worker runs its own tool loop against one host: enumerate
services, run vulnerability detection, and record findings. The root aggregates
everything into a final assessment.

Authorized vulnerability *assessment*: identify and prove known issues with
evidence and severity. It does not exploit them.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from .findings import Finding, FindingStore
from .scope import Scope
from .tools import discover_hosts, run_nuclei, scan_host, vuln_scan

EventHook = Callable[[str, str], None]

ROOT_PROMPT = """\
You are the ROOT planner of an authorized internal-network vulnerability \
assessment, on a network the operator owns or has permission to test.

AUTHORIZED SCOPE: {scope}

Your job is orchestration:
1. Call discover_hosts on the authorized CIDR to list live hosts (each line is \
ip, MAC, and vendor).
2. Call assess_hosts ONCE with the list of ALL live host IPs. They are assessed \
by workers running in parallel, and the tool returns every worker's summary.
3. When assess_hosts returns, call finish_assessment with an executive summary: \
the hosts and their vendors, notable services, and the vulnerabilities found \
grouped by severity. Be specific and factual.

Only act within the authorized scope. The tools enforce it.
"""

WORKER_PROMPT = """\
You are a WORKER assessing ONE host in an authorized vulnerability assessment. \
Your assigned host is {ip} (in scope: {scope}).

Steps:
1. scan_host({ip}) to enumerate open ports and service versions.
2. Detect known vulnerabilities based on what's running:
   - run_nuclei on web services (http://{ip} or https://{ip}) for CVEs, \
misconfigurations, and exposed panels.
   - vuln_scan({ip}) for nmap's known-vuln NSE checks.
3. For each real issue, call record_finding with a clear title, an honest \
severity, and the evidence. Record notable observations (outdated software, \
cleartext services, exposed brokers) as low/info. Do NOT invent findings.
4. Call worker_done with a short summary.

Assessment only — identify and prove issues, never exploit them. Only touch \
{ip}; the tools refuse anything else.
"""

# --------------------------------------------------------------------------- #
# Tool schemas
# --------------------------------------------------------------------------- #

ROOT_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "discover_hosts",
            "description": "ARP sweep an in-scope CIDR to list live hosts with MAC and vendor.",
            "parameters": {
                "type": "object",
                "properties": {"cidr": {"type": "string"}},
                "required": ["cidr"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "assess_hosts",
            "description": "Assess many in-scope hosts in parallel; returns each worker's summary.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ips": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["ips"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish_assessment",
            "description": "End the assessment and return the final executive summary.",
            "parameters": {
                "type": "object",
                "properties": {"summary": {"type": "string"}},
                "required": ["summary"],
            },
        },
    },
]

WORKER_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "scan_host",
            "description": "Enumerate open ports and service/version info for the assigned host.",
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string"}},
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_nuclei",
            "description": "Run nuclei vuln detection against an in-scope target (IP or URL).",
            "parameters": {
                "type": "object",
                "properties": {"target": {"type": "string"}},
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "vuln_scan",
            "description": "Run nmap known-vulnerability NSE scripts against the assigned host.",
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string"}},
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "record_finding",
            "description": "Record one vulnerability or notable observation for this host.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"],
                    },
                    "evidence": {"type": "string"},
                    "port": {"type": "string"},
                },
                "required": ["title", "severity"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "worker_done",
            "description": "Finish assessing this host and return a short summary.",
            "parameters": {
                "type": "object",
                "properties": {"summary": {"type": "string"}},
                "required": ["summary"],
            },
        },
    },
]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _assistant_dict(msg: Any) -> dict:
    out: dict = {"role": "assistant"}
    if msg.content:
        out["content"] = msg.content
    if msg.tool_calls:
        out["tool_calls"] = [
            {
                "id": tc.id,
                "type": "function",
                "function": {"name": tc.function.name, "arguments": tc.function.arguments},
            }
            for tc in msg.tool_calls
        ]
    return out


def _args(tc: Any) -> dict:
    try:
        return json.loads(tc.function.arguments or "{}")
    except json.JSONDecodeError:
        return {}


def _looks_timed_out(result: str) -> bool:
    low = (result or "").lower()
    return "timed out" in low or "host timeout" in low or "skipping host" in low


# --------------------------------------------------------------------------- #
# Worker: assess a single host
# --------------------------------------------------------------------------- #

def _run_worker(
    client: Any,
    model: str,
    scope: Scope,
    ip: str,
    store: FindingStore,
    max_turns: int,
    emit: EventHook,
    full_ports: bool,
) -> str:
    emit("agent", f"worker started for {ip}")
    messages: list[dict] = [
        {"role": "system", "content": WORKER_PROMPT.format(ip=ip, scope=scope)},
        {"role": "user", "content": f"Assess host {ip}."},
    ]
    timeouts = 0  # repeated scan timeouts -> host is filtered/unreachable
    nudged = False
    for _ in range(max_turns):
        resp = client.chat.completions.create(
            model=model, messages=messages, tools=WORKER_TOOLS, tool_choice="auto"
        )
        msg = resp.choices[0].message
        if msg.content:
            emit("think", f"[{ip}] {msg.content}")
        messages.append(_assistant_dict(msg))

        if not msg.tool_calls:
            messages.append({"role": "user", "content": "Call a tool, or worker_done if finished."})
            continue

        for tc in msg.tool_calls:
            name = tc.function.name
            a = _args(tc)

            if name == "worker_done":
                return a.get("summary", f"{ip}: assessed.")
            if name == "scan_host":
                emit("tool", f"[{ip}] scan_host")
                result = scan_host(scope, a.get("ip", ip), full_ports)
                if _looks_timed_out(result):
                    timeouts += 1
            elif name == "run_nuclei":
                emit("tool", f"[{ip}] run_nuclei({a.get('target', '')})")
                result = run_nuclei(scope, a.get("target", ip))
            elif name == "vuln_scan":
                emit("tool", f"[{ip}] vuln_scan")
                result = vuln_scan(scope, a.get("ip", ip))
                if _looks_timed_out(result):
                    timeouts += 1
            elif name == "record_finding":
                f = Finding(
                    host=ip,
                    title=a.get("title", "(untitled)"),
                    severity=a.get("severity", "info"),
                    evidence=a.get("evidence", ""),
                    port=str(a.get("port", "")),
                    source="worker",
                )
                store.add(f)
                result = f"Recorded [{f.severity}] {f.title}"
            else:
                result = f"Unknown tool: {name}"

            emit("result", result)
            messages.append({"role": "tool", "tool_call_id": tc.id, "content": result})

        # A host that keeps timing out is filtered/unreachable — stop hammering
        # it. Nudge the worker once to record it and finish.
        if timeouts >= 2 and not nudged:
            nudged = True
            emit("agent", f"{ip} unreachable/filtered — wrapping up")
            messages.append(
                {
                    "role": "user",
                    "content": (
                        f"{ip} has timed out repeatedly and appears filtered or "
                        "unreachable. Do NOT scan it again. Record one info finding "
                        "noting it is up but filtered, then call worker_done now."
                    ),
                }
            )

    return f"{ip}: reached worker turn limit."


def _assess_parallel(
    client: Any,
    model: str,
    scope: Scope,
    ips: list[str],
    store: FindingStore,
    max_turns: int,
    emit: EventHook,
    concurrency: int,
    full_ports: bool,
) -> str:
    emit("agent", f"dispatching {len(ips)} workers (up to {concurrency} at once)")
    results: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as ex:
        futs = {
            ex.submit(
                _run_worker, client, model, scope, ip, store, max_turns, emit, full_ports
            ): ip
            for ip in ips
        }
        for fut in as_completed(futs):
            ip = futs[fut]
            try:
                results[ip] = fut.result()
            except Exception as e:  # noqa: BLE001
                results[ip] = f"worker error: {e}"
    return "\n".join(f"{ip}: {results.get(ip, 'no result')}" for ip in ips)


# --------------------------------------------------------------------------- #
# Root: orchestrate
# --------------------------------------------------------------------------- #

def run_assessment(
    client: Any,
    model: str,
    scope: Scope,
    objective: str,
    max_turns: int = 20,
    worker_max_turns: int = 14,
    max_hosts: int = 25,
    concurrency: int = 6,
    full_ports: bool = False,
    on_event: EventHook | None = None,
    store: FindingStore | None = None,
) -> str:
    emit_lock = threading.Lock()

    def emit(kind: str, text: str) -> None:
        if on_event:
            with emit_lock:  # workers run concurrently; keep events atomic
                on_event(kind, text)

    if store is None:
        store = FindingStore(
            on_add=lambda f: emit("finding", f"{f.severity}\t{f.host}\t{f.title}")
        )

    messages: list[dict] = [
        {"role": "system", "content": ROOT_PROMPT.format(scope=scope)},
        {"role": "user", "content": f"Authorized scope: {scope}\nObjective: {objective}"},
    ]

    for _ in range(max_turns):
        resp = client.chat.completions.create(
            model=model, messages=messages, tools=ROOT_TOOLS, tool_choice="auto"
        )
        msg = resp.choices[0].message
        if msg.content:
            emit("think", msg.content)
        messages.append(_assistant_dict(msg))

        if not msg.tool_calls:
            messages.append({"role": "user", "content": "Call a tool, or finish_assessment if done."})
            continue

        for tc in msg.tool_calls:
            name = tc.function.name
            a = _args(tc)

            if name == "finish_assessment":
                final = a.get("summary", "(no summary)")
                emit("final", final)
                return final

            if name == "discover_hosts":
                emit("tool", f"discover_hosts({a.get('cidr', '')})")
                result = discover_hosts(scope, a.get("cidr", ""))
            elif name == "assess_hosts":
                raw = a.get("ips", []) or []
                in_scope = [ip for ip in raw if scope.contains(ip)]
                skipped = [ip for ip in raw if not scope.contains(ip)]
                ips = in_scope[:max_hosts]
                if skipped:
                    emit("result", f"Refused {len(skipped)} out-of-scope target(s): {skipped}")
                if not ips:
                    result = "No in-scope hosts to assess."
                else:
                    result = _assess_parallel(
                        client, model, scope, ips, store,
                        worker_max_turns, emit, concurrency, full_ports,
                    )
            else:
                result = f"Unknown tool: {name}"

            emit("result", result)
            messages.append({"role": "tool", "tool_call_id": tc.id, "content": result})

    return "[Reached max turns without a finish_assessment call.]"
