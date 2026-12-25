"""Network tools the agent can call.

Each tool is scope-guarded and non-destructive: discovery and enumeration
only. No exploitation, no credential attacks, no denial-of-service. Every
tool returns a plain string that gets fed back to the LLM to interpret.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess

from .oui import vendor_for_mac
from .scope import Scope, ScopeError

MAX_OUTPUT_CHARS = 8000  # keep tool results from blowing up the context window
_IP_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")

# MAC with ':' or '-' separators, octets optionally unpadded (macOS arp).
_MAC = r"[0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5}"
_IPADDR = r"\d{1,3}(?:\.\d{1,3}){3}"
# macOS / Linux net-tools:  "? (192.168.4.20) at a8:96:9:f6:e:f on en0 ..."
_ARP_UNIX = re.compile(r"\((" + _IPADDR + r")\) at (" + _MAC + r")")
# Linux iproute2:           "192.168.1.5 dev eth0 lladdr aa:bb:.. REACHABLE"
_IP_NEIGH = re.compile(r"(" + _IPADDR + r")\s+dev\s+\S+\s+lladdr\s+(" + _MAC + r")")
# Windows arp -a:           "  192.168.1.1   aa-bb-cc-dd-ee-ff   dynamic"
_ARP_WIN = re.compile(r"(" + _IPADDR + r")\s+(" + _MAC + r")\s")


def _norm_mac(mac: str) -> str | None:
    parts = mac.strip().lower().replace("-", ":").split(":")
    if len(parts) != 6:
        return None
    try:
        return ":".join(f"{int(p, 16):02x}" for p in parts)
    except ValueError:
        return None


def _require_nmap() -> None:
    if shutil.which("nmap") is None:
        raise RuntimeError("nmap is not installed. On your Mac: `brew install nmap`.")


def _run(cmd: list[str], timeout: int) -> str:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return f"[timed out after {timeout}s running: {' '.join(cmd)}]"
    out = proc.stdout or ""
    if proc.stderr:
        out += "\n[stderr]\n" + proc.stderr
    if len(out) > MAX_OUTPUT_CHARS:
        out = out[:MAX_OUTPUT_CHARS] + "\n[...output truncated...]"
    return out.strip() or "[no output]"


def _read_arp_table(scope: Scope) -> dict[str, str]:
    """Parse the system neighbor/ARP table into {ip: mac} for in-scope hosts.

    Cross-platform: reads `ip neigh` (modern Linux), `arp -an` (macOS / Linux
    net-tools), and `arp -a` (Windows), merging whatever is available.
    """
    outputs: list[str] = []
    if shutil.which("ip"):
        outputs.append(_run(["ip", "neigh", "show"], timeout=30))
    if shutil.which("arp"):
        flag = "-a" if os.name == "nt" else "-an"
        outputs.append(_run(["arp", flag], timeout=30))

    hosts: dict[str, str] = {}
    for out in outputs:
        for rx in (_IP_NEIGH, _ARP_UNIX, _ARP_WIN):
            for m in rx.finditer(out):
                mac = _norm_mac(m.group(2))
                if not mac:
                    continue
                if mac.startswith("ff:ff") or mac.startswith("01:00:5e") or mac == "00:00:00:00:00:00":
                    continue  # broadcast / multicast / empty
                ip = m.group(1)
                if scope.contains(ip):
                    hosts[ip] = mac
    return hosts


def discover_hosts(scope: Scope, cidr: str) -> str:
    """Find live hosts via ARP, which catches devices that ignore ping.

    Reads the system ARP table first (instant, already populated from normal
    traffic). Only if it's nearly empty does it run a fast nmap sweep to
    populate the cache, then re-reads. Returns one line per host:
    ``ip<TAB>mac<TAB>vendor``.
    """
    try:
        scope.assert_in_scope(cidr)
    except ScopeError as e:
        return str(e)

    hosts = _read_arp_table(scope)

    # Sparse cache (e.g. just connected) -> a quick, aggressively-timed sweep
    # populates ARP for every reachable host, then re-read. Bounded so it never
    # stalls the run.
    if len(hosts) < 3 and shutil.which("nmap"):
        _run(
            ["nmap", "-sn", "-n", "-T4", "--max-retries", "1", "--host-timeout", "3s", cidr],
            timeout=120,
        )
        hosts = _read_arp_table(scope)

    if not hosts:
        return (
            "No hosts found in the ARP table. Try running NetRecon with sudo for "
            "a raw ARP sweep, or confirm the scope matches your subnet."
        )

    def ipkey(ip: str) -> tuple[int, ...]:
        return tuple(int(o) for o in ip.split("."))

    lines = [f"{ip}\t{hosts[ip]}\t{vendor_for_mac(hosts[ip])}" for ip in sorted(hosts, key=ipkey)]
    return f"Live hosts in {cidr} ({len(hosts)}):\n" + "\n".join(lines)


def scan_host(scope: Scope, ip: str, full_ports: bool = False) -> str:
    """Scan one in-scope host for open ports and service/version info."""
    try:
        scope.assert_in_scope(ip)
    except ScopeError as e:
        return str(e)
    _require_nmap()
    # -Pn: host already confirmed up via ARP. --host-timeout: give up fast on a
    # heavily filtered device instead of waiting on every filtered port.
    # top-1000 catches common IoT ports (incl. 1883).
    ports = ["-p-"] if full_ports else ["--top-ports", "1000"]
    host_timeout = "600s" if full_ports else "90s"
    return _run(
        ["nmap", "-sV", "-Pn", "--host-timeout", host_timeout, *ports, "-T4", "-n", ip],
        timeout=1800 if full_ports else 300,
    )


def vuln_scan(scope: Scope, ip: str) -> str:
    """Run nmap's known-vulnerability detection scripts against one host."""
    try:
        scope.assert_in_scope(ip)
    except ScopeError as e:
        return str(e)
    _require_nmap()
    return _run(
        [
            "nmap", "-sV", "-Pn", "--host-timeout", "150s",
            "--script", "vuln and safe", "--top-ports", "1000", "-T4", "-n", ip,
        ],
        timeout=600,
    )


def run_nuclei(scope: Scope, target: str) -> str:
    """Run nuclei against an in-scope target (IP or http(s):// URL)."""
    host = _IP_RE.search(target or "")
    if not host:
        return f"Could not find an IP in target {target!r}; refusing."
    try:
        scope.assert_in_scope(host.group(0))
    except ScopeError as e:
        return str(e)
    if shutil.which("nuclei") is None:
        return "nuclei is not installed. On your Mac: `brew install nuclei`."
    return _run(
        ["nuclei", "-u", target, "-silent", "-nc", "-severity", "critical,high,medium,low"],
        timeout=900,
    )
