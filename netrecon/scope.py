"""Scope guard — the safety core.

Every tool that touches the network MUST call `assert_in_scope()` before
sending a single packet. The LLM chooses targets, but it can never widen the
scope: the allowlist lives here, in code, and out-of-scope targets are refused
no matter what the model asks for.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable


class ScopeError(Exception):
    """Raised when something tries to act outside the authorized ranges."""


class Scope:
    def __init__(self, cidrs: Iterable[str]) -> None:
        self.networks: list[ipaddress._BaseNetwork] = []
        for raw in cidrs:
            raw = (raw or "").strip()
            if not raw:
                continue
            # strict=False lets "192.168.1.0/24" and a bare host both work.
            self.networks.append(ipaddress.ip_network(raw, strict=False))
        if not self.networks:
            raise ScopeError(
                "Scope is empty. Refusing to run with no authorized targets. "
                "Set SCOPE in your .env or pass --scope."
            )

    def contains(self, target: str) -> bool:
        target = (target or "").strip()
        if not target:
            return False
        try:
            if "/" in target:
                net = ipaddress.ip_network(target, strict=False)
                return any(
                    net.version == n.version and net.subnet_of(n)
                    for n in self.networks
                )
            ip = ipaddress.ip_address(target)
            return any(ip.version == n.version and ip in n for n in self.networks)
        except ValueError:
            # Hostnames, garbage, anything non-IP -> out of scope by default.
            return False

    def assert_in_scope(self, target: str) -> None:
        if not self.contains(target):
            raise ScopeError(
                f"Target {target!r} is OUT OF SCOPE and was refused. "
                f"Authorized ranges: {self}"
            )

    def __str__(self) -> str:
        return ", ".join(str(n) for n in self.networks)
