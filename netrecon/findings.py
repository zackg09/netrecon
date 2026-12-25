"""Findings — structured vulnerability/observation records.

Workers call record_finding; the store holds them and notifies the UI live.
This is identification/assessment data (what's wrong and why it matters), not
exploitation.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass

SEVERITIES = ["critical", "high", "medium", "low", "info"]
_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    host: str
    title: str
    severity: str = "info"
    evidence: str = ""
    port: str = ""
    source: str = ""

    def __post_init__(self) -> None:
        self.severity = (self.severity or "info").strip().lower()
        if self.severity not in _ORDER:
            self.severity = "info"


class FindingStore:
    def __init__(self, on_add: Callable[[Finding], None] | None = None) -> None:
        self._items: list[Finding] = []
        self._on_add = on_add
        self._lock = threading.Lock()

    def add(self, finding: Finding) -> None:
        # Workers run in parallel threads, so guard the append.
        with self._lock:
            self._items.append(finding)
        if self._on_add:
            self._on_add(finding)

    def all(self) -> list[Finding]:
        return list(self._items)

    def by_severity(self) -> list[Finding]:
        return sorted(self._items, key=lambda f: _ORDER.get(f.severity, 99))

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in SEVERITIES}
        for f in self._items:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out
