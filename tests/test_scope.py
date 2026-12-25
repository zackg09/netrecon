"""Tests for the safety core. Pure stdlib — run with: python -m pytest, or
just `python tests/test_scope.py`."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netrecon.scope import Scope, ScopeError


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)
    print(f"  ok: {msg}")


def run():
    s = Scope(["192.168.1.0/24", "10.0.0.5"])

    check(s.contains("192.168.1.50"), "IP inside a scoped /24 is allowed")
    check(s.contains("10.0.0.5"), "exact scoped host is allowed")
    check(s.contains("192.168.1.0/28"), "sub-range of scope is allowed")

    check(not s.contains("192.168.2.1"), "IP outside scope is refused")
    check(not s.contains("10.0.0.6"), "neighbor of a single host is refused")
    check(not s.contains("8.8.8.8"), "public IP is refused")
    check(not s.contains("example.com"), "hostname is refused (non-IP)")
    check(not s.contains("192.168.0.0/16"), "super-range of scope is refused")
    check(not s.contains(""), "empty target is refused")

    try:
        s.assert_in_scope("8.8.8.8")
        raise AssertionError("assert_in_scope should have raised")
    except ScopeError:
        print("  ok: assert_in_scope raises on out-of-scope target")

    try:
        Scope([])
        raise AssertionError("empty scope should be rejected")
    except ScopeError:
        print("  ok: empty scope is rejected at construction")

    print("\nAll scope tests passed.")


if __name__ == "__main__":
    run()
