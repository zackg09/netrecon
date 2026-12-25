"""CLI entry point.

    python -m netrecon.cli --scope 192.168.1.0/24
"""

from __future__ import annotations

import argparse
import os
import sys

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from .agent import run_assessment
from .llm import make_client, model_name
from .scope import Scope, ScopeError

# ANSI colors for the (temporary) plain-text live output.
C = {
    "think": "\033[90m",   # grey
    "tool": "\033[36m",    # cyan
    "result": "\033[37m",  # white
    "final": "\033[32m",   # green
    "reset": "\033[0m",
}


def _print_event(kind: str, text: str) -> None:
    label = {"think": "·", "tool": "→", "result": "  ", "final": "✓"}.get(kind, "")
    color = C.get(kind, "")
    if kind == "result":
        # Indent multi-line tool output a little.
        text = "\n".join("    " + line for line in text.splitlines())
    print(f"{color}{label} {text}{C['reset']}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="netrecon",
        description="AI-driven, scope-guarded network reconnaissance agent.",
    )
    parser.add_argument(
        "--scope",
        default=os.environ.get("SCOPE", ""),
        help="Comma-separated authorized CIDRs/IPs, e.g. 192.168.1.0/24. "
        "Defaults to the SCOPE env var.",
    )
    parser.add_argument(
        "--objective",
        default="Map the network: find live hosts and enumerate their services.",
        help="What you want the agent to do.",
    )
    parser.add_argument("--model", default=model_name(), help="LLM model name.")
    parser.add_argument("--max-turns", type=int, default=20)
    parser.add_argument("--max-hosts", type=int, default=25)
    parser.add_argument("--concurrency", type=int, default=6,
                        help="How many hosts to assess in parallel.")
    parser.add_argument("--full", action="store_true",
                        help="Scan all 65535 ports per host (slower).")
    args = parser.parse_args(argv)

    try:
        scope = Scope(args.scope.split(","))
    except ScopeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    print(f"NetRecon — authorized scope: {scope}")
    print(f"Model: {args.model}\n")

    try:
        client = make_client()
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    final = run_assessment(
        client=client,
        model=args.model,
        scope=scope,
        objective=args.objective,
        max_turns=args.max_turns,
        max_hosts=args.max_hosts,
        concurrency=args.concurrency,
        full_ports=args.full,
        on_event=_print_event,
    )
    print("\n" + "=" * 60 + "\nASSESSMENT\n" + "=" * 60)
    print(final)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
