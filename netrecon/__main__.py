"""`netrecon` command dispatcher.

    netrecon [tui]   --scope ...   # terminal dashboard + 3D map (default)
    netrecon web     --scope ...   # only the 3D browser map
    netrecon scan    --scope ...   # plain terminal output
"""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = argv[0] if argv else "tui"

    if cmd in ("tui", "web", "scan"):
        rest = argv[1:]
    elif cmd in ("-h", "--help") and len(argv) == 1:
        print(__doc__)
        return 0
    else:
        cmd, rest = "tui", argv  # bare flags go to the default command

    if cmd == "web":
        from .web import main as run
    elif cmd == "scan":
        from .cli import main as run
    else:
        from .tui import main as run
    return run(rest)


if __name__ == "__main__":
    raise SystemExit(main())
