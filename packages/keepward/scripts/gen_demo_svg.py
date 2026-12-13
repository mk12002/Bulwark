"""Generate docs/demo.svg — a terminal render of a real Keepward audit.

Audits the injectable over-privileged fixture so the SVG shows the flagship output:
the CRITICAL attacker-triggerable kill chain plus the agency score. GitHub renders
the SVG inline as the README demo. Run:  python scripts/gen_demo_svg.py
"""

from __future__ import annotations

import io
import os
from pathlib import Path

from hornwork_core.report.terminal import render_terminal
from hornwork_core.rules import RuleEngine
from rich.console import Console

from keepward.rules import load_rules
from keepward.scanner import KeepwardScanner

_ROOT = Path(__file__).resolve().parents[1]
_FIXTURE = _ROOT / "fixtures" / "over_privileged" / "injectable.yaml"
_OUT = _ROOT / "docs" / "demo.svg"


def main() -> int:
    os.chdir(_ROOT)  # relative paths keep local folder names out of the image
    # Record into an in-memory buffer so we never write non-ASCII (→) to a cp1252 console.
    console = Console(record=True, width=100, file=io.StringIO())
    result = KeepwardScanner(RuleEngine(load_rules())).scan(_FIXTURE.relative_to(_ROOT).as_posix())
    render_terminal(result, console=console)
    _OUT.parent.mkdir(parents=True, exist_ok=True)
    _OUT.write_text(
        console.export_svg(title="keepward audit web-research-agent.yaml"),
        encoding="utf-8",
    )
    print(f"wrote {_OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
