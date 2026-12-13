"""Generate docs/demo_suite.svg — a terminal render of the full `hornwork scan` pipeline.

Runs Muniment with the Bartizan/Keepward risk bridges over the risky sample project, so the
SVG shows the suite's thesis: an AI-BOM with model/agent findings folded in. GitHub renders
the SVG inline as the README hero. Run:  python packages/hornwork/scripts/gen_demo_svg.py
"""

from __future__ import annotations

import os
from pathlib import Path

from hornwork_core.report.terminal import render_terminal
from hornwork_core.rules import RuleEngine
from muniment.rules import load_rules
from muniment.scanner import MunimentScanner
from rich.console import Console

_ROOT = Path(__file__).resolve().parents[3]
_PROJECT = _ROOT / "packages" / "muniment" / "fixtures" / "sample_project_risky"
_OUT = _ROOT / "docs" / "demo_suite.svg"


def main() -> int:
    os.chdir(_ROOT)  # relative paths keep local folder names out of the image
    console = Console(record=True, width=100)
    scanner = MunimentScanner(RuleEngine(load_rules()), offline=True, scan_risk=True, govern=True)
    result = scanner.scan(_PROJECT.relative_to(_ROOT).as_posix())
    render_terminal(result, console=console)
    _OUT.parent.mkdir(parents=True, exist_ok=True)
    _OUT.write_text(
        console.export_svg(title="hornwork scan ./project --scan-risk --govern"),
        encoding="utf-8",
    )
    print(f"wrote {_OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
