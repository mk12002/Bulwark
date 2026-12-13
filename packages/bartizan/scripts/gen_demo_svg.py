"""Generate docs/demo.svg — a terminal-styled render of a real Bartizan scan.

A self-contained SVG that GitHub renders inline, used as the README demo asset.
Run:  python scripts/gen_demo_svg.py
"""

from __future__ import annotations

import os
from pathlib import Path

from hornwork_core.report.terminal import render_terminal
from rich.console import Console

from bartizan.rules import RuleEngine, load_rules
from bartizan.scanners.model import ModelScanner

REPO_ROOT = Path(__file__).resolve().parents[1]
OUT = REPO_ROOT / "docs" / "demo.svg"


def main() -> int:
    os.chdir(REPO_ROOT)  # relative paths keep local folder names out of the image
    console = Console(record=True, width=100)
    result = ModelScanner(RuleEngine(load_rules())).scan(
        "fixtures/model/poisoned"
    )
    render_terminal(result, console=console)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(
        console.export_svg(title="bartizan scan model fixtures/model/poisoned"),
        encoding="utf-8",
    )
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
