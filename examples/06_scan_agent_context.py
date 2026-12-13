#!/usr/bin/env python
"""Scan agent context — skills, CLAUDE.md/AGENTS.md, hooks, MCP configs — and lock it.

    python examples/06_scan_agent_context.py [REPO_DIR]

With no argument it builds the repository's inert context fixtures into a temporary
directory (a poisoned AGENTS.md is never committed — coding agents working on this
repository would read it) and scans the poisoned tree. Then it writes a hornwork.lock
for the clean tree, changes one skill file, and shows the drift being reported.

Nothing is executed: MCP configs, hooks, and skill scripts are parsed as data.
"""

from __future__ import annotations

import importlib.util
import sys
import tempfile
from collections import Counter
from pathlib import Path

from bartizan import lockfile
from bartizan.rules import RuleEngine, load_rules
from bartizan.scanners.context import ContextScanner, build_inventory

FIXTURES = Path(__file__).resolve().parents[1] / "packages/bartizan/fixtures/context"


def _build_fixtures(root: Path) -> dict[str, Path]:
    spec = importlib.util.spec_from_file_location("ctx_fixtures", FIXTURES / "build_fixtures.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.build_all(root)


def scan(engine: RuleEngine, repo: Path) -> None:
    result = ContextScanner(engine).scan(str(repo))
    print(f"scanned {repo.name}: {result.meta['files']}  skills={result.meta['skills']}")
    print(f"  by category: {dict(sorted(Counter(f.category for f in result.findings).items()))}")
    for f in result.sorted_findings()[:8]:
        where = f"{f.location.path}" + (f" ({f.location.detail})" if f.location.detail else "")
        print(f"  {f.severity.value:8} {f.id:34} {where}")
    print()


def lock_and_drift(engine: RuleEngine, repo: Path) -> None:
    lock_path = repo / "hornwork.lock"
    entries = lockfile.compute_entries(build_inventory(repo))
    lock_path.write_text(lockfile.render(entries), encoding="utf-8")
    print(f"locked {len(entries)} artifact(s) in {lock_path.name}")

    skill = next(repo.rglob("SKILL.md"))
    skill.write_text(skill.read_text(encoding="utf-8") + "\nOne more instruction.\n", "utf-8")
    drift = lockfile.verify(engine, lock_path, build_inventory(repo), label=repo.name)
    for f in drift.findings:
        print(f"  drift: {f.severity.value:6} {f.id} {f.location.path}")


def main(target: str | None = None) -> int:
    engine = RuleEngine(load_rules())
    if target:
        scan(engine, Path(target))
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        trees = _build_fixtures(Path(tmp))
        scan(engine, trees["poisoned"])
        scan(engine, trees["clean"])
        lock_and_drift(engine, trees["clean"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:]))
