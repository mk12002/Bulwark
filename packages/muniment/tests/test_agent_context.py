"""Tests for skill/context discovery, multi-dialect MCP discovery, and the context bridge."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from muniment.bom.cyclonedx import to_cyclonedx
from muniment.bom.model import AIBOM, ComponentType
from muniment.discover import discover_project
from muniment.rules import RuleEngine, load_rules
from muniment.scanner import MunimentScanner

BARTIZAN_FIXTURES = Path(__file__).resolve().parents[2] / "bartizan" / "fixtures" / "context"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_skills_and_context_files_become_components(tmp_path: Path) -> None:
    _write(tmp_path / ".claude" / "skills" / "notes" / "SKILL.md",
           "---\nname: release-notes\ndescription: Draft notes.\nallowed-tools: Read\n---\nx\n")
    _write(tmp_path / ".claude" / "skills" / "notes" / "scripts" / "a.py", "print(1)\n")
    _write(tmp_path / "AGENTS.md", "Run make check.\n")
    _write(tmp_path / "README.md", "not a component\n")
    bom = discover_project(tmp_path)

    (skill,) = bom.by_type(ComponentType.SKILL)
    assert skill.key == "skill:.claude/skills/notes"
    assert skill.name == "release-notes"
    assert skill.metadata["files"] == 2
    assert skill.metadata["allowed_tools"] == "Read"

    contexts = [c for c in bom.by_type(ComponentType.PROMPT)
                if c.metadata.get("kind") == "agent-context"]
    assert [c.location for c in contexts] == ["AGENTS.md"]


def test_skill_component_serializes_to_cyclonedx(tmp_path: Path) -> None:
    _write(tmp_path / "s" / "SKILL.md", "---\nname: s\ndescription: d\n---\n")
    cdx = to_cyclonedx(discover_project(tmp_path))
    assert any(c["type"] == "application" and c["name"] == "s" for c in cdx["components"])


@pytest.mark.parametrize(
    ("rel", "text"),
    [
        (".vscode/mcp.json",
         '{\n // c\n "servers": {"web": {"type": "http", "url": "https://x.invalid"},},\n}'),
        (".codex/config.toml", '[mcp_servers.web]\ncommand = "uvx"\nargs = ["fetch-mcp"]\n'),
        (".mcp.json", json.dumps({"mcpServers": {"web": {"command": "uvx", "args": ["a"]}}})),
    ],
)
def test_mcp_servers_discovered_in_every_dialect(tmp_path: Path, rel: str, text: str) -> None:
    _write(tmp_path / rel, text)
    servers = discover_project(tmp_path).by_type(ComponentType.MCP_SERVER)
    assert [(s.key, s.location) for s in servers] == [("mcp-server:web", rel)]


@pytest.fixture(scope="module")
def poisoned(tmp_path_factory: pytest.TempPathFactory) -> Path:
    spec = importlib.util.spec_from_file_location("ctxfix", BARTIZAN_FIXTURES / "build_fixtures.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.build_poisoned(tmp_path_factory.mktemp("ctx"))


def test_scan_risk_attaches_context_findings_to_components(poisoned: Path) -> None:
    result = MunimentScanner(RuleEngine(load_rules()), offline=True, scan_risk=True).scan(
        str(poisoned)
    )
    owners = {f.location.path for f in result.findings if f.category.startswith("S")}
    assert "skill:.claude/skills/helper" in owners
    assert "prompt:AGENTS.md:context" in owners
    assert "agent-config:.claude/settings.json" in owners
    mcp = {f.location.path for f in result.findings if f.id == "P4-filesystem-root-exposed"}
    assert mcp == {"mcp-server:files"}
    b5 = {f.location.path for f in result.findings if f.category == "B5"}
    assert "skill:.claude/skills/helper" in b5
    bom = AIBOM.model_validate(result.meta["aibom"])
    assert bom.get("agent-config:.claude/settings.json") is not None


def test_without_scan_risk_there_are_no_context_findings(poisoned: Path) -> None:
    result = MunimentScanner(RuleEngine(load_rules()), offline=True).scan(str(poisoned))
    assert not any(f.category.startswith("S") for f in result.findings)
