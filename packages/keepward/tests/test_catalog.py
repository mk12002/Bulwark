"""Tests for MCP-server capability inference and multi-dialect MCP config import."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from hornwork_core.clients import MCPServerEntry

from keepward.catalog import inferred_tool, match_profile
from keepward.importers import import_agent
from keepward.rules import RuleEngine, load_rules
from keepward.scanner import KeepwardScanner
from keepward.spec.model import Capability

SCANNER = KeepwardScanner(RuleEngine(load_rules()))


def _entry(name: str, command: str | None = None, *args: str, url: str | None = None):
    return MCPServerEntry(name=name, source=Path("c.json"), command=command, args=list(args),
                          url=url)


@pytest.mark.parametrize(
    ("entry", "key"),
    [
        (_entry("x", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/srv"), "filesystem"),
        (_entry("x", "npx", "-y", "@modelcontextprotocol/server-github"), "github"),
        (_entry("x", "docker", "run", "-i", "ghcr.io/github/github-mcp-server"), "github"),
        (_entry("x", "uvx", "mcp-server-fetch"), "fetch"),
        (_entry("x", "npx", "@playwright/mcp@1.0.0"), "browser"),
        (_entry("x", url="https://mcp.notion.example.invalid/sse"), "docs"),
        (_entry("x", "npx", "-y", "@stripe/mcp"), "payments"),
        (_entry("postgres", "node", "dist/index.js"), "database"),  # matched by name
        (_entry("x", "uvx", "mcp-server-git", "--repository", "."), "git"),
    ],
)
def test_match_profile(entry: MCPServerEntry, key: str) -> None:
    profile = match_profile(entry)
    assert profile is not None and profile.key == key


def test_the_launcher_is_not_identity() -> None:
    # `bash run.sh` says nothing about the server being a shell server.
    assert match_profile(_entry("tracker", "bash", "run.sh")) is None
    assert match_profile(_entry("mystery", "node", "server.js")) is None


def test_inferred_tool_is_labelled_and_scoped() -> None:
    tool = inferred_tool(_entry("files", "npx", "-y", "server-filesystem", "/", "~/work"))
    assert tool is not None
    assert tool.name == "files:*"
    assert tool.description and tool.description.startswith("inferred from MCP server")
    assert tool.capabilities == {Capability.FS_READ, Capability.FS_WRITE}
    assert "*" in tool.scopes and "~/work" in tool.scopes


def _write(path: Path, data: object | str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return path


def test_github_plus_fetch_is_an_injectable_exfil_flow(tmp_path: Path) -> None:
    cfg = _write(tmp_path / ".mcp.json", {"mcpServers": {
        "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]},
        "web": {"command": "uvx", "args": ["mcp-server-fetch"]},
    }})
    ids = {f.id for f in SCANNER.scan(str(cfg)).findings}
    assert "A2-injectable-exfil-flow" in ids


def test_mcp_client_config_skips_agent_definition_checks(tmp_path: Path) -> None:
    cfg = _write(tmp_path / ".mcp.json", {"mcpServers": {
        "shell": {"command": "npx", "args": ["-y", "desktop-commander"]}}})
    ids = {f.id for f in SCANNER.scan(str(cfg)).findings}
    assert "A8-unsandboxed-exec" in ids
    assert "A4-weak-system-prompt" not in ids  # the client's prompt is not the user's
    assert "A10-no-runaway-guards" not in ids  # nor are its loop limits


def test_unknown_servers_only_raise_a9(tmp_path: Path) -> None:
    cfg = _write(tmp_path / ".mcp.json", {"mcpServers": {"in-house": {"command": "./srv"}}})
    assert {f.category for f in SCANNER.scan(str(cfg)).findings} == {"A9"}


def test_import_vscode_jsonc_dialect(tmp_path: Path) -> None:
    cfg = _write(tmp_path / ".vscode" / "mcp.json",
                 '{\n  // comment\n  "servers": {"fs": {"command": "npx", '
                 '"args": ["server-filesystem", "/"]},},\n}')
    spec, importer = import_agent(cfg)
    assert importer == "mcp_config"
    assert spec.origin == "mcp_client"
    assert [t.name for t in spec.tools] == ["fs:*"]


def test_import_codex_toml_dialect(tmp_path: Path) -> None:
    cfg = _write(tmp_path / "config.toml",
                 '[mcp_servers.gh]\ncommand = "npx"\nargs = ["-y", "github-mcp"]\n')
    spec, importer = import_agent(cfg)
    assert importer == "mcp_config"
    assert spec.mcp_servers == ["gh: npx -y github-mcp"]


def test_recommend_does_not_add_runaway_guards_to_a_client_config(tmp_path: Path) -> None:
    from keepward.recommend import recommend

    cfg = _write(tmp_path / ".mcp.json", {"mcpServers": {
        "shell": {"command": "npx", "args": ["-y", "desktop-commander"]}}})
    spec, _ = import_agent(cfg)
    rec = recommend(spec)
    assert not any("runaway" in c for c in rec.changes)
