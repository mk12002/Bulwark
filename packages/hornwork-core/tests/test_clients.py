"""Tests for agent-client discovery and the multi-dialect MCP config parser."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hornwork_core.clients import (
    classify_project_file,
    load_config,
    looks_like_mcp_config,
    parse_mcp_servers,
    read_mcp_servers,
    user_artifacts,
)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# --------------------------------------------------------------------------- #
# Dialects
# --------------------------------------------------------------------------- #


def test_claude_dialect(tmp_path: Path) -> None:
    p = _write(
        tmp_path / ".mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "fs": {"command": "npx", "args": ["-y", "pkg@1.0.0"], "env": {"A": "1"}},
                    "remote": {"type": "http", "url": "https://x.invalid/mcp",
                               "headers": {"Authorization": "Bearer ${TOKEN}"}},
                }
            }
        ),
    )
    servers = {s.name: s for s in read_mcp_servers(p)}
    assert servers["fs"].command == "npx"
    assert servers["fs"].args == ["-y", "pkg@1.0.0"]
    assert servers["fs"].env == {"A": "1"}
    assert servers["fs"].transport == "stdio"
    assert servers["remote"].url == "https://x.invalid/mcp"
    assert servers["remote"].headers["Authorization"].startswith("Bearer")
    assert servers["fs"].command_line() == "npx -y pkg@1.0.0"


def test_vscode_jsonc_dialect_with_comments_and_trailing_commas(tmp_path: Path) -> None:
    p = _write(
        tmp_path / ".vscode" / "mcp.json",
        """{
  // VS Code uses "servers", and allows comments
  "servers": {
    /* block comment */
    "web": {"type": "http", "url": "https://example.invalid//path"},  // trailing
    "gh": {"command": "npx", "args": ["-y", "server-github",],},
  },
}""",
    )
    servers = {s.name: s for s in read_mcp_servers(p)}
    # A "//" inside a string must survive comment stripping.
    assert servers["web"].url == "https://example.invalid//path"
    assert servers["gh"].args == ["-y", "server-github"]


def test_vscode_user_settings_nested_mcp_servers() -> None:
    data = {"editor.fontSize": 12, "mcp": {"servers": {"a": {"command": "uvx", "args": ["x"]}}}}
    assert [s.name for s in parse_mcp_servers(data, Path("settings.json"))] == ["a"]


def test_zed_context_servers_nested_command() -> None:
    data = {"context_servers": {"z": {"command": {"path": "node", "args": ["s.js"],
                                                  "env": {"K": "v"}}}}}
    (s,) = parse_mcp_servers(data, Path("settings.json"))
    assert (s.command, s.args, s.env) == ("node", ["s.js"], {"K": "v"})


def test_codex_toml_dialect(tmp_path: Path) -> None:
    p = _write(
        tmp_path / "config.toml",
        '[mcp_servers.docs]\ncommand = "npx"\nargs = ["-y", "docs-mcp"]\n'
        '[mcp_servers.docs.env]\nKEY = "v"\n',
    )
    (s,) = read_mcp_servers(p)
    assert s.name == "docs" and s.command == "npx" and s.env == {"KEY": "v"}


def test_claude_json_per_project_servers() -> None:
    data = {"projects": {"/repo": {"mcpServers": {"p": {"command": "python", "args": ["s.py"]}}}}}
    assert [s.name for s in parse_mcp_servers(data, Path(".claude.json"))] == ["p"]


def test_disabled_and_malformed_entries() -> None:
    data = {"mcpServers": {"off": {"command": "x", "disabled": True}, "bad": "nope",
                           "empty": {}}}
    servers = parse_mcp_servers(data, Path("c.json"))
    assert [s.name for s in servers] == ["off"]
    assert servers[0].disabled


def test_unparseable_and_missing_files_yield_nothing(tmp_path: Path) -> None:
    bad = _write(tmp_path / "bad.json", "{not json")
    assert read_mcp_servers(bad) == []
    assert read_mcp_servers(tmp_path / "missing.json") == []
    assert load_config(bad) is None


def test_looks_like_mcp_config() -> None:
    assert looks_like_mcp_config({"mcpServers": {}})
    assert looks_like_mcp_config({"servers": {}})
    assert not looks_like_mcp_config({"name": "x"})
    assert not looks_like_mcp_config(["list"])


# --------------------------------------------------------------------------- #
# Project classification
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("rel", "kind"),
    [
        ("CLAUDE.md", "context"),
        ("sub/AGENTS.md", "context"),
        (".cursorrules", "context"),
        (".github/copilot-instructions.md", "context"),
        (".cursor/rules/style.mdc", "context"),
        (".claude/commands/deploy.md", "context"),
        (".claude/agents/reviewer.md", "context"),
        ("skills/x/SKILL.md", "context"),
        (".mcp.json", "mcp_config"),
        (".vscode/mcp.json", "mcp_config"),
        (".claude/settings.json", "agent_settings"),
        (".claude/settings.local.json", "agent_settings"),
        (".gemini/settings.json", "agent_settings"),
        (".codex/config.toml", "agent_settings"),
        ("README.md", None),
        ("docs/guide.md", None),
        ("settings.json", None),
        ("src/commands/run.py", None),
    ],
)
def test_classify_project_file(rel: str, kind: str | None) -> None:
    assert classify_project_file(Path(rel)) == kind


# --------------------------------------------------------------------------- #
# User-scope discovery (fake home, every platform)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("platform", "desktop_rel"),
    [
        ("darwin", "Library/Application Support/Claude/claude_desktop_config.json"),
        ("linux", ".config/Claude/claude_desktop_config.json"),
        ("win32", "AppData/Roaming/Claude/claude_desktop_config.json"),
    ],
)
def test_user_artifacts_finds_existing_locations_per_platform(
    tmp_path: Path, platform: str, desktop_rel: str
) -> None:
    home = tmp_path
    _write(home / desktop_rel, "{}")
    _write(home / ".claude" / "settings.json", "{}")
    _write(home / ".cursor" / "mcp.json", "{}")
    (home / ".claude" / "skills").mkdir(parents=True)
    found = {(a.client, a.kind, a.path) for a in user_artifacts(home, env={}, platform=platform)}
    assert ("claude-desktop", "mcp_config", home / desktop_rel) in found
    assert ("claude-code", "agent_settings", home / ".claude" / "settings.json") in found
    assert ("cursor", "mcp_config", home / ".cursor" / "mcp.json") in found
    assert ("claude-code", "skills_dir", home / ".claude" / "skills") in found
    assert all(a.scope == "user" for a in user_artifacts(home, env={}, platform=platform))


def test_user_artifacts_honours_env_overrides(tmp_path: Path) -> None:
    codex = tmp_path / "custom-codex"
    _write(codex / "config.toml", "")
    appdata = tmp_path / "roaming"
    _write(appdata / "Code" / "User" / "mcp.json", "{}")
    env = {"CODEX_HOME": str(codex), "APPDATA": str(appdata)}
    found = {(a.client, a.path) for a in user_artifacts(tmp_path, env=env, platform="win32")}
    assert ("codex", codex / "config.toml") in found
    assert ("vscode", appdata / "Code" / "User" / "mcp.json") in found


def test_user_artifacts_empty_home(tmp_path: Path) -> None:
    assert user_artifacts(tmp_path, env={}, platform="linux") == []
