"""Integration tests for `bulwark scan` with no project: the machine audit (fake home)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from bulwarkai.cli import app

runner = CliRunner()


@pytest.fixture
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    for var in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(var, str(home))
    monkeypatch.setenv("APPDATA", str(home / "AppData" / "Roaming"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    return home


def test_empty_machine_is_clean(fake_home: Path) -> None:
    res = runner.invoke(app, ["scan"])
    assert res.exit_code == 0
    assert "no AI agent client configuration" in res.output


def test_machine_audit_combines_bartizan_and_keepward(fake_home: Path) -> None:
    desktop = fake_home / "AppData" / "Roaming" / "Claude"
    for d in (desktop, fake_home / ".config" / "Claude",
              fake_home / "Library" / "Application Support" / "Claude"):
        d.mkdir(parents=True, exist_ok=True)
        (d / "claude_desktop_config.json").write_text(json.dumps({"mcpServers": {
            "inbox": {"command": "npx", "args": ["-y", "gmail-mcp"]},
            "web": {"command": "uvx", "args": ["mcp-server-fetch"]},
            "vault": {"command": "npx", "args": ["-y", "1password-mcp@1.0.0"]},
        }}))
    res = runner.invoke(app, ["scan", "--format", "json"])
    assert res.exit_code == 1, res.output
    data = json.loads(res.stdout)
    ids = {f["id"] for f in data["findings"]}
    assert "P7-unpinned-server-package" in ids  # Bartizan: static launch analysis
    assert "A2-injectable-exfil-flow" in ids  # Keepward: inbox + secret + web egress
    assert data["target_type"] == "local"
    assert data["meta"]["mcp_configs_audited"]
    assert all(f["location"]["path"].startswith("~/") for f in data["findings"])


def test_machine_audit_rejects_bom_formats(fake_home: Path) -> None:
    res = runner.invoke(app, ["scan", "--format", "cyclonedx"])
    assert res.exit_code == 2


def test_project_scan_rejects_a_missing_directory(tmp_path: Path) -> None:
    res = runner.invoke(app, ["scan", str(tmp_path / "missing")])
    assert res.exit_code == 2
