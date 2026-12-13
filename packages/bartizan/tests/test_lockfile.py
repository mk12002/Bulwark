"""Tests for hornwork.lock: hashing, drift detection, secrecy, and the CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from bartizan import lockfile as lf
from bartizan.cli import app
from bartizan.rules import RuleEngine, load_rules
from bartizan.scanners.context import build_inventory

ENGINE = RuleEngine(load_rules())
runner = CliRunner()


def _repo(root: Path) -> Path:
    (root / "s").mkdir(parents=True)
    (root / "s" / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\nhi\n")
    (root / "CLAUDE.md").write_text("guide\n")
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "gh": {"command": "npx", "args": ["-y", "pkg@1.0.0"], "env": {"TOKEN": "s3cr3t-value"}}
    }}))
    return root


def _verify(root: Path) -> set[tuple[str, str]]:
    result = lf.verify(ENGINE, root / "hornwork.lock", build_inventory(root), label="t")
    return {(f.id, f.location.path or "") for f in result.findings}


def _lock(root: Path) -> None:
    (root / "hornwork.lock").write_text(lf.render(lf.compute_entries(build_inventory(root))))


def test_unchanged_tree_verifies_clean(tmp_path: Path) -> None:
    _lock(_repo(tmp_path))
    assert _verify(tmp_path) == set()


def test_changed_added_removed(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _lock(root)
    (root / "s" / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\nchanged\n")
    (root / "AGENTS.md").write_text("new\n")
    (root / "CLAUDE.md").unlink()
    assert _verify(root) == {
        ("P7-lock-changed", "s/SKILL.md"),
        ("P7-lock-added", "AGENTS.md"),
        ("P7-lock-removed", "CLAUDE.md"),
    }


def test_mcp_server_launch_change_is_drift(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _lock(root)
    data = json.loads((root / ".mcp.json").read_text())
    data["mcpServers"]["gh"]["args"] = ["-y", "pkg@2.0.0"]
    (root / ".mcp.json").write_text(json.dumps(data))
    found = _verify(root)
    assert ("P7-lock-changed", ".mcp.json") in found  # file + server entry both change
    assert any(fid == "P7-lock-changed" for fid, _ in found)


def test_secret_values_never_enter_the_lockfile(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _lock(root)
    text = (root / "hornwork.lock").read_text()
    assert "s3cr3t-value" not in text
    assert ".mcp.json#mcpServers/gh" in text


def test_rotating_a_secret_value_does_not_drift_the_server_entry(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    before = lf.compute_entries(build_inventory(root))
    data = json.loads((root / ".mcp.json").read_text())
    data["mcpServers"]["gh"]["env"]["TOKEN"] = "rotated-value"
    (root / ".mcp.json").write_text(json.dumps(data))
    after = lf.compute_entries(build_inventory(root))
    key = ".mcp.json#mcpServers/gh"
    assert before[key] == after[key]


def test_line_endings_do_not_cause_drift(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _lock(root)
    (root / "CLAUDE.md").write_bytes(b"guide\r\n")
    assert _verify(root) == set()


def test_bad_lockfile_is_an_error(tmp_path: Path) -> None:
    bad = tmp_path / "hornwork.lock"
    bad.write_text(json.dumps({"version": 99, "artifacts": {}}))
    with pytest.raises(lf.LockfileError):
        lf.load(bad)
    bad.write_text("{not json")
    with pytest.raises(lf.LockfileError):
        lf.load(bad)


def test_cli_lock_then_verify(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    res = runner.invoke(app, ["lock", str(root)])
    assert res.exit_code == 0, res.output
    assert (root / "hornwork.lock").is_file()

    res = runner.invoke(app, ["lock", str(root), "--verify", "-q"])
    assert res.exit_code == 0, res.output

    (root / "AGENTS.md").write_text("new\n")  # added → medium → fails default gate
    res = runner.invoke(app, ["lock", str(root), "--verify", "--format", "json"])
    assert res.exit_code == 1
    assert json.loads(res.stdout)["findings"][0]["id"] == "P7-lock-added"


def test_cli_verify_without_lockfile_exits_2(tmp_path: Path) -> None:
    res = runner.invoke(app, ["lock", str(_repo(tmp_path)), "--verify"])
    assert res.exit_code == 2


def test_legacy_bulwark_lock_from_0_3_0_is_still_verified(tmp_path: Path) -> None:
    """0.3.0 wrote ``bulwark.lock`` (the suite's old name); a committed one keeps working."""
    root = _repo(tmp_path)
    (root / "bulwark.lock").write_text(lf.render(lf.compute_entries(build_inventory(root))))
    assert lf.default_lockfile(root) == root / "bulwark.lock"
    res = runner.invoke(app, ["lock", str(root), "--verify", "-q"])
    assert res.exit_code == 0, res.output

    # Once a hornwork.lock exists, it wins.
    _lock(root)
    assert lf.default_lockfile(root) == root / "hornwork.lock"
