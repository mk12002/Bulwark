"""Regressions found by the live proof run (docs/PROOF.md) against real Hub models.

1. Every ``hf:`` scan silently scanned nothing: the Hugging Face cache stores snapshot
   files as symlinks into ``../../blobs/``, and the symlink-containment guard dropped
   them all. A known-malicious model reported only provenance advisories.
2. ``ykilcher/totally-harmless-model`` calls ``__builtin__.eval`` — the Python 2 name the
   unpickler maps to ``builtins.eval`` — which the M1 rule did not match.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from hornwork_core.limits import walk_files
from hornwork_core.signals import SignalBundle

from bartizan.rules import RuleEngine, load_rules
from bartizan.scanners.model import ModelScanner

ENGINE = RuleEngine(load_rules())


def _symlinks_supported(tmp: Path) -> bool:
    try:
        (tmp / "probe-target").write_text("x")
        (tmp / "probe-link").symlink_to(tmp / "probe-target")
        return True
    except (OSError, NotImplementedError):
        return False


def _hf_cache_layout(tmp: Path, payload: bytes) -> Path:
    """models--org--name/{blobs/<sha>, snapshots/<rev>/pytorch_model.bin -> ../../blobs/<sha>}."""
    repo = tmp / "models--org--name"
    (repo / "blobs").mkdir(parents=True)
    snap = repo / "snapshots" / "abc123"
    snap.mkdir(parents=True)
    (repo / "blobs" / "deadbeef").write_bytes(payload)
    (snap / "pytorch_model.bin").symlink_to(Path("..") / ".." / "blobs" / "deadbeef")
    return snap


def test_hf_snapshot_symlinks_are_followed_within_the_repo_cache(tmp_path: Path) -> None:
    if not _symlinks_supported(tmp_path):
        pytest.skip("symlinks unavailable on this filesystem")
    snap = _hf_cache_layout(tmp_path, b"x")
    assert walk_files(snap) == []  # the old behaviour: everything dropped
    found = walk_files(snap, contain_within=snap.parent.parent)
    assert [p.name for p in found] == ["pytorch_model.bin"]


def test_widened_containment_still_rejects_links_out_of_the_repo(tmp_path: Path) -> None:
    if not _symlinks_supported(tmp_path):
        pytest.skip("symlinks unavailable on this filesystem")
    snap = _hf_cache_layout(tmp_path, b"x")
    outside = tmp_path / "secret.txt"
    outside.write_text("BARTIZAN_SENTINEL")
    (snap / "escape.txt").symlink_to(outside)
    names = {p.name for p in walk_files(snap, contain_within=snap.parent.parent)}
    assert "escape.txt" not in names


# Protocol-0 pickle: GLOBAL __builtin__ eval, then call it on an inert expression.
# Never loaded by the test — only disassembled by the scanner.
_PY2_ALIAS_PICKLE = b"c__builtin__\neval\n(S'1+1'\ntR."


def test_python2_builtin_alias_is_m1_critical(tmp_path: Path) -> None:
    f = tmp_path / "model.pkl"
    f.write_bytes(_PY2_ALIAS_PICKLE)
    result = ModelScanner(ENGINE).scan(str(f))
    assert "M1-pickle-shell-exec" in {x.id for x in result.findings}


@pytest.mark.parametrize(
    "callable_name",
    [
        "__builtin__.eval", "__builtins__.exec", "builtins.getattr", "os.popen",
        "os.execv", "posix.spawnlp", "nt.startfile", "importlib.import_module",
    ],
)
def test_m1_covers_exec_aliases(callable_name: str) -> None:
    bundle = SignalBundle(target="model")
    bundle.add("pickle.imports", callable_name, path="m.pkl")
    assert any(f.id == "M1-pickle-shell-exec" for f in ENGINE.evaluate(bundle))


def test_webbrowser_is_network_egress() -> None:
    bundle = SignalBundle(target="model")
    bundle.add("pickle.imports", "webbrowser.open", path="m.pkl")
    assert any(f.id == "M1-pickle-network" for f in ENGINE.evaluate(bundle))


def test_benign_torch_imports_are_not_m1() -> None:
    bundle = SignalBundle(target="model")
    benign = ("torch._utils._rebuild_tensor_v2", "collections.OrderedDict", "torch.FloatStorage")
    for name in benign:
        bundle.add("pickle.imports", name, path="m.pkl")
    assert not [f for f in ENGINE.evaluate(bundle) if f.category == "M1"]

