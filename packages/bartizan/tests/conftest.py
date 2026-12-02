"""Shared pytest fixtures and paths."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "fixtures"
MODEL_FIXTURES = FIXTURES / "model"


def _load_model_builder():
    spec = importlib.util.spec_from_file_location(
        "bartizan_fixture_builder", MODEL_FIXTURES / "build_fixtures.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session", autouse=True)
def _ensure_model_fixtures() -> None:
    """Regenerate model fixtures so a fresh checkout has them available."""
    builder = _load_model_builder()
    builder.build_all()


@pytest.fixture
def model_fixtures() -> Path:
    return MODEL_FIXTURES


CONTEXT_FIXTURES = FIXTURES / "context"


def _load_context_builder():
    spec = importlib.util.spec_from_file_location(
        "bartizan_context_fixture_builder", CONTEXT_FIXTURES / "build_fixtures.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def context_fixtures(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Build the agent-context fixtures into a temp dir (never into the repo).

    They are built rather than committed because a poisoned AGENTS.md / SKILL.md in
    the checkout would be read by coding agents working on this repository.
    """
    return _load_context_builder().build_all(tmp_path_factory.mktemp("context"))


@pytest.fixture(autouse=True)
def _no_forced_color(monkeypatch: pytest.MonkeyPatch) -> None:
    """CLI assertions match plain text; a CI that sets FORCE_COLOR must not break them."""
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
