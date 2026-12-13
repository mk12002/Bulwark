"""Configuration: pydantic-settings models for AI provider, thresholds, output.

Loads from environment (prefix ``BARTIZAN_``) and an optional ``bartizan.toml``.
Environment wins over the file; see :mod:`hornwork_core.config` for why. The AI layer
is off by default and never required.
"""

from __future__ import annotations

from pathlib import Path

from hornwork_core.config import AIConfig, HornworkSettings, load_settings_for
from hornwork_core.severity import Severity
from pydantic import Field
from pydantic_settings import SettingsConfigDict

__all__ = ["AIConfig", "BartizanSettings", "load_settings"]


class BartizanSettings(HornworkSettings):
    """Top-level runtime settings."""

    model_config = SettingsConfigDict(
        env_prefix="BARTIZAN_",
        env_nested_delimiter="__",
        extra="ignore",
        toml_file="bartizan.toml",
    )

    fail_on: Severity = Severity.HIGH
    output_format: str = "terminal"
    # Fickling-style allowlist: flag pickle imports outside the ML module allowlist.
    strict_allowlist: bool = False
    ai: AIConfig = Field(default_factory=AIConfig)
    # Waivers: findings whose id or location.path match a glob are suppressed.
    suppress_rules: list[str] = Field(default_factory=list)
    suppress_paths: list[str] = Field(default_factory=list)


def load_settings(config_path: Path | None = None) -> BartizanSettings:
    """Load settings from the environment, layered over an optional ``bartizan.toml``.

    Precedence: environment variables win over the TOML file (env is the trusted
    source, and API keys must come from env only).
    """
    settings: BartizanSettings = load_settings_for(BartizanSettings, config_path)
    return settings
