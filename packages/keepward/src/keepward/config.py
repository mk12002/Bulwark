"""Keepward runtime settings (env prefix ``KEEPWARD_``, optional ``keepward.toml``)."""

from __future__ import annotations

from pathlib import Path

from hornwork_core.config import AIConfig, HornworkSettings, load_settings_for
from hornwork_core.severity import Severity
from pydantic import Field
from pydantic_settings import SettingsConfigDict

__all__ = ["AIConfig", "KeepwardSettings", "load_settings"]


class KeepwardSettings(HornworkSettings):
    """Top-level Keepward settings."""

    model_config = SettingsConfigDict(
        env_prefix="KEEPWARD_",
        env_nested_delimiter="__",
        extra="ignore",
        toml_file="keepward.toml",
    )

    fail_on: Severity = Severity.HIGH
    output_format: str = "terminal"
    profile: str = "balanced"
    ai: AIConfig = Field(default_factory=AIConfig)


def load_settings(config_path: Path | None = None) -> KeepwardSettings:
    """Load Keepward settings from the environment, over an optional ``keepward.toml``."""
    settings: KeepwardSettings = load_settings_for(KeepwardSettings, config_path)
    return settings
