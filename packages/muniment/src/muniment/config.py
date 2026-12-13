"""Muniment runtime settings (env prefix ``MUNIMENT_``, optional ``muniment.toml``)."""

from __future__ import annotations

from pathlib import Path

from hornwork_core.config import AIConfig, HornworkSettings, load_settings_for
from hornwork_core.severity import Severity
from pydantic import Field
from pydantic_settings import SettingsConfigDict

__all__ = ["AIConfig", "MunimentSettings", "load_settings"]


class MunimentSettings(HornworkSettings):
    """Top-level Muniment settings."""

    model_config = SettingsConfigDict(
        env_prefix="MUNIMENT_",
        env_nested_delimiter="__",
        extra="ignore",
        toml_file="muniment.toml",
    )

    fail_on: Severity = Severity.HIGH
    output_format: str = "terminal"
    ai: AIConfig = Field(default_factory=AIConfig)


def load_settings(config_path: Path | None = None) -> MunimentSettings:
    """Load Muniment settings from the environment, over an optional ``muniment.toml``."""
    settings: MunimentSettings = load_settings_for(MunimentSettings, config_path)
    return settings
