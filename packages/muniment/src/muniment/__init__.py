"""Muniment — AI-BOM generator for AI systems (part of the Bulwark suite)."""

from __future__ import annotations

__version__ = "0.3.0"

# Register Muniment's B* categories into the shared bulwark_core registry.
from muniment import taxonomy as _taxonomy  # noqa: F401

__all__ = ["__version__"]
