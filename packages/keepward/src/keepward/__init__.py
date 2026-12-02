"""Keepward — least-privilege auditor for AI agents (part of the Bulwark suite)."""

from __future__ import annotations

__version__ = "0.3.0"

# Register Keepward's A* categories into the shared bulwark_core registry.
from keepward import taxonomy as _taxonomy  # noqa: F401

__all__ = ["__version__"]
