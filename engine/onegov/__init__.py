"""1GOV Layer 5 Core Engine (0-token deterministic governance primitives)."""

from __future__ import annotations

from pathlib import Path

VERSION = "2.2.0"
PLUGIN_ROOT = Path(__file__).resolve().parents[2]

__all__ = ["VERSION", "PLUGIN_ROOT"]
