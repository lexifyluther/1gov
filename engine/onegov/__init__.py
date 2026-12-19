from __future__ import annotations

from pathlib import Path

VERSION = "2.4.2"
PLUGIN_ROOT = Path(__file__).resolve().parents[2]

__all__ = ["VERSION", "PLUGIN_ROOT"]
