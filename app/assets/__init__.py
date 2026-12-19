"""Static application assets."""

from pathlib import Path

FAVICON_SVG = Path(__file__).with_name("favicon.svg").read_text(encoding="utf-8")
