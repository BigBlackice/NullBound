"""Tool definitions and the bundled module catalog."""

from pathlib import Path

from .catalog import DEFAULT_ICON, ModuleCatalog, ModuleConfigField, ModuleDefinition, ScanProfile


DEFAULT_CATALOG_PATH = Path(__file__).with_name("definitions.json")


def load_default_catalog() -> ModuleCatalog:
    """Load the catalog shipped with NullBound."""
    return ModuleCatalog.load(DEFAULT_CATALOG_PATH)


__all__ = [
    "DEFAULT_CATALOG_PATH", "DEFAULT_ICON", "ModuleCatalog", "ModuleConfigField",
    "ModuleDefinition", "ScanProfile", "load_default_catalog",
]
