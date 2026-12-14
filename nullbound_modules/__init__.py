"""Fixed, task-oriented multi-step modules."""

from recon_modules import ModuleCatalog, ScanProfile

from .web_discovery import (
    HTTPX_DISCOVERY_PROFILE,
    WEB_DISCOVERY_PROFILES,
    WEB_DISCOVERY_ID,
    DiscoveryProfile,
    WebDiscoveryModule,
    WebDiscoveryResult,
)
from .web_enumeration import (
    WEB_ENUMERATION_CHAINS,
    WEB_ENUMERATION_ID,
    EnumerationChain,
    EnumerationStage,
    WebEnumerationModule,
    WebEnumerationResult,
    WebEnumerationSummary,
)


def builtin_stage_profiles() -> list[tuple[str, ScanProfile]]:
    stages = [("04", HTTPX_DISCOVERY_PROFILE)]
    stages.extend((stage.module_id, stage.profile) for chain in WEB_ENUMERATION_CHAINS for stage in chain.stages)
    return stages


def register_stage_profiles(catalog: ModuleCatalog) -> None:
    """Expose fixed stage templates for editing without replacing operator changes."""
    for module_id, profile in builtin_stage_profiles():
        try:
            module = catalog.get(module_id)
        except KeyError:
            continue
        if profile.name not in module.profile_names:
            catalog.replace_module(module_id, profiles=(*module.profiles, profile))


__all__ = [
    "WEB_DISCOVERY_ID", "WEB_DISCOVERY_PROFILES", "WEB_ENUMERATION_CHAINS", "WEB_ENUMERATION_ID",
    "DiscoveryProfile", "EnumerationChain", "EnumerationStage", "WebDiscoveryModule", "WebDiscoveryResult",
    "WebEnumerationModule", "WebEnumerationResult", "WebEnumerationSummary",
    "builtin_stage_profiles", "register_stage_profiles",
]
