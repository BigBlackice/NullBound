"""Consistent display names without changing stored evidence identities."""

from functools import lru_cache

from tldextract import TLDExtract

from .models import AssetKind


_SUFFIXES = TLDExtract(cache_dir=None, suffix_list_urls=(), include_psl_private_domains=False)


@lru_cache(maxsize=16384)
def asset_kind_label(kind: AssetKind | str, value: str) -> str:
    if kind not in {AssetKind.DOMAIN, AssetKind.HOST}:
        return str(kind).upper()
    name = value.strip().rstrip(".").removeprefix("*.")
    parts = _SUFFIXES(name)
    return "DOMAIN" if parts.domain and parts.suffix and not parts.subdomain else "HOST"
