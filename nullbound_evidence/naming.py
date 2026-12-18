"""Consistent display names without changing stored evidence identities."""

from functools import lru_cache
import re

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


@lru_cache(maxsize=16384)
def natural_sort_key(value: str) -> tuple:
    return tuple(
        (len(part.lstrip("0")), part.lstrip("0")) if index % 2 else part
        for index, part in enumerate(re.split(r"([0-9]+)", value.casefold()))
    )


def natural_compare(first: str, second: str) -> int:
    left, right = natural_sort_key(first), natural_sort_key(second)
    return (left > right) - (left < right)
