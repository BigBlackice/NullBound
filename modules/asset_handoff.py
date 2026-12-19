"""Typed targets and per-URL requests for reviewed asset handoffs."""

from dataclasses import replace
from typing import Mapping
from urllib.parse import urlsplit

from execution import RunRequest
from scope import ScopeValidationError, Target, TargetKind


def asset_module_target(record: Mapping[str, str], adapter: str) -> Target:
    kind = record["target_kind"]
    if kind not in {"domain", "host", "ipv4", "ipv6", "cidr", "url"}:
        raise ScopeValidationError("asset is not a network target")
    target = Target.parse(record["normalized"]) if kind == "host" else Target(TargetKind(kind), record["normalized"])
    if adapter == "nmap":
        if target.kind is TargetKind.URL:
            target = Target.parse(urlsplit(target.normalized).hostname or "")
    elif adapter == "ffuf":
        if target.kind is not TargetKind.URL:
            raise ScopeValidationError("FFUF requires an HTTP/S URL asset")
    elif adapter == "nuclei":
        if kind not in {"domain", "host", "ipv4", "ipv6"}:
            raise ScopeValidationError("Nuclei requires a domain, host, or IP asset")
    elif adapter == "gau":
        if kind not in {"domain", "host"}:
            raise ScopeValidationError("gau requires a domain or host asset")
    else:
        raise ValueError("unsupported asset handoff module")
    host = urlsplit(target.normalized).hostname or "" if target.kind is TargetKind.URL else target.normalized
    if "*" in host:
        raise ScopeValidationError("wildcard assets must be resolved to a concrete target")
    return target


def asset_module_targets(records: tuple[Mapping[str, str], ...], adapter: str) -> tuple[Target, ...]:
    """Validate the entire selection before returning any deduplicated targets."""
    if not records:
        raise ScopeValidationError("select at least one asset")
    targets = {}
    for record in records:
        target = asset_module_target(record, adapter)
        targets.setdefault(target.normalized, target)
    return tuple(targets.values())


def ffuf_batch_requests(request: RunRequest) -> tuple[RunRequest, ...]:
    """Keep the reviewed settings and provenance, with exactly one URL per run."""
    if request.module.adapter != "ffuf" or not request.context.selection.targets:
        raise ValueError("an FFUF batch requires URL targets")
    targets = {}
    for target in request.context.selection.targets:
        if target.kind is not TargetKind.URL:
            raise ScopeValidationError("every FFUF batch target must be an HTTP/S URL")
        targets.setdefault(target.normalized, target)
    return tuple(replace(
        request, context=replace(request.context, selection=replace(
            request.context.selection, targets=(target,),
        )),
    ) for target in targets.values())
