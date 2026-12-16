"""Read-only network summaries from recorded relationships and probe results."""

from collections import defaultdict
from ipaddress import ip_address
import json
from typing import Iterable
from urllib.parse import urlsplit

from .models import AssetKind, AssetNetworkSummary, AssetRecord


def _address(value: str) -> str | None:
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _port(value: object) -> int | None:
    text = str(value or "")
    if text.isascii() and text.isdigit() and len(text) <= 5 and 1 <= int(text) <= 65535:
        return int(text)
    return None


def _same_host(first: str, second: str) -> bool:
    return (_address(first) or first.rstrip(".").casefold()) == (_address(second) or second.rstrip(".").casefold())


def _service(value: str) -> tuple[str, int, str] | None:
    protocol, separator, endpoint = value.partition("://")
    host, _, number = endpoint.rpartition(":")
    port = _port(number)
    if separator and host and port and protocol in {"tcp", "udp", "tls"}:
        return host.strip("[]"), port, "tcp" if protocol == "tls" else protocol
    return None


def summarize_network(
    assets: tuple[AssetRecord, ...],
    relationships: Iterable[tuple[str, str, str, str | None, str | None]],
    observations: Iterable[tuple[str, str, str | None, str]],
) -> dict[str, AssetNetworkSummary]:
    by_id = {asset.id: asset for asset in assets}
    addresses = defaultdict(set)
    ports = defaultdict(set)
    address_proofs = defaultdict(set)
    port_proofs = defaultdict(set)
    tls_proofs = defaultdict(set)
    services = {}
    for asset in assets:
        if asset.kind in {AssetKind.IPV4, AssetKind.IPV6, AssetKind.HOST}:
            address = _address(asset.normalized_key)
        elif asset.kind is AssetKind.SERVICE:
            endpoint = _service(asset.normalized_key)
            if endpoint:
                services[asset.id] = endpoint
            address = _address(endpoint[0]) if endpoint else None
        else:
            address = None
        if address:
            addresses[asset.id].add(address)

    for asset_id, source, run_id, metadata_json in observations:
        asset = by_id.get(asset_id)
        if asset is None:
            continue
        metadata = json.loads(metadata_json)
        port = None
        protocol = "tcp"
        if source == "nmap" and asset.kind is AssetKind.SERVICE:
            endpoint = services.get(asset_id)
            if endpoint:
                _, port, protocol = endpoint
        elif source in {"httpx", "ffuf"} and asset.kind is AssetKind.URL:
            status = _port(metadata.get("status_code", metadata.get("status"))) or 0
            if not 100 <= status <= 599 or str(metadata.get("failed", False)).lower() == "true":
                continue
            parsed = urlsplit(asset.normalized_key)
            port = _port(metadata.get("port")) or parsed.port or (443 if parsed.scheme == "https" else 80)
        elif source == "tlsx":
            if str(metadata.get("probe_status", "")).lower() == "false":
                continue
            if not (metadata.get("probe_status") is True or metadata.get("tls_version") or metadata.get("cipher")):
                continue
            port = _port(metadata.get("port"))
            if port:
                tls_proofs[(asset_id, port)].add((source, run_id))
        if port:
            ports[asset_id].add((port, protocol))
            port_proofs[asset_id].add((source, run_id))

    hosted = []
    on_host = []
    exposed = []
    for source_id, target_id, relation, source, run_id in relationships:
        origin, target = by_id.get(source_id), by_id.get(target_id)
        if origin is None or target is None:
            continue
        if relation == "resolves_to" and target.kind in {AssetKind.IPV4, AssetKind.IPV6}:
            address = _address(target.normalized_key)
            if address:
                addresses[source_id].add(address)
                if source:
                    address_proofs[source_id].add((source, run_id))
        elif relation == "hosted_by" and origin.kind is AssetKind.URL:
            host = urlsplit(origin.normalized_key).hostname or ""
            if _same_host(host, target.normalized_key):
                hosted.append((source_id, target_id))
        elif relation == "runs_on" and origin.kind is AssetKind.SERVICE:
            on_host.append((source_id, target_id))
        elif relation == "exposes_service" and target.kind is AssetKind.SERVICE:
            exposed.append((source_id, target_id))

    def inherit(values, proofs, origin, target):
        if observed := values.get(origin):
            values[target].update(observed)
            proofs[target].update(proofs.get(origin, ()))

    for url_id, host_id in hosted:
        inherit(addresses, address_proofs, url_id, host_id)
        inherit(ports, port_proofs, url_id, host_id)
    for service_id, host_id in on_host:
        inherit(ports, port_proofs, service_id, host_id)
    for host_id, service_id in exposed:
        endpoint = services.get(service_id)
        if endpoint:
            host, port, protocol = endpoint
            if _same_host(host, by_id[host_id].normalized_key):
                if proof := tls_proofs.get((host_id, port)):
                    ports[service_id].add((port, protocol))
                    port_proofs[service_id].update(proof)
    # DNS resolution shares addresses, never all ports found on a shared IP.
    for url_id, host_id in hosted:
        # URL facts were pooled into their exact host above; share instead of copying per path.
        for values, proofs in ((addresses, address_proofs), (ports, port_proofs)):
            if values.get(host_id):
                values[url_id] = values[host_id]
                proofs[url_id] = proofs[host_id]
    for service_id, host_id in on_host:
        endpoint = services.get(service_id)
        if not endpoint or _address(endpoint[0]) is None:
            inherit(addresses, address_proofs, host_id, service_id)
    for host_id, service_id in exposed:
        endpoint = services.get(service_id)
        if not endpoint or _address(endpoint[0]) is None:
            inherit(addresses, address_proofs, host_id, service_id)

    summaries = {}
    shared = {}
    for asset_id in addresses.keys() | ports.keys():
        key = tuple(id(values.get(asset_id)) for values in (addresses, ports, address_proofs, port_proofs))
        if key in shared:
            summaries[asset_id] = shared[key]
            continue
        proofs = address_proofs.get(asset_id, set()) | port_proofs.get(asset_id, set())
        summaries[asset_id] = AssetNetworkSummary(
            addresses=tuple(sorted(addresses.get(asset_id, ()), key=lambda value: (ip_address(value).version, int(ip_address(value))))),
            ports=tuple(f"{port}/{protocol}" for port, protocol in sorted(ports.get(asset_id, ()))),
            sources=tuple(sorted({source for source, _ in proofs})),
            run_ids=tuple(sorted({run_id for _, run_id in proofs if run_id})),
        )
        shared[key] = summaries[asset_id]
    return summaries
