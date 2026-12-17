"""Network column projections retain the evidence and its host attribution."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nullbound_evidence import (
    AssetKind, AssetReference, DnsxJsonlParser, EvidencePipeline, EvidenceStore,
    FfufJsonParser, GauJsonlParser, HttpxJsonlParser, NmapXmlParser, ParsedRecord, TlsxJsonlParser,
)


class AssetNetworkTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.store = EvidenceStore(self.root)
        self.pipeline = EvidencePipeline(self.store)

    def ingest(self, parser, data, run_id):
        path = self.root / f"{run_id}.artifact"
        path.write_text(data if isinstance(data, str) else json.dumps(data) + "\n", encoding="utf-8")
        self.pipeline.ingest_artifact(parser, path, run_id=run_id)

    def summaries(self):
        assets = self.store.list_assets(include_denied=True)
        summaries = self.store.list_asset_network_summaries(assets)
        return {asset.normalized_key: summaries.get(asset.id) for asset in assets}

    def test_existing_dns_and_http_observations_fill_domain_url_and_ip(self):
        self.ingest(GauJsonlParser(), {"url": "https://web.example.com/old"}, "GAU")
        self.ingest(DnsxJsonlParser(), {
            "host": "web.example.com", "a": ["192.0.2.10", "192.0.2.2", "192.0.2.10"],
            "aaaa": ["2001:db8::1"],
        }, "DNS")
        self.ingest(HttpxJsonlParser(), {
            "url": "https://web.example.com/old", "status_code": 200, "port": "443",
            "host_ip": "192.0.2.2",
        }, "HTTP")
        self.ingest(GauJsonlParser(), {"url": "https://web.example.com/another"}, "MORE-PATHS")
        # Reopening an existing project reads evidence, not first-observation metadata.
        self.store = EvidenceStore(self.root)
        result = self.summaries()
        for value in ("web.example.com", "https://web.example.com/old"):
            self.assertEqual(result[value].addresses, ("192.0.2.2", "192.0.2.10", "2001:db8::1"))
            self.assertEqual(result[value].ports, ("443/tcp",))
            self.assertEqual(set(result[value].sources), {"dnsx", "httpx"})
            self.assertEqual(set(result[value].run_ids), {"DNS", "HTTP"})
        self.assertEqual(result["192.0.2.2"].addresses, ("192.0.2.2",))
        self.assertEqual(result["192.0.2.2"].ports, ())
        self.assertIs(result["https://web.example.com/old"], result["https://web.example.com/another"])
        with self.store.database.read() as connection:
            row = connection.execute("SELECT metadata_json FROM assets WHERE normalized_key = ?", ("https://web.example.com/old",)).fetchone()
        self.assertNotIn("port", json.loads(row[0]))

    def test_nmap_ports_reach_only_the_scanned_hostname_not_ptr_or_shared_ip_domains(self):
        self.pipeline.ingest(tuple(ParsedRecord(
            AssetKind.DOMAIN, name, "dnsx", run_id="DNS",
            related=(AssetReference(AssetKind.IPV4, "192.0.2.9", "resolves_to"),),
        ) for name in ("scanned.example.com", "other.example.com", "ptr.example.com")))
        self.pipeline.ingest(tuple(ParsedRecord(AssetKind.URL, f"https://{name}/", "gau") for name in (
            "scanned.example.com", "other.example.com",
        )))
        self.ingest(NmapXmlParser(), """<nmaprun><host><status state="up"/>
            <address addr="192.0.2.9" addrtype="ipv4"/>
            <hostnames><hostname name="scanned.example.com" type="user"/>
            <hostname name="ptr.example.com" type="PTR"/></hostnames><ports>
            <port protocol="tcp" portid="443"><state state="open"/></port>
            <port protocol="udp" portid="53"><state state="open"/></port>
            <port protocol="tcp" portid="53"><state state="open"/></port>
            <port protocol="tcp" portid="22"><state state="closed"/></port>
            <port protocol="udp" portid="161"><state state="open|filtered"/></port>
            </ports></host></nmaprun>""", "NMAP")
        result = self.summaries()
        for value in ("192.0.2.9", "scanned.example.com", "https://scanned.example.com/"):
            self.assertEqual(result[value].ports, ("53/tcp", "53/udp", "443/tcp"))
            self.assertIn("nmap", result[value].sources)
            self.assertIn("NMAP", result[value].run_ids)
        for value in ("other.example.com", "ptr.example.com", "https://other.example.com/"):
            self.assertEqual(result[value].addresses, ("192.0.2.9",))
            self.assertEqual(result[value].ports, ())
            self.assertNotIn("NMAP", result[value].run_ids)

        self.pipeline.ingest((ParsedRecord(
            AssetKind.DOMAIN, "scanned.example.com", "dnsx", run_id="ANOTHER-IP",
            related=(AssetReference(AssetKind.IPV4, "192.0.2.10", "resolves_to"),),
        ),))
        result = self.summaries()
        self.assertEqual(result["scanned.example.com"].addresses, ("192.0.2.9", "192.0.2.10"))
        self.assertEqual(result["tcp://192.0.2.9:443"].addresses, ("192.0.2.9",))

    def test_old_ip_only_nmap_and_ipv6_services_do_not_need_a_rescan(self):
        self.ingest(GauJsonlParser(), {"url": "https://[2001:0db8::1]:8443/"}, "IPV6-URL")
        self.ingest(NmapXmlParser(), """<nmaprun><host><status state="up"/>
            <address addr="2001:db8::1" addrtype="ipv6"/>
            <hostnames><hostname name="reverse.example.com" type="PTR"/></hostnames>
            <ports><port protocol="tcp" portid="8443"><state state="open"/></port></ports>
            </host></nmaprun>""", "OLD-NMAP")
        # Related/derived service metadata may have been stored before the real observation.
        service = next(asset for asset in self.store.list_assets() if asset.kind is AssetKind.SERVICE)
        with self.store.database.transaction() as connection:
            connection.execute("UPDATE assets SET metadata_json = '{}' WHERE id = ?", (service.id,))
        result = self.summaries()
        self.assertEqual(result["2001:db8::1"].ports, ("8443/tcp",))
        self.assertEqual(result[service.normalized_key].addresses, ("2001:db8::1",))
        self.assertEqual(result[service.normalized_key].ports, ("8443/tcp",))
        self.assertEqual(result["https://[2001:0db8::1]:8443/"].addresses, ("2001:db8::1",))
        self.assertEqual(result["https://[2001:0db8::1]:8443/"].ports, ("8443/tcp",))
        self.assertIsNone(result["reverse.example.com"])

    def test_failed_or_archived_http_and_tls_targets_are_not_confirmed_ports(self):
        self.ingest(GauJsonlParser(), {"url": "https://archive.example.com:8443/"}, "GAU")
        self.ingest(HttpxJsonlParser(), {
            "url": "https://down.example.com:8443/", "status_code": 0, "port": "8443", "failed": True,
            "host": "192.0.2.3",
        }, "HTTP-FAILED")
        self.ingest(TlsxJsonlParser(), {"host": "tls.example.com", "port": "443", "probe_status": False}, "TLS-FAILED")
        result = self.summaries()
        self.assertIsNone(result["https://archive.example.com:8443/"])
        self.assertEqual(result["https://down.example.com:8443/"].addresses, ("192.0.2.3",))
        self.assertEqual(result["https://down.example.com:8443/"].ports, ())
        for value in ("tls.example.com", "tls://tls.example.com:443"):
            self.assertTrue(result[value] is None or not result[value].ports)
        self.ingest(TlsxJsonlParser(), {"host": "tls.example.com", "port": "443", "tls_version": "tls13"}, "TLS-OK")
        result = self.summaries()
        for value in ("tls.example.com", "tls://tls.example.com:443"):
            self.assertEqual(result[value].ports, ("443/tcp",))
            self.assertEqual(result[value].run_ids, ("TLS-OK",))

    def test_ffuf_response_confirms_only_the_exact_host_port(self):
        self.pipeline.ingest((ParsedRecord(
            AssetKind.URL, "https://other.example.com/", "gau",
            related=(AssetReference(AssetKind.IPV4, "192.0.2.8", "resolves_to"),),
        ),))
        self.ingest(FfufJsonParser(), {"results": [
            {"url": "http://web.example.com:8080/admin", "status": 403},
            {"url": "https://no-response.example.com/", "status": 0},
        ]}, "FFUF")
        result = self.summaries()
        for value in ("http://web.example.com:8080/admin", "web.example.com"):
            self.assertEqual(result[value].ports, ("8080/tcp",))
            self.assertEqual(result[value].sources, ("ffuf",))
        self.assertIsNone(result["https://no-response.example.com/"])
        self.assertEqual(result["https://other.example.com/"].ports, ())

    def test_summary_reads_are_fixed_in_number_and_do_not_mutate_evidence(self):
        self.pipeline.ingest(tuple(ParsedRecord(
            AssetKind.DOMAIN, f"host{index}.example.com", "dnsx",
            related=(AssetReference(AssetKind.IPV4, "192.0.2.1", "resolves_to"),),
        ) for index in range(250)))
        assets = self.store.list_assets(include_denied=True)
        statements = []
        connect = self.store.database._connect

        def traced_connection():
            connection = connect()
            connection.set_trace_callback(statements.append)
            return connection

        token = self.store.change_token()
        with patch.object(self.store.database, "_connect", side_effect=traced_connection):
            summary = self.store.list_asset_network_summaries(assets)
            relations = self.store.list_asset_relation_summaries()
        self.assertEqual(len(summary), len(assets))
        self.assertEqual(sum(statement.lstrip().startswith("SELECT") for statement in statements), 3)
        address = next(asset for asset in assets if asset.kind is AssetKind.IPV4)
        self.assertEqual(relations[address.id].count, 250)
        self.assertEqual(token, self.store.change_token())

    def test_relation_fields_are_bidirectional_distinct_and_exclude_self_links(self):
        self.pipeline.ingest((ParsedRecord(
            AssetKind.DOMAIN, "example.com", "fixture", related=(
                AssetReference(AssetKind.IPV4, "192.0.2.1", "resolves_to"),
                AssetReference(AssetKind.IPV6, "2001:db8::1", "resolves_to"),
                AssetReference(AssetKind.URL, "https://example.com/", "links_to"),
                AssetReference(AssetKind.TECHNOLOGY, "nginx", "uses_technology"),
            ),
        ),))
        assets = {asset.normalized_key: asset for asset in self.store.list_assets()}
        host, ip = assets["example.com"], assets["192.0.2.1"]
        self.store.put_relationship("asset", host.id, "asset", host.id, "self")
        self.store.put_relationship("asset", host.id, "asset", ip.id, "another_relation")
        self.store.put_relationship("asset", ip.id, "asset", host.id, "reverse")
        self.store.put_relationship("finding", "not-an-asset", "asset", host.id, "finding")
        self.store.put_relationship("asset", host.id, "asset", "missing-asset", "orphan")
        result = self.store.list_asset_relation_summaries()
        self.assertEqual(result[host.id].count, 4)
        self.assertEqual(result[host.id].ips, ("192.0.2.1", "2001:db8::1"))
        self.assertEqual(result[host.id].urls, ("https://example.com/",))
        self.assertEqual(result[host.id].hosts, ())
        self.assertEqual(result[ip.id].count, 1)
        self.assertEqual(result[ip.id].hosts, ("example.com",))
        self.assertEqual(result[ip.id].ips, ())


if __name__ == "__main__":
    unittest.main()
