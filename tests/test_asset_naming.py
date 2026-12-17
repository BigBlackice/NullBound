"""Domain/host terminology uses a local public-suffix snapshot."""

from tempfile import TemporaryDirectory
from pathlib import Path
import unittest
from unittest.mock import patch

from tldextract import TLDExtract

from nullbound_evidence import AssetKind, EvidencePipeline, EvidenceStore, ParsedRecord, asset_kind_label
from nullbound_evidence import naming
from nullbound_evidence.store import stable_id
from nullbound_scope import ScopeStatus, ScopeStore, Target


class AssetNamingTests(unittest.TestCase):
    def test_registered_domains_and_subdomain_hosts_use_public_suffixes(self):
        cases = {
            "example.com": "DOMAIN", "api.example.com": "HOST", "one.two.example.com": "HOST",
            "example.co.uk": "DOMAIN", "api.example.co.uk": "HOST", "deep.api.example.co.uk": "HOST",
            "EXAMPLE.CO.UK.": "DOMAIN", "*.example.co.uk": "DOMAIN", "*.api.example.co.uk": "HOST",
            "www.ck": "DOMAIN", "api.www.ck": "HOST", "github.io": "DOMAIN", "project.github.io": "HOST",
            "localhost": "HOST", "service.internal": "HOST", "co.uk": "HOST",
        }
        for value, expected in cases.items():
            for kind in (AssetKind.DOMAIN, AssetKind.HOST):
                with self.subTest(value=value, kind=kind):
                    self.assertEqual(asset_kind_label(kind, value), expected)
        for kind, value in ((AssetKind.URL, "https://api.example.com/"), (AssetKind.IPV4, "192.0.2.1"),
                            (AssetKind.IPV6, "2001:db8::1"), (AssetKind.SERVICE, "tcp://192.0.2.1:443")):
            self.assertEqual(asset_kind_label(kind, value), kind.value.upper())

    def test_first_lookup_is_offline_and_does_not_create_a_disk_cache(self):
        extractor = TLDExtract(cache_dir=None, suffix_list_urls=(), include_psl_private_domains=False)
        asset_kind_label.cache_clear()
        with patch.object(naming, "_SUFFIXES", extractor), patch(
            "requests.sessions.Session.request", side_effect=AssertionError("unexpected suffix-list request"),
        ):
            self.assertEqual(asset_kind_label(AssetKind.DOMAIN, "example.co.uk"), "DOMAIN")
            self.assertEqual(asset_kind_label(AssetKind.DOMAIN, "api.example.co.uk"), "HOST")
        asset_kind_label.cache_clear()

    def test_evidence_roots_and_search_labels_keep_existing_asset_identities(self):
        with TemporaryDirectory() as root:
            store = EvidenceStore(Path(root))
            scope = ScopeStore(Path(root))
            scope.add_rules((Target.parse("*.example.co.uk"), Target.parse("api.example.co.uk")), scope_status=ScopeStatus.ALLOWED)
            pipeline = EvidencePipeline(store)
            records = tuple(ParsedRecord(AssetKind.DOMAIN, value, "fixture") for value in (
                "example.co.uk", "api.example.co.uk", "deep.api.example.co.uk",
            ))
            pipeline.ingest(records, scope=scope.load())
            before = {asset.normalized_key: asset.id for asset in store.list_assets()}
            self.assertEqual([asset.normalized_key for asset in store.list_assets("domain")], ["example.co.uk"])
            self.assertEqual({asset.normalized_key for asset in store.list_assets("host")}, {"api.example.co.uk", "deep.api.example.co.uk"})
            self.assertIn(before["api.example.co.uk"], store.search_evidence_asset_ids("host"))
            anchors = {anchor.label: anchor for anchor in store.list_evidence_anchors()}
            self.assertEqual(anchors["example.co.uk"].kind, "DOMAIN")
            self.assertEqual(anchors["api.example.co.uk"].kind, "HOST")
            self.assertEqual(anchors["example.co.uk"].id, stable_id("EA", "domain:example.co.uk"))
            self.assertEqual(anchors["api.example.co.uk"].id, stable_id("EA", "domain:api.example.co.uk"))
            pipeline.ingest(records, scope=scope.load())
            self.assertEqual({asset.normalized_key: asset.id for asset in store.list_assets()}, before)
