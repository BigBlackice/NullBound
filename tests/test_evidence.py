"""Tests for the project-local evidence index and enrichment pipeline."""

from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from nullbound_evidence import (
    AssetKind,
    AssetReference,
    DATABASE_SCHEMA_VERSION,
    DnsxJsonlParser,
    EvidencePipeline,
    EvidenceStore,
    FfufJsonParser,
    FindingSeverity,
    FindingState,
    GauJsonlParser,
    HttpxJsonlParser,
    JsonLinesEnvelopeParser,
    NmapXmlParser,
    NucleiJsonlParser,
    BrutepywebJsonlParser,
    SqlmapTextParser,
    ParsedFinding,
    ParsedRecord,
    ProjectRunIngestor,
    ScopeDisposition,
    SubfinderJsonlParser,
    TlsxJsonlParser,
    normalize_record,
)
from nullbound_execution import ArtifactRecord, ExecutionManager, RunStore
from nullbound_scope import (
    OwnershipConfidence,
    ScopeDocument,
    ScopeRule,
    ScopeStatus,
    Target,
    TargetKind,
)
from nullbound_projects import ProjectStore


class EvidenceFrameworkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.project_path = Path(self.temporary_directory.name) / "P-0001"
        self.project_path.mkdir()
        self.store = EvidenceStore(self.project_path)
        self.pipeline = EvidencePipeline(self.store)
        self.scope = ScopeDocument(rules=(
            ScopeRule(
                id="SC-0001", target=Target.parse("*.example.com"),
                scope_status=ScopeStatus.ALLOWED,
                ownership_confidence=OwnershipConfidence.CONFIRMED,
            ),
            ScopeRule(
                id="SC-0002", target=Target.parse("blocked.example.com"),
                scope_status=ScopeStatus.DENIED,
                ownership_confidence=OwnershipConfidence.CONFIRMED,
            ),
        ))

    def test_database_is_versioned_and_recovers_interrupted_batches(self) -> None:
        batch_id = self.store.begin_batch("test", "fixture")
        with self.store.database.read() as connection:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
        self.assertEqual(version, DATABASE_SCHEMA_VERSION)

        self.assertEqual(self.store.recover_incomplete(), 1)
        with self.store.database.read() as connection:
            row = connection.execute(
                "SELECT status, error FROM ingestion_batches WHERE id = ?", (batch_id,)
            ).fetchone()
        self.assertEqual(row["status"], "failed")
        self.assertIn("stopped", row["error"])

    def test_normalization_preserves_raw_url_and_records_transformations(self) -> None:
        normalized = normalize_record(ParsedRecord(
            AssetKind.URL, "HTTPS://Portal.Example.COM#frag", "fixture"
        ))

        self.assertEqual(normalized.raw_value, "HTTPS://Portal.Example.COM#frag")
        self.assertEqual(normalized.normalized_key, "https://portal.example.com/")
        self.assertIn("removed_fragment", normalized.transformations)
        self.assertGreaterEqual(normalized.normalization_version, 1)

    def test_pipeline_deduplicates_assets_and_preserves_observation_provenance(self) -> None:
        records = (
            ParsedRecord(
                AssetKind.DOMAIN, "Portal.Example.com.", "subfinder", run_id="RUN-001",
                artifact_path="runs/RUN-001/artifacts/subfinder.jsonl",
            ),
            ParsedRecord(
                AssetKind.DOMAIN, "portal.example.com", "dnsx", run_id="RUN-002",
                artifact_path="runs/RUN-002/artifacts/dnsx.jsonl",
            ),
        )

        result = self.pipeline.ingest(records, scope=self.scope, source="fixture")
        assets = self.store.list_assets()
        evidence = self.store.list_evidence(asset_id=assets[0].id)

        self.assertEqual(result.assets_created, 1)
        self.assertEqual(self.store.navigation_counts(), {
            "assets": 1, "findings": 0, "evidence": 2, "scope": 2,
        })
        self.assertEqual(result.assets_matched, 1)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0].scope, ScopeDisposition.ALLOWED)
        self.assertEqual({item.run_id for item in evidence}, {"RUN-001", "RUN-002"})
        self.assertEqual({item.raw_value for item in evidence}, {
            "Portal.Example.com.", "portal.example.com",
        })
        provenance = self.store.list_asset_provenance()
        sources, run_ids = provenance[assets[0].id]
        self.assertEqual(set(sources), {"dnsx", "subfinder"})
        self.assertEqual(set(run_ids), {"RUN-001", "RUN-002"})
        self.assertEqual(
            self.store.list_evidence_node_counts()[assets[0].id], (2, 0)
        )
        self.assertEqual(
            self.store.search_evidence_asset_ids("Portal.Example.com."),
            {assets[0].id},
        )

    def test_url_enrichment_correlates_a_host_without_guessing_a_root_domain(self) -> None:
        result = self.pipeline.ingest((ParsedRecord(
            AssetKind.URL, "https://api.example.com/v1", "gau",
        ),), scope=self.scope, source="gau")

        assets = self.store.list_assets()
        relations = self.store.list_relationships()

        self.assertEqual(result.relationships_created, 1)
        self.assertEqual({asset.kind for asset in assets}, {AssetKind.URL, AssetKind.DOMAIN})
        self.assertEqual(relations[0].relation, "hosted_by")
        related = self.store.list_related_assets(relations[0].source_id)
        self.assertEqual({item.id for item in related}, {relations[0].target_id})

    def test_denied_assets_are_retained_but_hidden_from_normal_queries(self) -> None:
        self.pipeline.ingest((ParsedRecord(
            AssetKind.DOMAIN, "blocked.example.com", "subfinder",
        ),), scope=self.scope, source="subfinder")

        self.assertEqual(self.store.list_assets(), ())
        review = self.store.list_scope_review_assets()
        self.assertEqual(len(review), 1)
        self.assertEqual(review[0].scope, ScopeDisposition.DENIED)

    def test_findings_are_deduplicated_and_correlated_to_assets(self) -> None:
        finding = ParsedFinding(
            title="Exposed admin console", severity=FindingSeverity.HIGH,
            source="manual", asset=AssetReference(AssetKind.DOMAIN, "admin.example.com"),
            location="https://admin.example.com/", confidence="high",
        )

        first = self.pipeline.ingest((), findings=(finding,), scope=self.scope, source="manual")
        second = self.pipeline.ingest((), findings=(finding,), scope=self.scope, source="manual")

        self.assertEqual(first.findings_created, 1)
        self.assertEqual(second.findings_created, 0)
        self.assertEqual(len(self.store.list_findings()), 1)
        self.assertEqual(self.store.list_relationships()[0].relation, "affects")
        finding = self.store.list_findings()[0]
        self.assertEqual(self.store.list_finding_scopes()[finding.id], "allowed")

    def test_operator_can_change_finding_lifecycle_without_losing_evidence(self) -> None:
        self.pipeline.ingest((), findings=(ParsedFinding(
            title="Review me", severity=FindingSeverity.MEDIUM, source="fixture",
            evidence="original proof",
        ),), scope=self.scope, source="fixture")
        finding = self.store.list_findings()[0]

        state = self.store.set_finding_state(finding.id, FindingState.FALSE_POSITIVE)
        updated = self.store.list_findings()[0]

        self.assertEqual(state, FindingState.FALSE_POSITIVE)
        self.assertEqual(updated.state, FindingState.FALSE_POSITIVE)
        self.assertEqual(updated.evidence, "original proof")
        with self.assertRaises(KeyError):
            self.store.set_finding_state("F-NOT-FOUND", FindingState.VALIDATED)

    def test_unchanged_scope_sync_skips_asset_reevaluation(self) -> None:
        self.store.sync_scope(self.scope)
        original = self.store._scope_for
        self.store._scope_for = lambda *_args: self.fail("scope was reevaluated")
        try:
            self.assertEqual(self.store.sync_scope(self.scope), len(self.scope.rules))
        finally:
            self.store._scope_for = original

    def test_regex_scope_rules_are_mirrored_and_applied_to_assets(self) -> None:
        scope = ScopeDocument(rules=(ScopeRule(
            id="SC-0001",
            target=Target(TargetKind.REGEX, r"api-[0-9]+\.example\.net"),
            scope_status=ScopeStatus.ALLOWED,
        ),))

        self.pipeline.ingest(
            (ParsedRecord(AssetKind.DOMAIN, "api-42.example.net", "fixture"),),
            scope=scope,
            source="fixture",
        )

        asset = self.store.list_assets()[0]
        self.assertEqual(asset.scope, ScopeDisposition.ALLOWED)
        self.assertEqual(asset.matched_rule_id, "SC-0001")
        self.assertEqual(self.store.list_scope_rules()[0]["target_kind"], "regex")

    def test_evidence_anchors_merge_domain_rules_and_keep_regex_explicit(self) -> None:
        scope = ScopeDocument(rules=(
            ScopeRule(
                id="SC-0001", target=Target.parse("example.com"),
                scope_status=ScopeStatus.ALLOWED,
            ),
            ScopeRule(
                id="SC-0002", target=Target.parse("*.example.com"),
                scope_status=ScopeStatus.ALLOWED,
            ),
            ScopeRule(
                id="SC-0003",
                target=Target(TargetKind.REGEX, r"api-[0-9]+\.example\.net"),
                scope_status=ScopeStatus.ALLOWED,
            ),
        ))
        self.pipeline.ingest((
            ParsedRecord(AssetKind.DOMAIN, "example.com", "fixture"),
            ParsedRecord(
                AssetKind.DOMAIN, "portal.example.com", "fixture",
                related=(AssetReference(
                    AssetKind.IPV4, "192.0.2.10", "resolves_to"
                ),),
            ),
            ParsedRecord(AssetKind.DOMAIN, "api-42.example.net", "fixture"),
        ), scope=scope, source="fixture")

        anchors = self.store.list_evidence_anchors()
        domain = next(anchor for anchor in anchors if anchor.label == "example.com")
        regex = next(anchor for anchor in anchors if anchor.kind == "REGEX")
        unmatched = next(anchor for anchor in anchors if anchor.kind == "UNMATCHED")

        self.assertEqual(domain.rule_ids, ("SC-0001", "SC-0002"))
        self.assertEqual((domain.asset_count, domain.hostname_count), (2, 2))
        self.assertEqual(regex.label, r"api-[0-9]+\.example\.net")
        self.assertEqual(regex.hostname_count, 1)
        self.assertEqual(unmatched.address_count, 1)

        hostnames, total = self.store.list_evidence_anchor_assets(
            domain.id, "hostnames", limit=50
        )
        self.assertEqual(total, 2)
        portal = next(item for item in hostnames if item.asset.display_name == "portal.example.com")
        self.assertEqual(portal.relationship_count, 1)
        links, link_total = self.store.list_evidence_asset_links(portal.asset.id)
        self.assertEqual(link_total, 1)
        self.assertEqual(links[0].asset.display_name, "192.0.2.10")
        self.assertEqual(links[0].relation, "resolves_to")

    def test_evidence_hierarchy_queries_enforce_rendering_limits(self) -> None:
        scope = ScopeDocument(rules=(ScopeRule(
            id="SC-0001", target=Target.parse("*.example.com"),
            scope_status=ScopeStatus.ALLOWED,
        ),))
        records = list(
            ParsedRecord(AssetKind.DOMAIN, f"host-{index}.example.com", "fixture")
            for index in range(60)
        )
        records[0] = ParsedRecord(
            AssetKind.DOMAIN,
            "host-0.example.com",
            "fixture",
            related=tuple(
                AssetReference(AssetKind.IPV4, f"192.0.2.{index}", "resolves_to")
                for index in range(1, 31)
            ),
        )
        self.pipeline.ingest(tuple(records), scope=scope, source="fixture")
        anchor = next(
            item for item in self.store.list_evidence_anchors()
            if item.label == "example.com"
        )

        first_page, total = self.store.list_evidence_anchor_assets(
            anchor.id, "hostnames", limit=10_000
        )
        second_page, _ = self.store.list_evidence_anchor_assets(
            anchor.id, "hostnames", limit=50, offset=50
        )

        self.assertEqual(total, 60)
        self.assertEqual(len(first_page), 50)
        self.assertEqual(len(second_page), 10)
        first_host = next(
            item for item in first_page if item.asset.display_name == "host-0.example.com"
        )
        links, link_total = self.store.list_evidence_asset_links(
            first_host.asset.id, limit=10_000
        )
        self.assertEqual(link_total, 30)
        self.assertEqual(len(links), 25)

    def test_failed_ingestion_rolls_back_partial_normalized_records(self) -> None:
        records = (
            ParsedRecord(AssetKind.DOMAIN, "valid.example.com", "fixture"),
            ParsedRecord(AssetKind.IPV4, "not-an-address", "fixture"),
        )

        with self.assertRaises(ValueError):
            self.pipeline.ingest(records, scope=self.scope, source="fixture")

        self.assertEqual(self.store.list_assets(include_denied=True), ())
        with self.store.database.read() as connection:
            batch = connection.execute(
                "SELECT status FROM ingestion_batches ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
        self.assertEqual(batch["status"], "failed")

    def test_neutral_jsonl_parser_produces_typed_records(self) -> None:
        path = self.project_path / "records.jsonl"
        path.write_text(json.dumps({
            "kind": "domain", "value": "example.com",
            "related": [{"kind": "ipv4", "value": "192.0.2.10", "relation": "resolves_to"}],
        }) + "\n", encoding="utf-8")

        parser = JsonLinesEnvelopeParser("fixture")
        records = parser.parse(path, run_id="RUN-001")
        result = self.pipeline.ingest_artifact(
            parser, path, run_id="RUN-001", scope=self.scope
        )

        self.assertEqual(records[0].kind, AssetKind.DOMAIN)
        self.assertEqual(records[0].related[0].relation, "resolves_to")
        self.assertEqual(result.relationships_created, 1)
        self.assertEqual(self.store.list_relationships()[0].relation, "resolves_to")

    def test_native_jsonl_parsers_cover_projectdiscovery_and_gau_artifacts(self) -> None:
        fixtures = {
            "subfinder.jsonl": ({
                "host": "api.example.com", "input": "example.com",
                "sources": ["crtsh", "hackertarget"],
            }, SubfinderJsonlParser(), AssetKind.DOMAIN, None),
            "dnsx.jsonl": ({
                "host": "api.example.com", "a": ["192.0.2.10"],
                "cname": ["edge.example.net"],
            }, DnsxJsonlParser(), AssetKind.DOMAIN, "resolves_to"),
            "httpx.jsonl": ({
                "url": "https://api.example.com", "a": ["192.0.2.10"],
                "tech": ["nginx"], "status_code": 200,
            }, HttpxJsonlParser(), AssetKind.URL, "uses_technology"),
            "gau.jsonl": ({
                "url": "https://api.example.com/archive", "source": "wayback",
            }, GauJsonlParser(), AssetKind.URL, None),
            "tlsx.jsonl": ({
                "host": "api.example.com", "ip": "192.0.2.10", "port": "443",
                "subject_cn": "api.example.com", "tls_version": "tls13",
            }, TlsxJsonlParser(), AssetKind.DOMAIN, "exposes_service"),
        }
        for filename, (payload, parser, expected_kind, expected_relation) in fixtures.items():
            with self.subTest(parser=parser.key):
                path = self.project_path / filename
                path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
                records = parser.parse(path, run_id="RUN-NATIVE")
                self.assertEqual(records[0].kind, expected_kind)
                self.assertEqual(records[0].run_id, "RUN-NATIVE")
                if expected_relation:
                    self.assertIn(expected_relation, {item.relation for item in records[0].related})

    def test_nmap_xml_parser_emits_hosts_services_and_technology_links(self) -> None:
        path = self.project_path / "nmap.xml"
        path.write_text(
            """<?xml version="1.0"?><nmaprun><host><status state="up"/>
            <address addr="192.0.2.20" addrtype="ipv4"/>
            <hostnames><hostname name="web.example.com"/></hostnames>
            <ports><port protocol="tcp" portid="443"><state state="open"/>
            <service name="https" product="nginx" version="1.25"/>
            </port></ports></host></nmaprun>""",
            encoding="utf-8",
        )

        records = NmapXmlParser().parse(path, run_id="RUN-NMAP")

        self.assertEqual({record.kind for record in records}, {AssetKind.IPV4, AssetKind.SERVICE})
        service = next(record for record in records if record.kind is AssetKind.SERVICE)
        self.assertIn("uses_technology", {item.relation for item in service.related})

    def test_ffuf_json_parser_indexes_discovered_urls(self) -> None:
        path = self.project_path / "ffuf.json"
        path.write_text(json.dumps({"results": [{
            "url": "https://api.example.com/admin/", "status": 200,
            "length": 421, "content-type": "text/html",
        }]}), encoding="utf-8")

        record = FfufJsonParser().parse(path, run_id="RUN-FFUF")[0]

        self.assertEqual(record.kind, AssetKind.URL)
        self.assertEqual(record.value, "https://api.example.com/admin/")
        self.assertEqual(record.metadata["status"], 200)

    def test_attack_parsers_create_candidate_findings_and_relationships(self) -> None:
        nuclei_path = self.project_path / "nuclei.jsonl"
        nuclei_path.write_text(json.dumps({
            "template-id": "exposed-panel", "matched-at": "https://api.example.com/admin",
            "info": {"name": "Exposed panel", "severity": "medium"},
        }) + "\n", encoding="utf-8")
        brute_path = self.project_path / "brutepyweb.jsonl"
        brute_path.write_text(json.dumps({
            "url": "https://api.example.com/login", "identity": "operator",
            "status": 302, "length": 12, "password_length": 8,
            "classification": "candidate", "password": "swordfish",
        }) + "\n", encoding="utf-8")

        nuclei = NucleiJsonlParser()
        brute = BrutepywebJsonlParser()
        self.pipeline.ingest(
            nuclei.parse(nuclei_path, run_id="RUN-NUCLEI"),
            findings=nuclei.parse_findings(nuclei_path, run_id="RUN-NUCLEI"),
            scope=self.scope, source="nuclei",
        )
        self.pipeline.ingest(
            brute.parse(brute_path, run_id="RUN-BRUTE"),
            findings=brute.parse_findings(brute_path, run_id="RUN-BRUTE"),
            scope=self.scope, source="brutepyweb",
        )

        findings = self.store.list_findings()
        self.assertEqual({item.source for item in findings}, {"nuclei", "brutepyweb"})
        self.assertTrue(all(item.state.value == "candidate" for item in findings))
        self.assertIn(AssetKind.USERNAME, {item.kind for item in self.store.list_assets()})
        self.assertIn("credential_for", {item.relation for item in self.store.list_relationships()})
        brute_finding = next(item for item in findings if item.source == "brutepyweb")
        self.assertEqual(brute_finding.metadata["password"], "swordfish")
        linked_findings = self.store.list_asset_findings(brute_finding.asset_id)
        self.assertEqual(linked_findings, (brute_finding,))

    def test_brutepyweb_validated_result_is_high_confidence(self) -> None:
        path = self.project_path / "brutepyweb.jsonl"
        path.write_text(json.dumps({
            "url": "https://api.example.com/login", "identity": "operator",
            "status": 200, "length": 512, "password_length": 8,
            "classification": "validated", "signals": ["length", "final-url"],
            "password": "swordfish",
        }) + "\n", encoding="utf-8")

        finding = BrutepywebJsonlParser().parse_findings(path, run_id="RUN-BRUTE")[0]

        self.assertEqual(finding.state.value, "validated")
        self.assertEqual(finding.confidence, "high")
        self.assertEqual(finding.metadata["signals"], ["length", "final-url"])
        self.assertEqual(finding.metadata["password"], "swordfish")

    def test_sqlmap_parser_only_emits_a_finding_for_injection_output(self) -> None:
        path = self.project_path / "console.log"
        path.write_text(
            "Parameter: id (GET)\n    Type: boolean-based blind\n",
            encoding="utf-8",
        )
        parser = SqlmapTextParser("https://api.example.com/?id=1")

        records = parser.parse(path, run_id="RUN-SQLMAP")
        findings = parser.parse_findings(path, run_id="RUN-SQLMAP")

        self.assertEqual(records[0].kind, AssetKind.URL)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].source, "sqlmap")

    def test_subfinder_parser_preserves_provider_provenance(self) -> None:
        path = self.project_path / "subfinder.jsonl"
        path.write_text(json.dumps({
            "host": "api.example.com", "input": "example.com",
            "sources": ["crtsh", "hackertarget"],
        }) + "\n", encoding="utf-8")

        records = SubfinderJsonlParser().parse(path, run_id="RUN-SUBFINDER")

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].kind, AssetKind.DOMAIN)
        self.assertEqual(records[0].value, "api.example.com")
        self.assertEqual(records[0].metadata["input"], "example.com")
        self.assertEqual(
            records[0].metadata["sources"], ("crtsh", "hackertarget")
        )
        self.assertEqual(records[0].related[0].value, "example.com")
        self.assertEqual(records[0].related[0].relation, "discovered_from")

    def test_project_run_ingestor_uses_native_parser_and_project_relative_provenance(self) -> None:
        run_path = self.project_path / "runs" / "RUN-INGEST"
        artifact = run_path / "artifacts" / "dnsx.jsonl"
        artifact.parent.mkdir(parents=True)
        artifact.write_text(
            json.dumps({"host": "api.example.com", "a": ["192.0.2.40"]}) + "\n",
            encoding="utf-8",
        )
        manifest = SimpleNamespace(
            id="RUN-INGEST", project_id="P-0001", module_bin="dnsx", run_path=run_path,
            artifacts=(ArtifactRecord("artifacts/dnsx.jsonl", artifact.stat().st_size, "digest"),),
        )

        summary = ProjectRunIngestor()(manifest)
        assets = EvidenceStore(self.project_path).list_assets()
        evidence = EvidenceStore(self.project_path).list_evidence()

        self.assertEqual(summary["assets_created"], 2)
        self.assertEqual({asset.kind for asset in assets}, {AssetKind.DOMAIN, AssetKind.IPV4})
        self.assertEqual(
            {item.artifact_path for item in evidence},
            {"runs/RUN-INGEST/artifacts/dnsx.jsonl"},
        )

    def test_every_builtin_launcher_artifact_is_picked_up_by_nullbound(self) -> None:
        fixtures = {
            "subfinder": (
                "subfinder.jsonl",
                json.dumps({"host": "sub.example.com", "sources": ["fixture"]}) + "\n",
            ),
            "dnsx": (
                "dnsx.jsonl",
                json.dumps({"host": "dns.example.com", "a": ["192.0.2.21"]}) + "\n",
            ),
            "nmap": (
                "nmap.xml",
                """<nmaprun><host><status state="up"/><address addr="192.0.2.22" addrtype="ipv4"/>
                <ports><port protocol="tcp" portid="443"><state state="open"/>
                <service name="https" product="fixture"/></port></ports></host></nmaprun>""",
            ),
            "httpx": (
                "httpx.jsonl",
                json.dumps({"url": "https://web.example.com", "status_code": 200}) + "\n",
            ),
            "gau": (
                "gau.jsonl",
                json.dumps({"url": "https://archive.example.com/old", "source": "wayback"}) + "\n",
            ),
            "ffuf": (
                "ffuf.json",
                json.dumps({"results": [{
                    "url": "https://web.example.com/admin", "status": 200,
                }]}) + "\n",
            ),
            "tlsx": (
                "tlsx.jsonl",
                json.dumps({"host": "tls.example.com", "port": "443", "tls_version": "tls13"}) + "\n",
            ),
            "nuclei": (
                "nuclei.jsonl",
                json.dumps({
                    "template-id": "panel", "matched-at": "https://web.example.com/admin",
                    "info": {"name": "Panel", "severity": "medium"},
                }) + "\n",
            ),
            "brutepyweb": (
                "brutepyweb.jsonl",
                json.dumps({
                    "url": "https://web.example.com/login", "identity": "operator",
                    "status": 302, "length": 12, "password_length": 8,
                    "classification": "candidate",
                }) + "\n",
            ),
        }
        run_ids: set[str] = set()
        for module_key, (artifact_name, content) in fixtures.items():
            with self.subTest(module=module_key):
                run_id = f"RUN-{module_key.upper()}"
                run_ids.add(run_id)
                run_path = self.project_path / "runs" / run_id
                artifact = run_path / "artifacts" / artifact_name
                artifact.parent.mkdir(parents=True)
                artifact.write_text(content, encoding="utf-8")
                manifest = SimpleNamespace(
                    id=run_id,
                    project_id="P-0001",
                    module_bin=module_key,
                    run_path=run_path,
                    artifacts=(ArtifactRecord(
                        f"artifacts/{artifact_name}", artifact.stat().st_size, "digest"
                    ),),
                    target_source="direct",
                    targets=({
                        "kind": "domain", "value": "example.com", "normalized": "example.com",
                    },),
                )

                summary = ProjectRunIngestor()(manifest)
                self.assertIsNotNone(summary)
                self.assertGreaterEqual(summary["evidence_created"], 1)

        indexed_run_ids = {
            record.run_id for record in EvidenceStore(self.project_path).list_evidence()
        }
        self.assertTrue(run_ids.issubset(indexed_run_ids))

    def test_brutepyweb_console_can_be_ingested_with_empty_jsonl(self) -> None:
        run_path = self.project_path / "runs" / "RUN-BRUTE-LOG"
        run_path.mkdir(parents=True)
        console = run_path / "console.log"
        output = (
            "Progress message\n"
            "[+] Candidate: status=200 length=21 password=example candidate\n"
            "[+] Candidate: status=200 length=22 password=another candidate\n"
            "[+] Validated: status=302 length=12 signals=redirects password=example validated\n"
        )
        console.write_text(output, encoding="utf-8")
        artifact = run_path / "artifacts" / "brutepyweb.jsonl"
        artifact.parent.mkdir()
        artifact.touch()
        manifest = SimpleNamespace(
            id="RUN-BRUTE-LOG", project_id="P-0001", module_bin="brutepyweb",
            run_path=run_path, target_source="direct",
            artifacts=(ArtifactRecord("artifacts/brutepyweb.jsonl", 0, "digest"),),
            options=(("identity", "operator"),),
            targets=({"kind": "url", "normalized": "https://web.example.com/login"},),
        )

        summary = ProjectRunIngestor()(manifest)
        store = EvidenceStore(self.project_path)
        findings = {finding.metadata["password"]: finding for finding in store.list_findings()}

        self.assertEqual(summary["findings_created"], 3)
        self.assertEqual(findings["example candidate"].state.value, "candidate")
        self.assertEqual(findings["another candidate"].state.value, "candidate")
        self.assertEqual(findings["example validated"].metadata["signals"], ["redirects"])
        self.assertTrue(any(asset.original_value == "operator" for asset in store.list_assets()))
        self.assertEqual(console.read_text(encoding="utf-8"), output)
        self.assertEqual(ProjectRunIngestor()(manifest)["findings_created"], 0)

        second_run = run_path.with_name("RUN-BRUTE-LOG-2")
        second_run.mkdir()
        (second_run / "console.log").write_text(output, encoding="utf-8")
        manifest.id = second_run.name
        manifest.run_path = second_run
        manifest.artifacts = ()
        self.assertEqual(ProjectRunIngestor()(manifest)["findings_created"], 3)
        self.assertEqual(
            {finding.run_id for finding in store.list_findings()},
            {run_path.name, second_run.name},
        )

    def test_sqlmap_console_output_is_ingested_as_a_candidate_finding(self) -> None:
        run_path = self.project_path / "runs" / "RUN-SQLMAP"
        run_path.mkdir(parents=True)
        console = run_path / "console.log"
        console.write_text("Parameter: id (GET)\nType: boolean-based blind\n", encoding="utf-8")
        manifest = SimpleNamespace(
            id="RUN-SQLMAP", project_id="P-0001", module_bin="sqlmap",
            run_path=run_path, artifacts=(), target_source="direct",
            targets=({
                "kind": "url", "value": "https://api.example.com/?id=1",
                "normalized": "https://api.example.com/?id=1",
            },),
        )

        summary = ProjectRunIngestor()(manifest)
        findings = EvidenceStore(self.project_path).list_findings()

        self.assertEqual(summary["findings_created"], 1)
        self.assertEqual(findings[0].source, "sqlmap")
        self.assertEqual(findings[0].state.value, "candidate")

    def test_subfinder_run_indexes_the_submitted_domain_as_a_seed_without_results(self) -> None:
        run_path = self.project_path / "runs" / "RUN-SEED"
        (run_path / "artifacts").mkdir(parents=True)
        manifest = SimpleNamespace(
            id="RUN-SEED", project_id="P-0001", module_bin="subfinder",
            run_path=run_path, artifacts=(), target_source="direct",
            targets=({
                "kind": "domain", "value": "Example.COM",
                "normalized": "example.com",
            },),
        )

        summary = ProjectRunIngestor()(manifest)
        assets = EvidenceStore(self.project_path).list_assets()
        evidence = EvidenceStore(self.project_path).list_evidence()

        self.assertEqual(summary["assets_created"], 1)
        self.assertEqual(assets[0].normalized_key, "example.com")
        self.assertEqual(evidence[0].metadata["role"], "seed")
        self.assertIsNone(evidence[0].artifact_path)

    def test_artifact_provenance_path_cannot_escape_project(self) -> None:
        with self.assertRaisesRegex(ValueError, "project-relative"):
            self.pipeline.ingest((ParsedRecord(
                AssetKind.DOMAIN, "example.com", "fixture", artifact_path="../secret",
            ),), scope=self.scope)

    def test_dashboard_reads_project_records_instead_of_placeholder_data(self) -> None:
        project_store = ProjectStore(self.project_path.parent / "projects")
        project = project_store.create_project("Indexed UI")
        EvidencePipeline(EvidenceStore(project.path)).ingest((ParsedRecord(
            AssetKind.DOMAIN, "portal.example.com", "fixture",
        ),), scope=self.scope, source="fixture")

        from app_gui import DashboardUI
        dashboard = DashboardUI(
            project_store=project_store,
            execution_manager=ExecutionManager(
                store=RunStore(self.project_path.parent / "session-runs")
            ),
        )
        dashboard.project_workspace.open(project.path)

        assets = dashboard.asset_records()
        evidence = dashboard.evidence_node_records()

        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["name"], "portal.example.com")
        self.assertEqual(evidence[0]["identifier"], "portal.example.com")


if __name__ == "__main__":
    unittest.main()
