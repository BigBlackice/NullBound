"""Asset labels, filtered selection, and reviewed module handoffs."""

from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from nicegui import ui
from nicegui.client import Client
from nicegui.page import page

from app.app_gui import ASSET_PAGE_SIZE, DashboardUI
from evidence import AssetKind, AssetReference, EvidencePipeline, EvidenceStore, ParsedRecord, ProjectRunIngestor, normalize_record
from evidence.database import MIGRATIONS, ProjectDatabase
from execution import ArtifactRecord, ExecutionError, ExecutionManager, ProxyConfig, RunRequest, RunStore
from modules.asset_handoff import asset_module_target, asset_module_targets, ffuf_batch_requests
from projects import ProjectStore, ProjectWorkspace
from scope import ExecutionContext, ScopeDocument, ScopeStatus, ScopeStore, ScopeValidationError, Target, TargetSelection
from modules import load_default_catalog
from settings.app_settings import OperatorSettingsStore


class AssetLabelTests(unittest.TestCase):
    def test_version_one_project_is_migrated_without_losing_asset_data(self):
        with TemporaryDirectory() as root:
            path = Path(root)
            database = ProjectDatabase(path)
            with closing(sqlite3.connect(database.path)) as connection, connection:
                for statement in MIGRATIONS[0][1]:
                    connection.execute(statement)
                connection.execute("PRAGMA user_version = 1")
                connection.execute(
                    "INSERT INTO assets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    ("AS-OLD", "domain", "Example.com", "example.com", 1, "[]", "Example.com",
                     "unmatched", "unknown", 1, None, '{"notes":"keep me"}', "first", "last"),
                )
            store = EvidenceStore(path)
            asset = store.get_asset("AS-OLD")
            self.assertFalse(asset.interesting)
            self.assertEqual(asset.metadata, {"notes": "keep me"})
            self.assertEqual((asset.original_value, asset.first_seen_at, asset.last_seen_at), ("Example.com", "first", "last"))
            store.set_assets_interesting((asset.id,), True)
            self.assertTrue(EvidenceStore(path).get_asset(asset.id).interesting)

    def test_labels_survive_ingestion_and_failed_bulk_updates_roll_back(self):
        with TemporaryDirectory() as root:
            store = EvidenceStore(Path(root))
            record = normalize_record(ParsedRecord(AssetKind.DOMAIN, "example.com", "fixture", metadata={"notes": "keep"}))
            asset, _, _, _ = store.put_asset(record, ScopeDocument())
            self.assertEqual(store.set_assets_interesting((asset.id, asset.id), True), 1)
            store.put_asset(replace(record, source="another", metadata={"interesting": False}), ScopeDocument())
            self.assertTrue(EvidenceStore(Path(root)).get_asset(asset.id).interesting)
            self.assertEqual(store.get_asset(asset.id).metadata, {"notes": "keep"})
            with self.assertRaises(KeyError):
                store.set_assets_interesting((asset.id, "missing"), False)
            self.assertTrue(store.get_asset(asset.id).interesting)
            store.set_assets_interesting((asset.id,), False)
            self.assertFalse(store.get_asset(asset.id).interesting)
            with self.assertRaises(ValueError):
                store.set_assets_interesting((asset.id,), "true")
            self.assertEqual(store.set_assets_interesting((), True), 0)


class HandoffTargetTests(unittest.TestCase):
    def test_network_target_conversion_does_not_invent_schemes_or_pass_url_paths_to_nmap(self):
        cases = (
            ("domain", "example.com", "nmap", "example.com"),
            ("host", "192.0.2.1", "nmap", "192.0.2.1"),
            ("ipv6", "2001:db8::1", "nmap", "2001:db8::1"),
            ("cidr", "192.0.2.0/24", "nmap", "192.0.2.0/24"),
            ("url", "https://example.com:8443/path?q=1", "nmap", "example.com"),
            ("url", "https://[2001:db8::1]:8443/path", "nmap", "2001:db8::1"),
            ("url", "https://example.com:8443/path", "ffuf", "https://example.com:8443/path"),
        )
        for kind, value, adapter, expected in cases:
            with self.subTest(kind=kind, value=value, adapter=adapter):
                self.assertEqual(asset_module_target({"target_kind": kind, "normalized": value}, adapter).normalized, expected)
        for kind, value, adapter in (
            ("domain", "example.com", "ffuf"), ("email", "user@example.com", "nmap"),
            ("service", "tcp://192.0.2.1:443", "nmap"), ("domain", "*.example.com", "nmap"),
            ("url", "https://*.example.com/", "ffuf"), ("url", "https://-bad/", "nmap"),
        ):
            with self.subTest(kind=kind, value=value, adapter=adapter), self.assertRaises((ScopeValidationError, ValueError)):
                asset_module_target({"target_kind": kind, "normalized": value}, adapter)

    def test_nuclei_and_gau_accept_only_supported_asset_kinds(self):
        cases = (("domain", "example.com"), ("host", "api.example.com"),
                 ("ipv4", "192.0.2.1"), ("ipv6", "2001:db8::1"),
                 ("url", "https://example.com/"), ("cidr", "192.0.2.0/24"),
                 ("email", "user@example.com"))
        for adapter, allowed in (("nuclei", {"domain", "host", "ipv4", "ipv6"}),
                                 ("gau", {"domain", "host"})):
            for kind, value in cases:
                with self.subTest(adapter=adapter, kind=kind):
                    record = {"target_kind": kind, "normalized": value}
                    if kind in allowed:
                        self.assertEqual(asset_module_target(record, adapter).normalized, value)
                    else:
                        with self.assertRaises(ScopeValidationError):
                            asset_module_target(record, adapter)
            with self.assertRaises(ScopeValidationError):
                asset_module_target({"target_kind": "domain", "normalized": "*.example.com"}, adapter)

    def test_ffuf_requests_deduplicate_urls_and_preserve_reviewed_settings(self):
        module = next(item for item in load_default_catalog().modules if item.adapter == "ffuf")
        request = RunRequest(
            module, module.default_profile,
            ExecutionContext(TargetSelection.direct(Target.parse(value) for value in (
                "https://example.com/one", "https://example.com/two", "https://example.com/one",
            )), project_id="P-1", project_name="Test", scope_enforced=True),
            options=(("wordlist", "/tmp/reviewed.txt"),), additional_arguments=("-t", "2"),
            proxy=ProxyConfig("http", "127.0.0.1", 8080),
        )
        requests = ffuf_batch_requests(request)
        self.assertEqual(len(requests), 2)
        self.assertEqual([item.context.selection.targets[0].normalized for item in requests], ["https://example.com/one", "https://example.com/two"])
        for item in requests:
            self.assertEqual(len(item.context.selection.targets), 1)
            self.assertEqual((item.module, item.profile, item.proxy, item.options, item.additional_arguments),
                             (request.module, request.profile, request.proxy, request.options, request.additional_arguments))
            self.assertTrue(item.context.scope_enforced)
            self.assertEqual(item.context.project_id, "P-1")
        with self.assertRaises(ScopeValidationError):
            ffuf_batch_requests(replace(request, context=ExecutionContext(TargetSelection.direct((Target.parse("example.com"),)))))


class AssetActionsUITests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.client = Client(page("/asset-actions"))
        self.dashboard = DashboardUI(
            settings_store=OperatorSettingsStore(self.root / "settings.json"),
            project_workspace=ProjectWorkspace(ProjectStore(self.root / "projects"), restore_tabs=False),
            execution_manager=ExecutionManager(store=RunStore(self.root / "runs")),
        )
        self.project = self.dashboard.project_workspace.create("Asset actions")
        self.store = self.dashboard.active_evidence_store()
        self.dashboard._client = self.client
        self.dashboard.active_view = "assets"
        with self.client:
            self.dashboard.shell = ui.element("div")
            self.dashboard.rail = ui.element("aside")
            self.dashboard.workspace = ui.element("main")
            self.dashboard.inspector = ui.element("aside")
            self.dashboard.topbar = ui.element("header")
            self.dashboard.render_rail()

    def tearDown(self):
        self.client.delete()
        self.temporary.cleanup()

    def asset(self, value, kind=AssetKind.URL, metadata=None, connection=None):
        asset, _, _, _ = self.store.put_asset(
            normalize_record(ParsedRecord(kind, value, "fixture", metadata=metadata or {})),
            ScopeDocument(), connection=connection,
        )
        return asset

    def render_assets(self):
        self.dashboard.render_workspace()
        self.dashboard.render_inspector()

    def request(self, targets):
        module = next(item for item in self.dashboard.module_catalog.modules if item.adapter == "ffuf")
        wordlist = self.root / "words.txt"
        wordlist.write_text("test\n", encoding="utf-8")
        return RunRequest(
            module, module.default_profile,
            ExecutionContext(TargetSelection.direct(Target.parse(value) for value in targets),
                             project_id=self.project.id, project_name=self.project.name),
            options=(("wordlist", str(wordlist)), ("recursion_depth", "1")), additional_arguments=("-t", "2"),
        )

    async def test_interactive_asset_loading_is_paged_and_only_selected_details_load(self):
        with self.store.transaction() as connection:
            for index in range(ASSET_PAGE_SIZE + 3):
                self.asset(f"https://host{index}.example.com/", connection=connection)
        with (
            self.client,
            patch.object(self.dashboard, "asset_records", side_effect=AssertionError("full asset load")),
            patch.object(self.store, "asset_related_details", wraps=self.store.asset_related_details) as details,
        ):
            self.render_assets()
            self.assertEqual(len(self.dashboard._visible_asset_records), ASSET_PAGE_SIZE)
            self.assertEqual(details.call_count, 1)
            result_host = self.dashboard.assets_result_host.id
            self.dashboard.change_asset_page(1)
            self.assertEqual(len(self.dashboard._visible_asset_records), 3)
            self.assertEqual(details.call_count, 2)
            self.dashboard.set_search_query(SimpleNamespace(value="host1.example.com"))
            self.assertEqual(self.dashboard.assets_result_host.id, result_host)
            self.assertEqual(len(self.dashboard._visible_asset_records), 1)
            self.assertEqual(details.call_count, 3)
            self.dashboard.toggle_inspector_collapsed()
            self.dashboard.set_search_query(SimpleNamespace(value="host2.example.com"))
            self.assertEqual(details.call_count, 3)
            self.dashboard.toggle_inspector_collapsed()
            self.assertEqual(details.call_count, 4)

    async def test_evidence_expansion_preserves_sibling_roots_and_asset_rows(self):
        ScopeStore(self.project.path).add_rules(
            tuple(Target.parse(f"*.{name}.com") for name in ("one", "two", "three")),
            scope_status=ScopeStatus.ALLOWED,
        )
        self.dashboard.active_evidence_store()
        EvidencePipeline(self.store).ingest(tuple(ParsedRecord(
            AssetKind.DOMAIN, f"host{index}.{name}.com", "dnsx", related=(
                AssetReference(AssetKind.IPV4, "192.0.2.1", "resolves_to"),
            ),
        ) for name in ("one", "two", "three") for index in range(2)),
            scope=ScopeStore(self.project.path).load())
        with self.client:
            self.dashboard.active_view = "evidence"
            self.dashboard.render_workspace()
            self.dashboard.render_inspector()
            anchors = {record["label"]: record["id"] for record in self.dashboard.evidence_anchor_records()}
            stable = self.dashboard._evidence_anchor_hosts[anchors["three.com"]]
            descendants = tuple(item.id for item in stable.descendants())
            with patch.object(self.dashboard, "refresh_evidence_results", side_effect=AssertionError("whole list rebuilt")):
                self.dashboard.toggle_evidence_anchor(anchors["one.com"])
                self.assertEqual(tuple(item.id for item in stable.descendants()), descendants)
                rows = dict(self.dashboard._row_elements["evidence_assets"])
                asset_id, sibling = tuple(rows)[:2]
                sibling_elements = tuple(item.id for item in rows[sibling].descendants())
                self.dashboard.toggle_evidence_asset_links(asset_id)
                self.assertEqual(tuple(item.id for item in rows[sibling].descendants()), sibling_elements)
                self.dashboard.toggle_evidence_asset_links(asset_id)
                self.dashboard.toggle_evidence_anchor(anchors["two.com"])
                self.assertEqual(tuple(item.id for item in stable.descendants()), descendants)
                self.dashboard.toggle_evidence_bucket(anchors["two.com"], "addresses")
                self.dashboard.change_evidence_bucket_page(1)
                self.assertEqual(tuple(item.id for item in stable.descendants()), descendants)
            result_host = self.dashboard.evidence_result_host.id
            self.dashboard.set_search_query(SimpleNamespace(value="host0"))
            self.assertEqual(self.dashboard.evidence_result_host.id, result_host)

    async def test_filters_compose_and_enriched_requires_every_column(self):
        complete = {"address": "192.0.2.1", "ports": "443"}
        full = self.asset("https://complete.example.com/", metadata=complete)
        incomplete = self.asset("https://partial.example.com/", metadata={"address": "192.0.2.2"})
        linked = self.asset("192.0.2.1", AssetKind.IPV4)
        self.store.put_relationship("asset", full.id, "asset", linked.id, "resolves_to")
        self.store.set_assets_interesting((full.id, incomplete.id), True)
        with self.client:
            self.render_assets()
            controls = list(self.dashboard.workspace.descendants())
            filter_menu = next(item for item in controls if "asset-filter-menu" in item.classes)
            checks = {item.text: item for item in filter_menu.descendants() if isinstance(item, ui.checkbox)}
            self.assertEqual(set(checks), {"Enriched", "Interesting"})
            checks["Interesting"].set_value(True)
            self.assertEqual(len(self.dashboard.filtered_asset_records()), 2)
            checks["Enriched"].set_value(True)
            self.assertEqual([item["id"] for item in self.dashboard.filtered_asset_records()], [full.id])
            self.assertEqual(self.dashboard.asset_filter_button._props["aria-pressed"], "true")
            record = next(item for item in self.dashboard.asset_records() if item["id"] == full.id)
            self.dashboard.asset_records = lambda: (record,)
            for key in ("type", "name", "relations", "ports", "scope", "source"):
                for value in ("", "—", None, "[]", "{}", " "):
                    with self.subTest(key=key, value=value):
                        self.dashboard.asset_records = lambda key=key, value=value: ({**record, key: value},)
                        self.assertEqual(self.dashboard.filtered_asset_records(), ())
            self.dashboard.asset_records = lambda: (record,)
            self.dashboard.search_query = "no-match"
            self.assertEqual(self.dashboard.filtered_asset_records(), ())
            self.dashboard.search_query = ""
            self.dashboard.record_scope_filters["assets"] = True
            self.assertEqual(self.dashboard.filtered_asset_records(), ())

    async def test_column_sort_is_natural_and_interesting_assets_always_come_first(self):
        records = (
            {"id": "1", "type": "URL", "name": "host10", "relations": "10", "ports": "443", "scope": "REVIEW", "source": "zeta"},
            {"id": "2", "type": "DOMAIN", "name": "Host2", "relations": "2", "ports": "80", "scope": "ALLOWED", "source": "Alpha"},
            {"id": "3", "type": "IPV4", "name": "host1", "relations": "1", "ports": "2", "scope": "DENIED", "source": "mid"},
        )
        self.dashboard.asset_records = lambda: records
        self.dashboard.refresh_asset_results = Mock()
        self.dashboard.render_inspector = Mock()
        for column, order in (
            ("type", ["2", "3", "1"]), ("name", ["3", "2", "1"]),
            ("relations", ["3", "2", "1"]), ("ports", ["3", "2", "1"]),
            ("scope", ["2", "3", "1"]), ("source", ["2", "3", "1"]),
        ):
            with self.subTest(column=column):
                self.dashboard.asset_page_index = 2
                self.dashboard.sort_assets(column)
                self.assertEqual(self.dashboard.asset_page_index, 0)
                self.assertEqual([item["id"] for item in self.dashboard.filtered_asset_records()], order)
                self.dashboard.sort_assets(column)
                self.assertEqual([item["id"] for item in self.dashboard.filtered_asset_records()], order[::-1])
        # Two members of each group ensure both groups reverse independently.
        grouped = tuple({**record, "interesting": "INTERESTING"} for record in records[:2]) + records
        self.dashboard.asset_records = lambda: grouped
        self.dashboard.sort_assets("ports")
        result = self.dashboard.filtered_asset_records()
        self.assertEqual([item["id"] for item in result], ["2", "1", "3", "2", "1"])
        self.assertTrue(all(item.get("interesting") for item in result[:2]))
        self.dashboard.sort_assets("ports")
        self.assertEqual([item["id"] for item in self.dashboard.filtered_asset_records()], ["1", "2", "1", "2", "3"])
        self.dashboard.search_query = "host2"
        self.assertEqual([item["id"] for item in self.dashboard.filtered_asset_records()], ["2", "2"])
        self.dashboard.search_query = ""
        self.dashboard.asset_filters["interesting"] = True
        self.assertEqual(len(self.dashboard.filtered_asset_records()), 2)
        with self.assertRaises(ValueError):
            self.dashboard.sort_assets("not a column")

    async def test_sort_handles_stable_ties_and_long_numeric_urls(self):
        self.dashboard.asset_sort_column = "name"
        records = (
            {"id": "1", "name": "https://example.com/" + "9" * 5000},
            {"id": "2", "name": "https://example.com/" + "1" * 5001},
            {"id": "3", "name": "Host²"},
            {"id": "4", "name": "host²"},
        )
        self.dashboard.asset_records = lambda: records
        self.assertEqual([item["id"] for item in self.dashboard.filtered_asset_records()], ["3", "4", "1", "2"])
        self.dashboard.asset_sort_descending = True
        self.assertEqual([item["id"] for item in self.dashboard.filtered_asset_records()], ["2", "1", "3", "4"])

    async def test_sort_headers_toggle_across_all_pages_without_losing_selection(self):
        with self.store.transaction() as connection:
            assets = [self.asset(f"https://host{index}.example.com/", connection=connection) for index in range(ASSET_PAGE_SIZE + 3)]
        self.store.set_assets_interesting((assets[1].id, assets[10].id), True)
        with self.client:
            self.dashboard.selected_asset_ids = {assets[-1].id}
            self.render_assets()
            self.assertEqual({item["id"] for item in self.dashboard._visible_asset_records[:2]}, {assets[1].id, assets[10].id})
            headers = lambda: [item for item in self.dashboard.assets_result_host.descendants() if "asset-sort-header" in item.classes]
            buttons = lambda: [item for item in self.dashboard.assets_result_host.descendants() if "asset-sort-button" in item.classes]
            self.assertEqual(len(buttons()), 6)
            self.assertTrue(all(button._event_listeners for button in buttons()))
            with patch.object(self.dashboard, "render_workspace", side_effect=AssertionError("full workspace rebuild")):
                self.dashboard.asset_page_index = 1
                self.dashboard.sort_assets("name")
                self.assertEqual(self.dashboard.asset_page_index, 0)
                self.assertEqual(len(self.dashboard._row_elements["assets"]), ASSET_PAGE_SIZE)
                asset_header = next(item for item in headers() if "record-name" in item.classes)
                self.assertEqual(asset_header._props["aria-sort"], "ascending")
                self.assertEqual([item["id"] for item in self.dashboard._visible_asset_records[:4]], [assets[1].id, assets[10].id, assets[0].id, assets[2].id])
                self.dashboard.sort_assets("name")
                asset_header = next(item for item in headers() if "record-name" in item.classes)
                self.assertEqual(asset_header._props["aria-sort"], "descending")
                self.assertEqual([item["id"] for item in self.dashboard._visible_asset_records[:3]], [assets[10].id, assets[1].id, assets[-1].id])
                self.assertEqual(self.dashboard.selected_asset_ids, {assets[-1].id})
                self.dashboard.toggle_visible_asset_selection(SimpleNamespace(value=True))
                self.assertEqual(len(self.dashboard.selected_asset_ids), len(assets))

    async def test_select_all_covers_filtered_pages_with_bounded_rows(self):
        with self.store.transaction() as connection:
            assets = [self.asset(f"https://host{index}.example.com/", connection=connection) for index in range(ASSET_PAGE_SIZE * 2 + 3)]
        interesting = tuple(asset.id for asset in assets[:ASSET_PAGE_SIZE + 2])
        self.store.set_assets_interesting(interesting, True)
        with self.client:
            self.dashboard.asset_filters["interesting"] = True
            self.render_assets()
            self.assertEqual(len(self.dashboard._row_elements["assets"]), ASSET_PAGE_SIZE)
            hidden = assets[-1].id
            self.dashboard.selected_asset_ids.add(hidden)
            self.dashboard.toggle_visible_asset_selection(SimpleNamespace(value=True))
            self.assertEqual(self.dashboard.selected_asset_ids, set(interesting) | {hidden})
            self.assertEqual(len(self.dashboard._row_elements["assets"]), ASSET_PAGE_SIZE)
            self.dashboard.change_asset_page(1)
            self.assertEqual(len(self.dashboard._row_elements["assets"]), 2)
            self.dashboard.toggle_visible_asset_selection(SimpleNamespace(value=False))
            self.assertEqual(self.dashboard.selected_asset_ids, {hidden})
            self.dashboard.toggle_asset_selection(interesting[0], SimpleNamespace(value=True))
            header = next(item for item in self.dashboard.assets_result_host.descendants() if isinstance(item, ui.checkbox))
            self.assertIsNone(header.value)

    async def test_action_and_context_menus_share_labels_and_respect_marked_rows(self):
        first = self.asset("https://one.example.com/")
        second = self.asset("https://two.example.com/")
        third = self.asset("https://three.example.com/")
        with self.client, patch("app.app_gui.ui.notify", wraps=ui.notify):
            self.render_assets()
            menus = [item for item in self.dashboard.workspace.descendants()
                     if "asset-action-menu" in item.classes or "asset-context-menu" in item.classes]
            self.assertEqual(len(menus), 4)
            for menu in menus:
                items = {next(iter(item))._text: item for item in menu.descendants() if isinstance(item, ui.menu_item)}
                for label in ("SEND TO Nmap", "SEND TO FFUF", "SEND TO Nuclei", "SEND TO gau", "MARK INTERESTING", "REMOVE INTERESTING"):
                    self.assertIn(label, items)
                    self.assertTrue(items[label]._event_listeners)
            self.dashboard.selected_asset_ids = {first.id, second.id}
            with self.dashboard._row_elements["assets"][first.id]:
                self.dashboard.set_assets_interesting(True, first.id)
            self.assertTrue(self.store.get_asset(first.id).interesting)
            self.assertTrue(self.store.get_asset(second.id).interesting)
            self.assertFalse(self.store.get_asset(third.id).interesting)
            self.dashboard.set_assets_interesting(True, third.id)
            self.assertTrue(EvidenceStore(self.project.path).get_asset(third.id).interesting)
            self.dashboard.asset_filters["interesting"] = True
            self.dashboard.set_assets_interesting(False)
            self.assertEqual([item["id"] for item in self.dashboard.filtered_asset_records()], [third.id])

    async def test_nuclei_and_gau_menus_follow_selection_and_open_configuration(self):
        domain = self.asset("example.com", AssetKind.DOMAIN)
        host = self.asset("api.example.com", AssetKind.DOMAIN)
        ip = self.asset("192.0.2.1", AssetKind.IPV4)
        url = self.asset("https://example.com/")
        with self.client, patch.object(self.dashboard.execution_manager, "start", new_callable=AsyncMock) as start:
            self.render_assets()
            action_menu = next(item for item in self.dashboard.workspace.descendants() if "asset-action-menu" in item.classes)
            context_menu = next(item for item in self.dashboard._row_elements["assets"][domain.id].descendants()
                                if "asset-context-menu" in item.classes)
            for selected, enabled in (({domain.id, host.id}, (True, True)),
                                      ({domain.id, ip.id}, (True, False)),
                                      ({domain.id, url.id}, (False, False))):
                self.dashboard.selected_asset_ids = selected
                for menu in (action_menu, context_menu):
                    items = {next(iter(item))._text: item for item in menu.descendants() if isinstance(item, ui.menu_item)}
                    listener = next(item for item in menu._event_listeners.values() if item.type == "beforeShow")
                    listener.handler()
                    self.assertEqual(tuple(items[label].enabled for label in ("SEND TO Nuclei", "SEND TO gau")), enabled)
            for adapter, selected, expected in (("nuclei", {domain.id, ip.id}, {"example.com", "192.0.2.1"}),
                                                ("gau", {domain.id, host.id}, {"example.com", "api.example.com"})):
                self.dashboard.selected_asset_ids = selected
                self.dashboard.send_assets_to_module(adapter)
                self.assertEqual(self.dashboard.selected_module.adapter, adapter)
                self.assertEqual(set(self.dashboard.direct_targets[self.dashboard.selected_module_id].splitlines()), expected)
                self.assertEqual(self.dashboard.active_view, "launchpad")
            start.assert_not_awaited()

    async def test_mixed_selection_disables_incompatible_actions_in_both_menus(self):
        url = self.asset("https://example.com/")
        ip = self.asset("192.0.2.1", AssetKind.IPV4)
        email = self.asset("user@example.com", AssetKind.EMAIL)
        with self.client:
            self.render_assets()
            self.dashboard.selected_asset_ids = {url.id, ip.id}
            action_menu = next(item for item in self.dashboard.workspace.descendants() if "asset-action-menu" in item.classes)
            context_menu = next(item for item in self.dashboard._row_elements["assets"][url.id].descendants()
                                if "asset-context-menu" in item.classes)
            def items(menu):
                return {"nmap" if next(iter(item))._text == "SEND TO Nmap" else "ffuf": item
                        for item in menu.descendants() if isinstance(item, ui.menu_item)
                        and next(iter(item))._text in {"SEND TO Nmap", "SEND TO FFUF"}}
            for menu, asset_id in ((action_menu, None), (context_menu, url.id)):
                listener = next(listener for listener in menu._event_listeners.values() if listener.type == "beforeShow")
                actions = items(menu)
                listener.handler()
                self.assertTrue(actions["nmap"].enabled)
                self.assertFalse(actions["ffuf"].enabled)
            self.dashboard.selected_asset_ids.add(email.id)
            self.dashboard._update_asset_action_menu(items(action_menu))
            self.assertTrue(all(not item.enabled for item in items(action_menu).values()))
            # Right-clicking an unselected row acts on that row alone.
            self.dashboard.selected_asset_ids = {ip.id, email.id}
            self.dashboard._update_asset_action_menu(items(context_menu), url.id)
            self.assertTrue(all(item.enabled for item in items(context_menu).values()))
            # Stale selections cannot silently discard deleted assets.
            self.dashboard.selected_asset_ids = {url.id, "missing"}
            self.dashboard._update_asset_action_menu(items(action_menu))
            self.assertTrue(all(not item.enabled for item in items(action_menu).values()))

    async def test_network_projection_is_cached_until_new_evidence_arrives(self):
        asset = self.asset("https://cached.example.com/")
        with self.client, patch.object(self.store, "list_asset_network_summaries", wraps=self.store.list_asset_network_summaries) as summarize:
            self.render_assets()
            before = next(item for item in self.dashboard.asset_records() if item["id"] == asset.id)
            self.assertEqual(before["ports"], "\u2014")
            self.dashboard.sort_assets("ports")
            self.dashboard.filtered_asset_records()
            self.dashboard.refresh_asset_results()
            self.assertEqual(summarize.call_count, 1)
            EvidencePipeline(self.store).ingest((ParsedRecord(
                AssetKind.URL, asset.normalized_key, "httpx", run_id="RUN-HTTP",
                metadata={"status_code": 200, "port": "443"},
                related=(AssetReference(AssetKind.IPV4, "192.0.2.7", "resolves_to"),),
            ),))
            after = next(item for item in self.dashboard.asset_records() if item["id"] == asset.id)
            self.assertEqual(after["ips"], "192.0.2.7")
            self.assertEqual(after["ports"], "443/tcp")
            self.assertIn("HTTPX", after["source"])
            self.assertIn("RUN-HTTP", after["provenance"])
            self.assertEqual(summarize.call_count, 2)
            self.dashboard.refresh_asset_results()
            self.assertEqual(summarize.call_count, 2)

    async def test_nmap_handoff_results_update_original_url_after_indexing(self):
        EvidencePipeline(self.store).ingest((ParsedRecord(AssetKind.URL, "https://scanned.example.com/path", "gau"),))
        original = next(asset for asset in self.store.list_assets() if asset.kind is AssetKind.URL)
        self.store.set_assets_interesting((original.id,), True)
        with self.client:
            self.render_assets()
            self.dashboard.send_assets_to_module("nmap", original.id)
            self.assertEqual(self.dashboard.direct_targets[self.dashboard.selected_module_id], "scanned.example.com")
            run_path = self.project.path / "runs" / "RUN-NMAP"
            artifact = run_path / "artifacts" / "nmap.xml"
            artifact.parent.mkdir(parents=True)
            artifact.write_text('''<nmaprun><host><status state="up"/>
                <address addr="192.0.2.5" addrtype="ipv4"/>
                <hostnames><hostname name="scanned.example.com" type="user"/></hostnames>
                <ports><port protocol="tcp" portid="443"><state state="open"/></port>
                <port protocol="tcp" portid="22"><state state="open"/></port></ports>
                </host></nmaprun>''', encoding="utf-8")
            manifest = SimpleNamespace(
                id="RUN-NMAP", project_id=self.project.id, module_bin="nmap", run_path=run_path,
                artifacts=(ArtifactRecord("artifacts/nmap.xml", artifact.stat().st_size, "fixture"),),
            )
            result = ProjectRunIngestor()(manifest)
            self.assertGreater(result["evidence_created"], 0)
            self.dashboard.navigate("assets")
            self.dashboard.handle_workspace_event(SimpleNamespace(
                text=None, run=SimpleNamespace(
                    id=manifest.id, project_id=self.project.id, module_id=self.dashboard.selected_module_id,
                    evidence_state="indexed", state=SimpleNamespace(value="completed"),
                ),
            ))
            record = next(item for item in self.dashboard._visible_asset_records if item["id"] == original.id)
            self.assertEqual(self.store.asset_related_details(record["id"])["ips"], "192.0.2.5")
            self.assertEqual(record["ports"], "22/tcp, 443/tcp")
            self.assertIn("NMAP", record["source"])
            self.assertIn("RUN-NMAP", record["provenance"])
            self.assertTrue(record["interesting"])
            self.dashboard.set_asset_filter("enriched", SimpleNamespace(value=True))
            self.assertIn(original.id, {item["id"] for item in self.dashboard.filtered_asset_records()})

    async def test_related_details_are_hidden_in_the_table_and_do_not_repeat_the_asset(self):
        EvidencePipeline(self.store).ingest((
            ParsedRecord(AssetKind.DOMAIN, "example.com", "dnsx", related=(
                AssetReference(AssetKind.IPV6, "2001:db8::1", "resolves_to"),
            )),
            ParsedRecord(AssetKind.URL, "https://example.com/", "httpx", metadata={"status_code": 200}, related=(
                AssetReference(AssetKind.IPV6, "2001:db8::1", "resolves_to"),
            )),
        ))
        with self.client:
            self.render_assets()
            records = {record["normalized"]: record for record in self.dashboard.asset_records()}
            ip = records["2001:db8::1"]
            self.assertEqual(ip["ips"], "")
            self.assertEqual(ip["hosts"], "example.com")
            self.assertEqual(ip["urls"], "https://example.com/")
            self.assertEqual(ip["relations"], "2")
            self.assertEqual(records["example.com"]["ips"], "2001:db8::1")
            elements = list(self.dashboard.assets_result_host.descendants())
            self.assertFalse(any("record-address" in element.classes for element in elements))
            self.assertFalse(any("record-ips" in element.classes or "record-urls" in element.classes or "record-hosts" in element.classes for element in elements))
            self.assertEqual(sum("record-relations" in element.classes for element in elements), len(records) + 1)
            self.dashboard.select_asset_record(ip["id"])
            labels = [element.text for element in self.dashboard.inspector.descendants() if isinstance(element, ui.label)]
            self.assertIn("HOSTS", labels)
            self.assertIn("example.com", labels)
            self.assertIn("https://example.com/", labels)

    async def test_enriched_requires_relations_and_ports_without_requiring_an_ip(self):
        origin = self.asset("https://example.com/", metadata={"ports": "443/tcp"})
        host = self.asset("example.com", AssetKind.DOMAIN)
        self.dashboard.asset_filters["enriched"] = True
        self.assertEqual(self.dashboard.filtered_asset_records(), ())
        self.store.put_relationship("asset", origin.id, "asset", host.id, "hosted_by")
        records = self.dashboard.filtered_asset_records()
        self.assertEqual([record["id"] for record in records], [origin.id])
        self.assertEqual(records[0]["ips"], "")

    async def test_evidence_inspector_links_open_the_correct_assets_page(self):
        with self.store.transaction() as connection:
            assets = [self.asset(f"https://host{index}.example.com/", connection=connection) for index in range(ASSET_PAGE_SIZE + 5)]
        target = assets[-1]
        self.dashboard.asset_sort_column = "name"
        with (
            self.client,
            patch.object(self.dashboard, "_show_artifact_preview", side_effect=AssertionError("unexpected artifact preview")),
            patch("app.app_gui.ui.run_javascript") as scroll,
        ):
            for class_name in ("evidence-identifier", "evidence-artifact"):
                with self.subTest(link=class_name):
                    self.dashboard.asset_filters = {"interesting": True, "enriched": True}
                    self.dashboard.record_scope_filters["assets"] = True
                    self.dashboard.navigate("evidence")
                    self.dashboard.select_evidence_asset(target.id)
                    self.dashboard.search_query = "hide-everything"
                    button = next(element for element in self.dashboard.inspector.descendants() if class_name in element.classes)
                    callback = next(iter(button._event_listeners.values())).handler
                    callback()
                    self.assertEqual(self.dashboard.active_view, "assets")
                    self.assertEqual(self.dashboard.selected_asset_id, target.id)
                    self.assertEqual(self.dashboard.asset_page_index, 1)
                    self.assertIn(target.id, {record["id"] for record in self.dashboard._visible_asset_records})
                    self.assertFalse(any(self.dashboard.asset_filters.values()))
                    self.assertEqual(self.dashboard.search_query, "")
                    self.assertFalse(self.dashboard.record_scope_filters["assets"])
            self.dashboard.navigate("evidence")
            self.dashboard.select_evidence_asset(target.id)
            self.assertEqual(self.dashboard.active_view, "evidence")
            scroll.reset_mock()
            with patch("app.app_gui.ui.notify") as notify:
                self.dashboard.open_asset("missing-asset")
            scroll.assert_not_called()
            notify.assert_called_once()
            self.assertEqual(self.dashboard.active_view, "evidence")

    async def test_related_asset_clicks_leave_evidence_and_select_the_linked_asset(self):
        with self.store.transaction() as connection:
            assets = [self.asset(f"https://host{index}.example.com/", connection=connection)
                      for index in range(ASSET_PAGE_SIZE + 5)]
        origin = self.asset("origin.example.com", AssetKind.DOMAIN)
        target = assets[-1]
        self.store.put_relationship("asset", origin.id, "asset", target.id, "hosted_by")
        self.dashboard.asset_sort_column = "name"
        with self.client:
            for surface in ("inspector", "expanded-links"):
                with self.subTest(surface=surface):
                    self.dashboard.navigate("evidence")
                    self.dashboard.select_evidence_asset(origin.id)
                    if surface == "inspector":
                        host = self.dashboard.inspector
                        label = f"Open asset {target.id}"
                    else:
                        anchor = self.dashboard.evidence_anchor_records()[0]
                        self.dashboard.toggle_evidence_anchor(anchor["id"])
                        self.dashboard.toggle_evidence_asset_links(origin.id)
                        host = self.dashboard.evidence_result_host
                        label = f"Open linked asset {target.display_name}"
                    button = next(element for element in host.descendants()
                                  if element._props.get("aria-label") == label)
                    self.dashboard.asset_filters = {"interesting": True, "enriched": True}
                    self.dashboard.record_scope_filters["assets"] = True
                    self.dashboard.search_query = "hide-everything"
                    listener = next(value for value in button._event_listeners.values() if value.type == "click")
                    with patch("app.app_gui.ui.run_javascript") as scroll:
                        button._handle_event({"listener_id": listener.id, "args": []})
                    row = self.dashboard._row_elements["assets"][target.id]
                    scroll.assert_called_once()
                    script = scroll.call_args.args[0]
                    self.assertIn(f"getHtmlElement({row.id})", script)
                    self.assertIn("requestAnimationFrame", script)
                    self.assertIn("scrollIntoView", script)
                    self.assertIn("block: 'start'", script)
                    self.assertEqual(self.dashboard.active_view, "assets")
                    self.assertEqual(self.dashboard.selected_asset_id, target.id)
                    self.assertEqual(self.dashboard.asset_page_index, 1)
                    self.assertIn(target.id, self.dashboard._row_elements["assets"])
                    self.assertFalse(any(self.dashboard.asset_filters.values()))
                    self.assertEqual(self.dashboard.search_query, "")
                    self.assertFalse(self.dashboard.record_scope_filters["assets"])

    async def test_domain_and_host_names_match_across_assets_and_evidence(self):
        root = self.asset("example.co.uk", AssetKind.DOMAIN)
        host = self.asset("api.example.co.uk", AssetKind.DOMAIN)
        deeper = self.asset("deep.api.example.co.uk", AssetKind.DOMAIN)
        with self.client:
            self.render_assets()
            records = {record["id"]: record for record in self.dashboard.asset_records()}
            self.assertEqual(records[root.id]["type"], "DOMAIN")
            for asset in (host, deeper):
                self.assertEqual(records[asset.id]["type"], "HOST")
                self.assertEqual(self.dashboard.evidence_node_record(asset.id)["kind"], "HOST")
                self.assertEqual(self.store.get_asset(asset.id).id, asset.id)
            self.assertEqual(self.dashboard.evidence_node_record(root.id)["kind"], "DOMAIN")
            self.dashboard.search_query = "host"
            self.assertEqual({record["id"] for record in self.dashboard.filtered_asset_records()}, {host.id, deeper.id})
            self.dashboard.search_query = "domain"
            self.assertEqual({record["id"] for record in self.dashboard.filtered_asset_records()}, {root.id})
            self.dashboard.send_assets_to_module("nmap", host.id)
            self.assertEqual(self.dashboard.direct_targets[self.dashboard.selected_module_id], "api.example.co.uk")
            self.assertEqual(records[host.id]["target_kind"], "domain")

    async def test_send_to_module_fills_configuration_without_starting_runs(self):
        url = self.asset("https://example.com:8443/path")
        domain = self.asset("example.com", AssetKind.DOMAIN)
        unrelated = self.asset("user@example.com", AssetKind.EMAIL)
        with self.client, patch.object(self.dashboard.execution_manager, "start", new_callable=AsyncMock) as start:
            self.render_assets()
            self.dashboard.selected_asset_ids = {url.id, domain.id, unrelated.id}
            selected_module = self.dashboard.selected_module_id
            self.dashboard.send_assets_to_module("nmap")
            self.assertEqual(self.dashboard.selected_module_id, selected_module)
            self.assertEqual(self.dashboard.active_view, "assets")
            self.dashboard.selected_asset_ids = {url.id, domain.id}
            self.dashboard.send_assets_to_module("nmap")
            self.assertEqual(self.dashboard.selected_module.adapter, "nmap")
            self.assertEqual(self.dashboard.direct_targets[self.dashboard.selected_module_id], "example.com")
            self.assertEqual(self.dashboard.active_project_id, self.project.id)
            self.assertEqual(self.dashboard.active_view, "launchpad")
            self.dashboard.send_assets_to_module("ffuf", url.id)
            self.assertEqual(self.dashboard.selected_module.adapter, "nmap")
            self.dashboard.selected_asset_ids = {url.id}
            self.dashboard.send_assets_to_module("ffuf", url.id)
            self.assertEqual(self.dashboard.selected_module.adapter, "ffuf")
            self.assertEqual(self.dashboard.direct_targets[self.dashboard.selected_module_id], "https://example.com:8443/path")
            start.assert_not_awaited()
            before = self.dashboard.direct_targets[self.dashboard.selected_module_id]
            self.dashboard.send_assets_to_module("ffuf", unrelated.id)
            self.assertEqual(self.dashboard.direct_targets[self.dashboard.selected_module_id], before)

    async def test_ffuf_review_is_required_and_commands_are_per_url(self):
        request = self.request(("https://example.com/one", "https://example.com/two"))
        module_id = request.module.id
        self.dashboard.selected_module_id = module_id
        self.dashboard.module_config_values[module_id]["wordlist"] = dict(request.options)["wordlist"]
        self.dashboard.direct_targets[module_id] = "\n".join(target.value for target in request.context.selection.targets)
        with self.client, patch.object(self.dashboard.execution_manager, "start", new_callable=AsyncMock) as start:
            self.render_assets()
            await self.dashboard.launch_selected_module()
            start.assert_not_awaited()
            dialogs = [element for element in self.client.elements.values() if isinstance(element, ui.dialog) and element.value]
            self.assertEqual(len(dialogs), 1)
            dialog = dialogs[0]
            preview = next(element for element in dialog.descendants() if "workflow-command-text" in element.classes)
            self.assertIn("/one/FUZZ", preview.text)
            selector = next(element for element in dialog.descendants() if isinstance(element, ui.select))
            selector.set_value(1)
            self.assertIn("/two/FUZZ", preview.text)
            dialog.close()
            start.assert_not_awaited()

    async def test_reviewed_ffuf_batch_preserves_settings_and_preflights_every_request(self):
        request = self.request(("https://example.com/one", "https://example.com/two"))
        requests = ffuf_batch_requests(request)
        with self.client:
            dialog, button = ui.dialog(), ui.button("Start")
            with (patch.object(self.dashboard.execution_manager, "start", new_callable=AsyncMock) as start,
                  patch.object(self.dashboard, "_activate_run") as activate):
                start.side_effect = [SimpleNamespace(id="RUN-1"), SimpleNamespace(id="RUN-2")]
                await self.dashboard.start_ffuf_batch(requests, self.project.path, dialog, button)
                self.assertEqual(start.await_count, 2)
                for call, expected in zip(start.call_args_list, requests):
                    self.assertEqual(call.args, (expected, self.project.path))
                activate.assert_called_once_with(SimpleNamespace(id="RUN-2"))
                await self.dashboard.start_ffuf_batch(requests, self.project.path, dialog, button)
                self.assertEqual(start.await_count, 2)
            invalid = replace(requests[1], options=(("wordlist", str(self.root / "missing")),))
            with patch.object(self.dashboard.execution_manager, "start", new_callable=AsyncMock) as start:
                await self.dashboard.start_ffuf_batch((requests[0], invalid), self.project.path, ui.dialog(), ui.button("Start"))
                start.assert_not_awaited()

    async def test_ffuf_rechecks_scope_and_project_and_reports_partial_submission(self):
        request = self.request(("https://example.com/one", "https://example.com/two"))
        requests = ffuf_batch_requests(request)
        with self.client, patch.object(self.dashboard.execution_manager, "start", new_callable=AsyncMock) as start:
            self.dashboard.scope_enforced = True
            enforced = tuple(replace(item, context=replace(item.context, scope_enforced=True)) for item in requests)
            ScopeStore(self.project.path).add_rules((Target.parse("https://example.com/one"),), scope_status=ScopeStatus.DENIED)
            await self.dashboard.start_ffuf_batch(enforced, self.project.path, ui.dialog(), ui.button("Start"))
            start.assert_not_awaited()
            self.dashboard.scope_enforced = False
            self.dashboard.project_workspace.create("Other project")
            await self.dashboard.start_ffuf_batch(requests, self.project.path, ui.dialog(), ui.button("Start"))
            start.assert_not_awaited()
            self.dashboard.project_workspace.select(self.project.id)
            start.side_effect = [SimpleNamespace(id="RUN-1"), ExecutionError("fixture failure")]
            with patch.object(self.dashboard, "_activate_run") as activate, patch("app.app_gui.ui.notify") as notify:
                await self.dashboard.start_ffuf_batch(requests, self.project.path, ui.dialog(), ui.button("Start"))
                self.assertEqual(start.await_count, 2)
                activate.assert_called_once_with(SimpleNamespace(id="RUN-1"))
                self.assertIn("after 1 run(s)", notify.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
