"""Regressions for bounded asset queries and transactional derived caches."""

from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nullbound_evidence import (
    AssetKind, AssetReference, EvidencePipeline, EvidenceStore, FindingSeverity, ParsedFinding, ParsedRecord,
)
from nullbound_evidence.database import MIGRATIONS, DATABASE_SCHEMA_VERSION
from nullbound_scope import ScopeDocument, ScopeRule, ScopeStatus, Target


class ProjectViewTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name)
        self.store = EvidenceStore(self.path)
        self.scope = ScopeDocument(rules=(ScopeRule(
            id='SC-0001', target=Target.parse('*.example.com'), scope_status=ScopeStatus.ALLOWED,
        ),))
        self.pipeline = EvidencePipeline(self.store)

    def ingest(self, count=12):
        self.pipeline.ingest(tuple(ParsedRecord(
            AssetKind.URL, f'https://host{index}.example.com/path', 'httpx',
            metadata={'status_code': 200, 'port': 443, 'notes': '100% literal_under_score'},
            run_id=f'RUN-{index % 2}', related=(AssetReference(
                AssetKind.IPV4, '192.0.2.1', 'resolves_to'),),
        ) for index in range(count)), scope=self.scope)

    def test_pages_sort_each_interesting_group_and_clamp_without_details(self):
        self.ingest()
        urls = tuple(asset for asset in self.store.list_assets() if asset.kind is AssetKind.URL)
        self.store.set_assets_interesting(tuple(asset.id for asset in urls if 'host2.' in asset.normalized_key or 'host10.' in asset.normalized_key), True)
        with patch.object(self.store, 'asset_related_details', side_effect=AssertionError('eager details')):
            first, total, index = self.store.asset_view_page(sort_column='name', page_size=3)
            self.assertEqual(total, 25)
            self.assertEqual(index, 0)
            self.assertEqual([row['name'] for row in first[:2]], ['https://host2.example.com/path', 'https://host10.example.com/path'])
            self.assertNotIn('ips', first[0])
            reverse, _, _ = self.store.asset_view_page(sort_column='name', descending=True, page_size=3)
            self.assertEqual([row['id'] for row in reverse[:2]], [first[1]['id'], first[0]['id']])
            last, _, index = self.store.asset_view_page(page_index=9999, page_size=3)
            self.assertEqual(index, 8)
            self.assertEqual(len(last), 1)
        ids = self.store.asset_view_ids(sort_column='name')
        self.assertEqual(len(ids), total)
        for position, asset_id in enumerate(ids):
            self.assertEqual(self.store.asset_view_position(asset_id, sort_column='name'), position)
        self.assertIsNone(self.store.asset_view_position('missing'))

    def test_all_sql_sort_columns_match_existing_display_sort_and_search(self):
        from app_gui import DashboardUI
        from types import SimpleNamespace
        self.ingest()
        self.pipeline.ingest((
            ParsedRecord(AssetKind.DOMAIN, 'outside.invalid', 'zeta', metadata={'ports': '10/tcp'}),
            ParsedRecord(AssetKind.DOMAIN, 'example.com', 'alpha2', metadata={'ports': '2/tcp'}),
        ), scope=self.scope)
        ids = self.store.asset_view_ids()
        self.store.set_assets_interesting((ids[0], ids[3], ids[-1]), True)
        dashboard = DashboardUI.__new__(DashboardUI)
        dashboard.project_workspace = SimpleNamespace(active_project_id='test')
        dashboard.active_evidence_store = lambda: self.store
        dashboard.asset_filters = {}
        dashboard.record_scope_filters = {'assets': False}
        dashboard.search_query = ''
        for column in ('type', 'name', 'relations', 'ports', 'scope', 'source'):
            dashboard.asset_sort_column = column
            for descending in (False, True):
                dashboard.asset_sort_descending = descending
                with self.subTest(column=column, descending=descending):
                    expected = tuple(row['id'] for row in dashboard.filtered_asset_records())
                    self.assertEqual(self.store.asset_view_ids(sort_column=column, descending=descending), expected)
        for query in ('HOST', 'DOMAIN', '192.0.2.1', 'host2.example.com', '100%', '_under_', 'RUN-1', 'REVIEW'):
            dashboard.search_query = query
            with self.subTest(query=query):
                self.assertEqual(set(self.store.asset_view_ids(query=query)),
                                 {row['id'] for row in dashboard.filtered_asset_records()})

    def test_scope_enriched_search_and_selection_compose(self):
        self.ingest(3)
        rows, _, _ = self.store.asset_view_page(enriched=True, scope=True)
        self.assertEqual(len(rows), 6)  # URL and exact host both have proved ports.
        self.assertTrue(all(row['relations'] != '0' and row['ports'] == '443/tcp' for row in rows))
        self.store.set_assets_interesting((rows[0]['id'], rows[-1]['id']), True)
        ids = self.store.asset_view_ids(enriched=True, scope=True, interesting=True)
        self.assertEqual(set(ids), {rows[0]['id'], rows[-1]['id']})
        self.assertEqual(self.store.asset_view_selected_count(set(ids) | {'missing'}, enriched=True, scope=True), 2)
        self.assertEqual(self.store.asset_view_page(scope=None)[1], 1)
        self.assertEqual(self.store.asset_view_page(query='100% literal_under_score')[1], 3)
        self.assertEqual(self.store.asset_view_page(query='definitely_missing%')[1], 0)
        self.assertEqual(self.store.asset_view_page(query='DOMAIN')[1], 0)
        self.assertEqual(self.store.asset_view_page(query='HOST')[1], 7)  # URL names and the related IP are searchable too.
        # Related names remain searchable although they are no longer eagerly loaded.
        ip = next(asset for asset in self.store.list_assets() if asset.kind is AssetKind.IPV4)
        self.assertIn(ip.id, self.store.asset_view_ids(query='host1.example.com'))
        details = self.store.asset_related_details(ip.id)
        self.assertEqual(details['ips'], '')
        self.assertIn('https://host1.example.com/path', details['urls'])

    def test_network_cache_survives_reopen_labels_scope_findings_and_batch_writes(self):
        self.ingest(2)
        self.store.asset_view_page()
        other = EvidenceStore(self.path)
        asset = next(asset for asset in other.list_assets() if asset.kind is AssetKind.URL)
        token = self.store.view_token('network', 'asset_identity', 'evidence_records', 'relationships')
        with patch.object(other, 'list_asset_network_summaries', side_effect=AssertionError('network replay')):
            other.set_assets_interesting((asset.id,), True)
            other.sync_scope(ScopeDocument())
            other.put_finding(ParsedFinding(title='Fixture', source='fixture', severity=FindingSeverity.INFO), asset.id)
            batch = other.begin_batch('fixture', 'fixture')
            other.finish_batch(batch)
            page, _, _ = other.asset_view_page()
            self.assertEqual(page[0]['interesting'], 'INTERESTING')
            self.assertEqual(page[0]['scope'], 'REVIEW')
        self.assertEqual(token, self.store.view_token('network', 'asset_identity', 'evidence_records', 'relationships'))
        self.pipeline.ingest((ParsedRecord(AssetKind.URL, asset.normalized_key, 'httpx', metadata={'status_code': 200, 'port': 8443}),))
        with patch.object(other, 'list_asset_network_summaries', wraps=other.list_asset_network_summaries) as summarize:
            page, _, _ = other.asset_view_page()
            self.assertIn('8443/tcp', next(row['ports'] for row in page if row['id'] == asset.id))
            other.asset_view_page()
            self.assertEqual(summarize.call_count, 1)

    def test_cache_calculation_allows_writes_and_retries_a_changed_snapshot(self):
        self.ingest(1)
        asset = next(asset for asset in self.store.list_assets() if asset.kind is AssetKind.URL)
        other = EvidenceStore(self.path)
        summarize = self.store.list_asset_network_summaries
        calls = 0
        def interleaved(assets, *, connection=None):
            nonlocal calls
            calls += 1
            if calls == 1:
                # This write would time out if the calculation held a write lock.
                EvidencePipeline(other).ingest((ParsedRecord(
                    AssetKind.URL, asset.normalized_key, 'httpx',
                    metadata={'status_code': 200, 'port': 8443},
                ),))
            return summarize(assets, connection=connection)
        with patch.object(self.store, 'list_asset_network_summaries', side_effect=interleaved):
            page, _, _ = self.store.asset_view_page()
        self.assertEqual(calls, 2)
        row = next(row for row in page if row['id'] == asset.id)
        self.assertEqual(row['ports'], '443/tcp, 8443/tcp')
        with patch.object(self.store, 'list_asset_network_summaries', side_effect=AssertionError('stale stamp')):
            self.store.asset_view_page()

    def test_revision_and_cache_failures_roll_back_atomically(self):
        self.ingest(1)
        before = self.store.view_token('assets', 'labels', 'relationships')
        with self.assertRaises(RuntimeError), self.store.transaction() as connection:
            connection.execute('UPDATE assets SET interesting = 1')
            raise RuntimeError('rollback')
        self.assertEqual(before, self.store.view_token('assets', 'labels', 'relationships'))
        with patch.object(self.store, 'list_asset_network_summaries', side_effect=RuntimeError('failed build')):
            with self.assertRaisesRegex(RuntimeError, 'failed build'):
                self.store.asset_view_page()
        with self.store.database.read() as connection:
            self.assertEqual(connection.execute('SELECT COUNT(*) FROM view_cache_versions').fetchone()[0], 0)
            self.assertEqual(connection.execute('SELECT COUNT(*) FROM asset_network_cache').fetchone()[0], 0)
        self.assertGreater(self.store.asset_view_page()[1], 0)

    def test_relation_counts_refresh_for_other_store_changes_and_deletes(self):
        self.ingest(1)
        self.store.asset_view_page()
        other = EvidenceStore(self.path)
        url = next(asset for asset in other.list_assets() if asset.kind is AssetKind.URL)
        ip = next(asset for asset in other.list_assets() if asset.kind is AssetKind.IPV4)
        other.put_relationship('asset', url.id, 'asset', ip.id, 'another-proof')
        # Several proofs and a self-link must not inflate unique neighbors.
        other.put_relationship('asset', url.id, 'asset', url.id, 'self')
        rows, _, _ = self.store.asset_view_page()
        self.assertEqual(next(row['relations'] for row in rows if row['id'] == url.id), '2')
        with other.transaction() as connection:
            connection.execute('DELETE FROM assets WHERE id = ?', (ip.id,))
        rows, _, _ = self.store.asset_view_page()
        self.assertEqual(next(row['relations'] for row in rows if row['id'] == url.id), '1')
        self.assertEqual(self.store.asset_related_details(url.id)['ips'], '')

    def test_evidence_search_reuses_metrics_and_invalidates_relevant_changes_only(self):
        self.ingest(4)
        with patch.object(self.store, '_load_evidence_anchors', wraps=self.store._load_evidence_anchors) as load:
            anchors = self.store.list_evidence_anchors()
            self.assertEqual(self.store.list_evidence_anchors('path'), (anchors[0],))
            self.store.list_evidence_anchors('host1')
            self.store.list_evidence_anchors('host1')
            self.assertEqual(load.call_count, 1)
            self.store.set_assets_interesting((self.store.list_assets()[0].id,), True)
            self.store.finish_batch(self.store.begin_batch('fixture', 'fixture'))
            self.store.list_evidence_anchors('HOST')
            self.assertEqual(load.call_count, 1)
            self.store.put_finding(ParsedFinding(title='Fixture', source='fixture', severity=FindingSeverity.INFO), self.store.list_assets()[0].id)
            self.store.list_evidence_anchors()
            self.assertEqual(load.call_count, 2)

    def test_large_id_selection_is_batched_and_existing_order_is_preserved(self):
        self.ingest(510)
        ids = self.store.asset_view_ids()
        self.assertGreater(len(ids), 1000)
        self.assertEqual(self.store.asset_view_selected_count(set(ids)), len(ids))
        requested = tuple(reversed(ids)) + ('missing', ids[0])
        self.assertEqual(tuple(asset.id for asset in self.store.get_assets(requested)), tuple(reversed(ids)))

    def test_query_plans_use_bucket_and_count_indexes(self):
        self.ingest(2)
        queries = []
        connect = self.store.database._connect
        def traced():
            connection = connect()
            connection.set_trace_callback(queries.append)
            return connection
        with patch.object(self.store.database, '_connect', side_effect=traced):
            anchor = self.store.list_evidence_anchors()[0]
            self.store.list_evidence_anchor_assets(anchor.id, 'urls')
        query = next(sql for sql in queries if 'AS evidence_count' in sql)
        with self.store.database.read() as connection:
            plan = '\n'.join(str(row[3]) for row in connection.execute('EXPLAIN QUERY PLAN ' + query))
        self.assertIn('assets_anchor_page', plan)
        self.assertIn('findings_asset', plan)
        self.assertIn('relationships_target', plan)
        self.assertNotIn('SCAN r', plan)

    def test_version_two_upgrade_preserves_assets_and_labels(self):
        path = self.path / 'old'
        path.mkdir()
        with closing(sqlite3.connect(path / 'project.db')) as connection, connection:
            for version, statements in MIGRATIONS:
                if version > 2:
                    continue
                for statement in statements:
                    connection.execute(statement)
            connection.execute('PRAGMA user_version = 2')
            connection.execute("""INSERT INTO assets VALUES (
                'AS-OLD', 'domain', 'Example.com', 'example.com', 1, '[]', 'Example.com',
                'unmatched', 'unknown', 1, NULL, '{"notes":"keep"}', 'first', 'last', 1)""")
        old = EvidenceStore(path)
        row = old.asset_view_page()[0][0]
        self.assertEqual((row['id'], row['interesting'], row['notes']), ('AS-OLD', 'INTERESTING', 'keep'))
        with old.database.read() as connection:
            self.assertEqual(connection.execute('PRAGMA user_version').fetchone()[0], DATABASE_SCHEMA_VERSION)
            self.assertEqual(connection.execute('PRAGMA foreign_key_check').fetchall(), [])


if __name__ == '__main__':
    unittest.main()
