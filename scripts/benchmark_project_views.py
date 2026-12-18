"""Synthetic, offline load benchmark. Run with the project's Python environment."""

from pathlib import Path
import argparse
import json
from tempfile import TemporaryDirectory
from time import perf_counter
from types import SimpleNamespace
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app_gui import DashboardUI
from nullbound_evidence import AssetKind, AssetReference, EvidencePipeline, EvidenceStore, ParsedRecord
from nullbound_scope import ScopeDocument, ScopeRule, ScopeStatus, Target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assets', type=int, default=5000, help='Number of synthetic URL assets')
    args = parser.parse_args()
    if args.assets < 1:
        parser.error('--assets must be positive')
    with TemporaryDirectory(prefix='nullbound-benchmark-') as root:
        store = EvidenceStore(Path(root))
        scope = ScopeDocument(rules=(ScopeRule(
            id='SC-0001', target=Target.parse('*.example.com'), scope_status=ScopeStatus.ALLOWED,
        ),))
        started = perf_counter()
        EvidencePipeline(store).ingest((ParsedRecord(
            AssetKind.URL, f'https://host{index % 100}.example.com/path{index}', 'httpx',
            run_id=f'RUN-{index % 20}', metadata={'status_code': 200, 'port': 443},
            related=(AssetReference(AssetKind.IPV4, f'192.0.2.{index % 200 + 1}', 'resolves_to'),),
        ) for index in range(args.assets)), scope=scope)
        results = {'ingestion_seconds': round(perf_counter() - started, 4)}

        def dashboard(store):
            ui = DashboardUI.__new__(DashboardUI)
            ui.project_workspace = SimpleNamespace(active_project_id='benchmark')
            ui.active_evidence_store = lambda: store
            ui.search_query = ''
            ui.record_scope_filters = {'assets': False}
            ui.asset_filters = {}
            ui.asset_sort_column = None
            ui.asset_sort_descending = False
            return ui

        def measure(name, action):
            started = perf_counter()
            action()
            results[name + '_ms'] = round((perf_counter() - started) * 1000, 2)

        def assets(ui, page=0):
            if hasattr(store, 'asset_view_page'):
                rows, _, _ = ui.active_evidence_store().asset_view_page(page_index=page)
                if rows:
                    ui.active_evidence_store().asset_related_details(rows[0]['id'])
            else:
                ui._asset_page(ui.filtered_asset_records(), page)

        ui = dashboard(store)
        measure('assets_first_load', lambda: assets(ui))
        measure('assets_next_page', lambda: assets(ui, 1))
        measure('assets_reopened', lambda: assets(dashboard(EvidenceStore(Path(root)))))
        measure('evidence_first_load', store.list_evidence_anchors)
        measure('evidence_search', lambda: store.list_evidence_anchors('path42'))
        measure('evidence_second_search', lambda: store.list_evidence_anchors('path43'))
        anchor = store.list_evidence_anchors()[0]
        measure('evidence_bucket', lambda: store.list_evidence_anchor_assets(anchor.id, 'urls'))
        print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
