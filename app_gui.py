"""Interactive NiceGUI shell for the NullBound launchpad."""

from __future__ import annotations

import asyncio
from contextlib import nullcontext
from dataclasses import replace
from functools import partial
import json
from pathlib import Path
import re
import shlex
import sqlite3

from nicegui import events, ui
from app_config import AppConfig
from settings.app_settings import OperatorSettingsStore, THEME_NAMES
from nullbound_evidence import EvidenceStore, FindingState, asset_kind_label
from nullbound_modules import (
    WEB_DISCOVERY_PROFILES,
    WEB_DISCOVERY_ID,
    WEB_ENUMERATION_ID,
    WebDiscoveryModule,
    WebEnumerationModule,
    builtin_stage_profiles,
    register_stage_profiles,
)
from nullbound_modules.asset_handoff import asset_module_targets, ffuf_batch_requests
from nullbound_execution import (
    SECLISTS_PASSWORD_ROOT, SECLISTS_WEB_CONTENT_ROOT, ExecutionError,
    ExecutionManager, ProxyConfig, RunEvent, RunManifest, RunRequest, ToolHealth,
    discover_ffuf_wordlists, discover_password_wordlists,
)
from nullbound_execution.arguments import parse_additional_arguments
from nullbound_projects import Project, ProjectStore, ProjectValidationError, ProjectWorkspace
from nullbound_projects.picker import LocalDirectoryPicker
from nullbound_scope import (
    ExecutionContext,
    OwnershipConfidence,
    ScopeRule,
    ScopeStatus,
    ScopeStore,
    ScopeValidationError,
    Target,
    TargetKind,
    TargetSelection,
    evaluate_targets,
)
from recon_modules import (
    ModuleCatalog, ModuleDefinition, ScanProfile, load_default_catalog,
)


# Shared static resources. Module data is intentionally loaded per page below so
# definitions.json changes become visible on the next browser refresh.
STYLESHEET = Path(__file__).with_name("styles.css")
ESCAPE_KEY_BEHAVIOR = """
<script>
(() => {
  if (window.__nullboundEscapeBlurInstalled) return;
  window.__nullboundEscapeBlurInstalled = true;
  document.addEventListener('keydown', event => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      document.querySelector('.command-search-input input')?.focus();
      event.preventDefault();
      event.stopImmediatePropagation();
      return;
    }
    if (event.key !== 'Escape') return;
    const active = document.activeElement;
    const writable = active?.matches(
      'input:not([readonly]):not([disabled]), textarea:not([readonly]):not([disabled]), [contenteditable="true"]'
    );
    if (writable) {
      active.blur();
      event.preventDefault();
      event.stopImmediatePropagation();
      return;
    }

    // Dialogs opt into Escape dismissal by marking their visible close control.
    const closeButton = [...document.querySelectorAll('[data-escape-close="true"]')]
      .filter(button => button.getClientRects().length > 0).at(-1);
    if (!closeButton) return;
    closeButton.click();
    event.preventDefault();
    event.stopImmediatePropagation();
  }, true);
})();
</script>
"""
# Navigation is data-driven: each entry defines its icon, label, view ID, and badge.
NAV_ITEMS = (
    ("grid_view", "Launchpad", "launchpad", ""),
    ("flag", "Findings", "findings", ""),
    ("language", "Assets", "assets", ""),
    ("link", "Evidence", "evidence", ""),
    ("gpp_good", "Scope", "scope", ""),
    ("terminal", "Runs", "runs", ""),
)

VIEW_NAMES = {
    "runs": "Runs",
    "settings": "Settings",
    "findings": "Findings",
    "assets": "Assets",
    "evidence": "Evidence",
    "scope": "Scope",
}

FUNCTIONAL_VIEWS = {"launchpad", "findings", "assets", "evidence", "scope", "runs"}
ASSET_PAGE_SIZE = 50
RECORD_PAGE_SIZE = 50
EVIDENCE_CHILD_PAGE_SIZE = 50
EVIDENCE_LINK_LIMIT = 25
EVIDENCE_BUCKETS = (
    ("hostnames", "HOSTS", "language"),
    ("addresses", "ADDRESSES", "dns"),
    ("services", "SERVICES", "settings_ethernet"),
    ("urls", "URLS", "link"),
    ("other", "OTHER", "account_tree"),
)
CONSOLE_MAX_LINES = 5000
CONSOLE_TAIL_BYTES = 2_000_000
SCOPE_FILTER_LABELS = {
    False: "ALL ITEMS",
    True: "IN SCOPE ONLY",
    None: "OUT OF SCOPE ONLY",
}
SETTINGS_SECTIONS = (
    ("tune", "General", "general"),
    ("folder_open", "Projects", "projects"),
    ("swap_horiz", "Proxy", "proxy"),
    ("extension", "Modules", "modules"),
    ("palette", "Appearance", "appearance"),
)


# Small wrapper used to keep icon creation consistent throughout the UI.
def icon(name: str, classes: str = "") -> None:
    ui.icon(name).classes(classes)


class DashboardUI:
    """Owns per-page UI state and redraws the affected regions."""

    # State and application bootstrap.
    def __init__(
        self,
        project_store: ProjectStore | None = None,
        app_config: AppConfig | None = None,
        execution_manager: ExecutionManager | None = None,
        module_catalog: ModuleCatalog | None = None,
        settings_store: OperatorSettingsStore | None = None,
        project_workspace: ProjectWorkspace | None = None,
    ) -> None:
        self.app_config = app_config or AppConfig()
        self.settings_store = settings_store or OperatorSettingsStore()
        self.active_view = "launchpad"
        # NiceGUI creates this controller for each page load. Re-reading the
        # catalog here makes a normal browser refresh the explicit reload point.
        self.module_catalog = module_catalog or load_default_catalog()
        register_stage_profiles(self.module_catalog)
        modules = self.module_catalog.modules
        if not modules:
            raise ValueError("module catalog must contain at least one module")
        self.selected_module_id = "04"
        if all(module.id != self.selected_module_id for module in modules):
            self.selected_module_id = modules[0].id
        self.selected_finding_id: str | None = None
        self.selected_asset_id: str | None = None
        self.selected_evidence_id: str | None = None
        self.selected_evidence_anchor_id: str | None = None
        self.expanded_evidence_anchor_id: str | None = None
        self.expanded_evidence_bucket: str | None = None
        self.expanded_evidence_asset_id: str | None = None
        self.evidence_bucket_page_index = 0
        self.selected_scope_id: str | None = None
        self.selected_run_id: str | None = None
        self.selected_asset_ids: set[str] = set()
        self._asset_selection_project_id: str | None = None
        self.asset_filters = {"enriched": False, "interesting": False}
        self.asset_sort_column: str | None = None
        self.asset_sort_descending = False
        self.asset_page_index = 0
        self.record_page_indexes = {
            "findings": 0,
            "evidence": 0,
            "scope": 0,
            "runs": 0,
        }
        self._project_record_cache: dict[
            str, tuple[object, tuple[dict[str, object], ...]]
        ] = {}
        self._visible_record_sets: dict[str, tuple[dict[str, object], ...]] = {}
        self._row_elements: dict[str, dict[str, object]] = {}
        self.record_scope_filters: dict[str, bool | None] = {
            "assets": False,
            "findings": False,
            "runs": False,
        }
        self.finding_severity_filter = "all"
        self.scope_decision_filter = "ALL"
        self.target_modes = {module.id: "direct" for module in modules}
        self.direct_targets = {module.id: "" for module in modules}
        self.selected_profiles = {module.id: module.default_profile.name for module in modules}
        self.ffuf_wordlists = discover_ffuf_wordlists()
        self.password_wordlists = discover_password_wordlists()
        default_ffuf_wordlist = str(self.ffuf_wordlists[0]) if self.ffuf_wordlists else ""
        default_password_wordlist = (
            str(self.password_wordlists[0]) if self.password_wordlists else ""
        )
        self.module_config_values = {
            module.id: {field.id: "" for field in module.config_fields} for module in modules
        }
        for module in modules:
            if module.adapter == "ffuf" and "wordlist" in self.module_config_values[module.id]:
                self.module_config_values[module.id]["wordlist"] = default_ffuf_wordlist
            if module.adapter == "brutepyweb" and "password_file" in self.module_config_values[module.id]:
                self.module_config_values[module.id]["password_file"] = default_password_wordlist
        self.selected_target_sets: dict[str, str] = {}
        self.additional_arguments = {module.id: "" for module in modules}
        self.selected_discovery_scope_ids: tuple[str, ...] = ()
        self.selected_discovery_profile_id = "standard"
        self.web_discovery_timeout = ""
        self.web_discovery_running = False
        self._discovery_scope_project_id: str | None = None
        self.selected_enumeration_chain_id = "quick"
        self.selected_enumeration_scope_id: str | None = None
        self.web_enumeration_wordlist = default_ffuf_wordlist
        self.web_enumeration_depth = "2"
        self.web_enumeration_timeout = ""
        self.web_enumeration_running = False
        self._enumeration_scope_project_id: str | None = None
        self._ffuf_wordlist_project_id: str | None = None
        self._password_wordlist_project_id: str | None = None
        self.search_query = ""
        self.console_minimized = False
        self.console_fullscreen = False
        self.console_wrap = True
        self.inspector_collapsed = False
        self.navigation_collapsed = False
        self.scope_enforced = False
        self.settings_open = False
        self.settings_section = "general"
        self.settings_module_id = modules[0].id
        self.settings_profile_index = 0
        self.settings_profile_drafts: dict[str, list[dict[str, object]]] = {}
        self.settings_module_edits: dict[str, dict[str, str]] = {}
        self.module_health: dict[str, ToolHealth] = {}
        self.run_state_filter = "ALL"
        self._pending_project: tuple[str, Path] | None = None
        settings = self.settings_store.settings
        self.execution_manager = execution_manager or ExecutionManager(
            max_concurrent=settings.max_concurrent_runs,
            preserve_incomplete_artifacts=settings.preserve_incomplete_artifacts,
        )
        self.web_discovery_module = WebDiscoveryModule(
            self.execution_manager, self.module_catalog
        )
        self.web_enumeration_module = WebEnumerationModule(
            self.execution_manager, self.module_catalog
        )
        self.project_workspace = project_workspace or ProjectWorkspace(
            project_store or ProjectStore(), restore_tabs=settings.restore_project_tabs,
        )
        self._reset_ffuf_wordlist_defaults()
        self._reset_password_wordlist_defaults()
        self._ffuf_wordlist_project_id = self.active_project_id
        self._password_wordlist_project_id = self.active_project_id
        self.evidence_stores: dict[Path, EvidenceStore] = {}
        self.evidence_scope_versions: dict[Path, tuple[int, int] | None] = {}
        for project in self.project_workspace.open_projects:
            self.execution_manager.recover_incomplete((project.path,))
            evidence_store = EvidenceStore(project.path)
            evidence_store.recover_incomplete()
            scope_store = ScopeStore(project.path)
            evidence_store.sync_scope(scope_store.load())
            key = project.path.resolve()
            self.evidence_stores[key] = evidence_store
            self.evidence_scope_versions[key] = (
                (scope_store.path.stat().st_mtime_ns, scope_store.path.stat().st_size)
                if scope_store.path.exists() else None
            )
        self.active_run_id: str | None = None
        self._run_unsubscribe = None
        self._workspace_unsubscribe = None
        self._last_evidence_refresh: tuple[str, str] | None = None
        self._pending_run_output: list[str] = []
        self._running_module_runs = {
            run.id: run.module_id
            for run in self.execution_manager.list_runs(tuple(project.path for project in self.projects))
            if not run.state.terminal
        }
        self.module_state_labels: dict[str, object] = {}
        self._client = None

    # Resolve the selected ID through the module catalog instead of duplicating data.
    @property
    def selected_module(self) -> ModuleDefinition:
        return self.module_catalog.get(self.selected_module_id)

    @property
    def projects(self) -> list[Project]:
        """Currently open project tabs supplied by the project workspace layer."""
        return self.project_workspace.open_projects

    @property
    def active_project_id(self) -> str | None:
        return self.project_workspace.active_project_id

    @property
    def active_project(self) -> Project | None:
        return next(
            (project for project in self.projects if project.id == self.active_project_id), None
        )

    @property
    def proxy_enabled(self) -> bool:
        return self.settings_store.settings.proxy_enabled

    def proxy_config(self) -> ProxyConfig | None:
        settings = self.settings_store.settings
        if not settings.proxy_enabled:
            return None
        return ProxyConfig(
            settings.proxy_protocol,
            settings.proxy_host,
            settings.proxy_port,
            settings.proxy_ca_certificate,
        )

    def project_wordlist_root(self, purpose: str) -> Path | None:
        project = self.active_project
        if project is None:
            return None
        settings = self.settings_store.settings
        relative = (
            settings.password_wordlist_directory
            if purpose == "password" else settings.web_wordlist_directory
        )
        root = (project.path / relative).resolve(strict=False)
        project_root = project.path.resolve(strict=False)
        if project_root not in root.parents:
            raise ValueError("wordlist directory escapes the active project")
        root.mkdir(parents=True, exist_ok=True)
        return root

    def active_evidence_store(self) -> EvidenceStore | None:
        project = self.active_project
        if project is None:
            return None
        key = project.path.resolve()
        store = self.evidence_stores.get(key)
        if store is None:
            store = EvidenceStore(key)
            self.evidence_stores[key] = store
        scope_store = ScopeStore(project.path)
        try:
            stat = scope_store.path.stat()
            scope_version: tuple[int, int] | None = (stat.st_mtime_ns, stat.st_size)
        except FileNotFoundError:
            scope_version = None
        if key not in self.evidence_scope_versions or self.evidence_scope_versions[key] != scope_version:
            store.sync_scope(scope_store.load())
            self.evidence_scope_versions[key] = scope_version
        return store

    def _cached_project_records(
        self,
        view_id: str,
        store: EvidenceStore,
        loader,
    ) -> tuple[dict[str, object], ...]:
        """Reuse immutable view adapters until the project database changes."""
        dependencies = {
            "assets": ("assets", "labels", "asset_scope", "evidence_records", "relationships"),
            "evidence": ("assets", "asset_scope", "evidence_records", "relationships"),
            "evidence_anchors": ("assets", "asset_scope", "evidence_records", "findings", "scope_rules"),
            "findings": ("assets", "asset_scope", "findings"),
            "scope": ("scope_rules",),
        }
        token = (self.active_project_id, store.view_token(*dependencies[view_id]))
        cache = getattr(self, "_project_record_cache", {})
        cached = cache.get(view_id)
        if cached is not None and cached[0] == token:
            return cached[1]
        records = tuple(loader())
        cache[view_id] = (token, records)
        self._project_record_cache = cache
        return records

    def _invalidate_project_record_cache(self, *view_ids: str) -> None:
        cache = getattr(self, "_project_record_cache", {})
        if view_ids:
            for view_id in view_ids:
                cache.pop(view_id, None)
        else:
            cache.clear()

    @staticmethod
    def _scope_label(value: str) -> str:
        return {
            "allowed": "ALLOWED", "denied": "DENIED", "review": "REVIEW",
            "unmatched": "REVIEW",
        }.get(value, value.upper())

    def asset_records(self) -> tuple[dict[str, str], ...]:
        store = self.active_evidence_store()
        if store is None:
            return ()

        def load() -> tuple[dict[str, str], ...]:
            # Interactive tables use database pages; keep full reads explicit.
            records = []
            page_index = 0
            while True:
                page, total, _ = store.asset_view_page(page_index=page_index, page_size=200)
                records.extend({**record, **store.asset_related_details(record["id"])} for record in page)
                if len(records) >= total:
                    return tuple(records)
                page_index += 1

        return self._cached_project_records("assets", store, load)

    def _asset_view_filters(self) -> dict[str, object]:
        filters = getattr(self, "asset_filters", {})
        return {
            "query": self.search_query, "scope": self._scope_filter_state("assets"),
            "enriched": filters.get("enriched", False), "interesting": filters.get("interesting", False),
            "sort_column": self.asset_sort_column, "descending": self.asset_sort_descending,
        }

    def filtered_asset_records(self) -> tuple[dict[str, str], ...]:
        records = self._filter_records_by_scope(
            self.asset_records(), self._scope_filter_state("assets")
        )
        filters = getattr(self, "asset_filters", {})
        if filters.get("enriched"):
            records = tuple(record for record in records if record.get("relations") != "0" and all(
                str(record.get(key) or "").strip() not in {"", "—", "-", "None", "null", "[]", "{}"}
                for key in ("type", "name", "relations", "ports", "scope", "source")
            ))
        if filters.get("interesting"):
            records = tuple(record for record in records if record.get("interesting"))
        query = self.search_query.strip().casefold()
        if query:
            records = tuple(
                record for record in records
                if query in " ".join(str(value) for key, value in record.items() if key != "target_kind").casefold()
            )
        if column := getattr(self, "asset_sort_column", None):
            # Numeric groups use length so long discovered URLs cannot exceed integer limits.
            records = tuple(sorted(
                records,
                key=lambda record: tuple(
                    (len(part.lstrip("0")), part.lstrip("0")) if index % 2 else part
                    for index, part in enumerate(re.split(r"([0-9]+)", str(record.get(column) or "").casefold()))
                ),
                reverse=self.asset_sort_descending,
            ))
        return tuple(sorted(records, key=lambda record: not bool(record.get("interesting"))))

    def finding_records(self) -> tuple[dict[str, str], ...]:
        store = self.active_evidence_store()
        if store is None:
            return ()

        def load() -> tuple[dict[str, str], ...]:
            scopes = store.list_finding_scopes()
            return tuple({
                "id": finding.id, "severity": finding.severity.value, "title": finding.title,
                "asset": finding.asset_name or "—", "source": finding.source,
                "scope": self._scope_label(scopes.get(finding.id, "unmatched")),
                "confidence": finding.confidence, "seen": finding.last_seen_at,
                "location": finding.location, "description": finding.description,
                "evidence": finding.evidence, "recommendation": finding.recommendation,
                "state": finding.state.value,
                "password": str(finding.metadata.get("password", "")),
            } for finding in store.list_findings(include_denied=True))

        return self._cached_project_records("findings", store, load)  # type: ignore[return-value]

    def filtered_finding_records(
        self,
        severity: str | None = None,
    ) -> tuple[dict[str, str], ...]:
        records = self._filter_records_by_scope(
            self.finding_records(), self._scope_filter_state("findings")
        )
        query = self.search_query.strip().casefold()
        if query:
            records = tuple(
                record for record in records
                if query in " ".join(record.values()).casefold()
            )
        selected_severity = (
            getattr(self, "finding_severity_filter", "all")
            if severity is None else severity
        )
        if selected_severity != "all":
            records = tuple(
                record for record in records
                if record["severity"] == selected_severity
            )
        return records

    def _scope_filter_state(self, view_id: str) -> bool | None:
        return getattr(self, "record_scope_filters", {}).get(view_id, False)

    @staticmethod
    def _filter_records_by_scope(
        records: tuple[dict[str, object], ...],
        state: bool | None,
    ) -> tuple[dict[str, object], ...]:
        if state is False:
            return records
        in_scope = state is True
        return tuple(
            record for record in records
            if (record.get("scope") == "ALLOWED") is in_scope
        )

    def evidence_node_records(self) -> tuple[dict[str, object], ...]:
        store = self.active_evidence_store()
        if store is None:
            return ()

        def load() -> tuple[dict[str, object], ...]:
            counts = store.list_evidence_node_counts()
            return tuple({
                "id": asset.id, "kind": asset_kind_label(asset.kind, asset.normalized_key),
                "identifier": asset.display_name,
                "scope": "IN SCOPE" if asset.scope.value == "allowed" else "REVIEW REQUIRED",
                "scope_anchor": asset.matched_rule_id or "NO MATCHED RULE",
                "relations": f"{counts.get(asset.id, (0, 0))[1]:02d}",
                "artifact_count": f"{counts.get(asset.id, (0, 0))[0]:02d}",
                "updated": asset.last_seen_at,
                "search_context": "Normalized evidence node with retained raw observations and provenance.",
            } for asset in store.list_assets())

        return self._cached_project_records("evidence", store, load)

    def evidence_anchor_records(self) -> tuple[dict[str, object], ...]:
        """Return bounded top-level Evidence rows grouped by scope anchor."""
        store = self.active_evidence_store()
        if store is None:
            return ()

        def load() -> tuple[dict[str, object], ...]:
            return tuple({
                "id": anchor.id,
                "label": anchor.label,
                "kind": anchor.kind,
                "scope": anchor.scope_status,
                "rule_ids": anchor.rule_ids,
                "assets": anchor.asset_count,
                "hostnames": anchor.hostname_count,
                "addresses": anchor.address_count,
                "services": anchor.service_count,
                "urls": anchor.url_count,
                "other": anchor.other_count,
                "findings": anchor.finding_count,
                "sources": anchor.source_count,
                "updated": anchor.last_seen_at,
            } for anchor in store.list_evidence_anchors())

        if self.search_query.strip():
            return tuple({
                "id": anchor.id,
                "label": anchor.label,
                "kind": anchor.kind,
                "scope": anchor.scope_status,
                "rule_ids": anchor.rule_ids,
                "assets": anchor.asset_count,
                "hostnames": anchor.hostname_count,
                "addresses": anchor.address_count,
                "services": anchor.service_count,
                "urls": anchor.url_count,
                "other": anchor.other_count,
                "findings": anchor.finding_count,
                "sources": anchor.source_count,
                "updated": anchor.last_seen_at,
            } for anchor in store.list_evidence_anchors(self.search_query))
        return self._cached_project_records("evidence_anchors", store, load)

    def evidence_node_record(self, asset_id: str) -> dict[str, object]:
        """Load heavier Evidence inspector details only for the selected node."""
        store = self.active_evidence_store()
        if store is None:
            raise KeyError(asset_id)
        asset = store.get_asset(asset_id)
        evidence = store.list_evidence(asset_id=asset.id, limit=EVIDENCE_LINK_LIMIT)
        findings = store.list_asset_findings(asset.id, limit=EVIDENCE_LINK_LIMIT)
        links, relationship_count = store.list_evidence_asset_links(
            asset.id, limit=EVIDENCE_LINK_LIMIT
        )
        identifiers = [(asset.id, asset_kind_label(asset.kind, asset.normalized_key), asset.normalized_key)]
        identifiers.extend(
            (link.asset.id, asset_kind_label(link.asset.kind, link.asset.normalized_key), link.asset.normalized_key)
            for link in links
        )
        return {
            "id": asset.id, "kind": asset_kind_label(asset.kind, asset.normalized_key),
            "identifier": asset.display_name,
            "scope": "IN SCOPE" if asset.scope.value == "allowed" else "REVIEW REQUIRED",
            "scope_anchor": asset.matched_rule_id or "NO MATCHED RULE",
            "relations": f"{relationship_count:02d}",
            "artifact_count": f"{len(evidence):02d}", "updated": asset.last_seen_at,
            "context": "Normalized evidence node with retained raw observations and provenance.",
            "identifiers": tuple(dict.fromkeys(identifiers)),
            "artifacts": tuple(
                (item.kind.value.upper(), item.id, item.raw_value, item.source.upper(),
                 item.integrity_status.upper(), item.artifact_path or "")
                for item in evidence
            ),
            "findings": tuple({
                "id": finding.id,
                "title": finding.title,
                "state": finding.state.value,
                "password": str(finding.metadata.get("password", "")),
            } for finding in findings),
        }

    def scope_records(self) -> tuple[dict[str, str], ...]:
        store = self.active_evidence_store()
        if store is None:
            return ()

        def load() -> tuple[dict[str, str], ...]:
            records = []
            for rule in store.list_scope_rules():
                decision = "REVIEW REQUIRED" if rule["review_required"] else str(rule["scope_status"]).upper()
                records.append({
                    "id": str(rule["id"]), "target": str(rule["original_target"]),
                    "type": asset_kind_label(str(rule["target_kind"]), str(rule["normalized_target"])), "decision": decision,
                    "ownership": str(rule["ownership_confidence"]).upper(),
                    "source": str(rule["source"]).upper(), "updated": str(rule["synced_at"]),
                    "reason": str(rule["notes"] or "Portable scope rule mirrored from scope.json."),
                    "applies": str(rule["normalized_target"]), "notes": str(rule["notes"]),
                })
            return tuple(records)

        return self._cached_project_records("scope", store, load)  # type: ignore[return-value]

    def filtered_scope_records(self) -> tuple[dict[str, str], ...]:
        records = self.scope_records()
        selected = getattr(self, "scope_decision_filter", "ALL")
        if selected != "ALL":
            records = tuple(record for record in records if record["decision"] == selected)
        return records

    @staticmethod
    def _record(records: tuple[dict[str, str], ...], record_id: str) -> dict[str, str]:
        return next(record for record in records if record["id"] == record_id)

    def run_records(self) -> tuple[dict[str, str], ...]:
        """Adapt manifests from the active project, or the no-project session."""
        project = self.active_project
        project_paths = (project.path,) if project is not None else ()
        manifests = self.execution_manager.list_runs(project_paths)
        project_id = project.id if project is not None else None
        manifests = tuple(run for run in manifests if run.project_id == project_id)
        rules = ScopeStore(project.path).load().rules if project is not None else ()
        return tuple(
            self._run_record(manifest, self._run_scope_label(manifest, rules))
            for manifest in manifests
        )

    def filtered_run_records(self) -> tuple[dict[str, str], ...]:
        """Apply the Runs view filters for both the table and its inspector."""
        records = self.run_records()
        if self.run_state_filter == "ACTIVE":
            records = tuple(
                record for record in records if record["state"] in {"STARTING", "RUNNING"}
            )
        elif self.run_state_filter != "ALL":
            records = tuple(
                record for record in records if record["state"] == self.run_state_filter
            )
        records = self._filter_records_by_scope(
            records, self._scope_filter_state("runs")
        )
        query = self.search_query.strip().casefold()
        if query:
            records = tuple(
                record for record in records
                if query in " ".join(record.values()).casefold()
            )
        return records

    def run_manifest(self, run_id: str) -> RunManifest:
        return next(
            run for run in self.execution_manager.list_runs(tuple(p.path for p in self.projects))
            if run.id == run_id
        )

    def download_artifact(self, run_id: str, relative_path: str) -> None:
        try:
            path = self.execution_manager.store.resolve_artifact(
                self.run_manifest(run_id), relative_path
            )
            ui.download(path)
        except (ExecutionError, OSError, StopIteration) as error:
            ui.notify(str(error), type="negative")

    def open_artifact(self, run_id: str, relative_path: str) -> None:
        try:
            path = self.execution_manager.store.resolve_artifact(
                self.run_manifest(run_id), relative_path
            )
        except (ExecutionError, OSError, StopIteration) as error:
            ui.notify(str(error), type="negative")
            return
        self._show_artifact_preview(path)

    def open_evidence_artifact(self, relative_path: str) -> None:
        project = self.active_project
        if project is None:
            ui.notify("Open a project before viewing evidence artifacts", type="warning")
            return
        try:
            runs_root = (project.path / "runs").resolve()
            path = (project.path / relative_path).resolve()
            if path != runs_root and runs_root not in path.parents:
                raise ExecutionError("evidence artifact path escapes the project runs directory")
        except (OSError, ValueError, ExecutionError) as error:
            ui.notify(str(error), type="negative")
            return
        self._show_artifact_preview(path)

    @staticmethod
    def _show_artifact_preview(path: Path) -> None:
        try:
            size = path.stat().st_size
            if size > 2_000_000:
                raise ExecutionError("artifact is too large to preview; use download")
            content = path.read_text(encoding="utf-8", errors="replace")
        except (ExecutionError, OSError) as error:
            ui.notify(str(error), type="negative")
            return

        artifact_preview = None

        def set_wrap(event: events.ValueChangeEventArguments) -> None:
            if artifact_preview is None:
                return
            if bool(event.value):
                artifact_preview.classes(add="wrap-text")
            else:
                artifact_preview.classes(remove="wrap-text")

        line_count = len(content.splitlines())
        with ui.dialog().classes("project-dialog") as dialog, ui.card().classes(
            "project-modal artifact-modal"
        ):
            with ui.element("header").classes("settings-header"):
                ui.label(path.name).classes("settings-title")
                ui.button("×", on_click=dialog.close).props("flat dense")
            with ui.element("div").classes("artifact-toolbar"):
                ui.label(f"{line_count:,} LINES / {size:,} BYTES").classes("artifact-stats")
                ui.checkbox("WRAP TEXT", value=True, on_change=set_wrap).props(
                    "dense"
                ).classes("artifact-wrap-toggle")
            artifact_preview = ui.element("div").classes("artifact-preview wrap-text")
            with artifact_preview:
                ui.label(content).classes("artifact-preview-content")
        dialog.open()

    @staticmethod
    def _run_scope_label(run: RunManifest, rules: tuple[ScopeRule, ...]) -> str:
        """Classify all recorded targets against the active project's current scope."""
        targets: list[Target] = []
        try:
            for item in run.targets:
                targets.append(Target(TargetKind(item["kind"]), item["value"]))
        except (KeyError, ScopeValidationError, ValueError):
            return "REVIEW"
        if not targets:
            return "REVIEW"
        evaluations = evaluate_targets(tuple(targets), rules, enforce=False)
        if all(item.scope_status is ScopeStatus.ALLOWED for item in evaluations):
            return "ALLOWED"
        if any(item.scope_status is ScopeStatus.DENIED for item in evaluations):
            return "DENIED"
        return "REVIEW"

    @staticmethod
    def _run_record(run: RunManifest, scope: str = "REVIEW") -> dict[str, str]:
        targets = ", ".join(item["value"] for item in run.targets) or "—"
        project = f"{run.project_name} / {run.project_id}" if run.project_id else "—"
        command = shlex.join((run.executable, *run.arguments))
        context = f"{run.target_source.replace('_', ' ').title()} / " + (
            "scope enforced" if run.scope_enforced else "scope not enforced"
        )
        duration = "—"
        if run.duration_seconds is not None:
            minutes, seconds = divmod(int(run.duration_seconds), 60)
            duration = f"{minutes:02d}:{seconds:02d}"
        evidence_summary = ", ".join(
            f"{key.replace('_', ' ')}: {value}" for key, value in run.evidence_summary
        )
        return {
            "id": run.id,
            "state": run.state.value.upper(),
            "module": run.module_bin.upper(),
            "target": targets,
            "project": project,
            "project_id": run.project_id or "",
            "scope": scope,
            "duration": duration,
            "started": run.started_at or run.created_at,
            "exit_code": "—" if run.exit_code is None else str(run.exit_code),
            "artifacts": str(len(run.artifacts)),
            "profile": run.profile_name,
            "command": command,
            "context": context,
            "summary": run.error or f"Run state: {run.state.value}.",
            "evidence_state": run.evidence_state.replace("_", " ").upper(),
            "evidence_summary": run.evidence_error or evidence_summary or "No indexed records.",
        }

    def build(self) -> None:
        # Run events are emitted by background subprocess tasks. Retain the
        # page client so those callbacks can safely re-enter its UI context.
        self._client = ui.context.client
        self._workspace_unsubscribe = self.execution_manager.subscribe_all(
            self.handle_workspace_event
        )
        self._client.on_delete(self.dispose)
        ui.add_css(STYLESHEET.read_text(encoding="utf-8"))
        ui.add_body_html("<script>" + Path(__file__).with_suffix(".js").read_text(encoding="utf-8") + "</script>")
        ui.add_head_html(ESCAPE_KEY_BEHAVIOR)
        ui.add_head_html(
            "<script>document.documentElement.dataset.theme = "
            f"{json.dumps(self.settings_store.settings.theme)};"
            "document.documentElement.dataset.navigationBadges = "
            f"{json.dumps(str(self.settings_store.settings.navigation_badges).lower())};</script>"
        )
        ui.colors(
            primary="var(--interactive)",
            dark="var(--control-surface)",
            dark_page="var(--control-page)",
        )
        self.dark_mode = ui.dark_mode(self.settings_store.settings.theme != "stinky_bright")

        with ui.element("div").classes("app-shell launchpad-mode") as self.shell:
            self.rail = ui.element("aside").classes("rail")
            self.topbar = ui.element("header").classes("topbar")
            self.workspace = ui.element("main").classes("workspace")
            self.inspector = ui.element("aside").classes("inspector")
            ui.element("div").classes("inspector-resize-handle").props(
                'role=separator tabindex=0 aria-orientation=vertical aria-label="Resize details panel" '
                'aria-valuemin=300 aria-valuemax=800 aria-valuenow=350'
            )
            self.console = ui.element("section").classes("console")

        self.render_rail()
        self.render_topbar()
        self.render_workspace()
        self.render_inspector()
        self.render_console()
        self._run_output_timer = ui.timer(0.1, self.flush_run_output)
        self.render_settings_dialog()
        self.render_project_dialogs()
        self.render_scope_dialog()
        self.create_location_picker = LocalDirectoryPicker(
            "Choose project parent", self.set_create_project_parent
        )
        self.open_project_picker = LocalDirectoryPicker("Open project directory", self.open_project)

    # Primary navigation and launchpad interaction handlers.
    def navigate(self, view_id: str) -> None:
        if view_id != self.active_view:
            self.search_query = ""
        self.active_view = view_id
        self.shell.classes(
            add="launchpad-mode" if view_id == "launchpad" else "",
            remove="launchpad-mode" if view_id != "launchpad" else "",
        )
        if view_id in FUNCTIONAL_VIEWS:
            self.shell.classes(remove="nyi-mode")
        else:
            self.shell.classes(add="nyi-mode")
        if view_id == "evidence":
            self.shell.classes(add="evidence-mode")
        else:
            self.shell.classes(remove="evidence-mode")
        self.update_rail_selection()
        self.render_topbar()
        self.render_workspace()
        self.render_inspector()

    def select_record(self, view_id: str, record_id: str) -> None:
        attribute = f"selected_{view_id.rstrip('s')}_id"
        previous_id = getattr(self, attribute, None)
        setattr(self, attribute, record_id)
        self._update_selected_row(view_id, previous_id, record_id)
        if view_id == "runs":
            self.active_run_id = record_id
            self.render_console()
        if self.inspector_collapsed:
            self.inspector_collapsed = False
            self.update_inspector_layout()
        self.update_workspace_breadcrumb()
        self.render_inspector()

    def workspace_breadcrumb_text(self) -> str:
        page = self.active_view.upper()
        selection = ""
        if self.active_view == "launchpad":
            selection = (
                "WEB DISCOVERY"
                if self.selected_module_id == WEB_DISCOVERY_ID
                else "WEB ENUMERATION"
                if self.selected_module_id == WEB_ENUMERATION_ID
                else self.selected_module.description.upper()
            )
        elif self.active_view == "findings":
            record = next(
                (item for item in self.filtered_finding_records()
                 if item["id"] == self.selected_finding_id),
                None,
            )
            selection = str(record["title"]).upper() if record else ""
        elif self.active_view == "assets":
            record = next(
                (item for item in getattr(self, "_visible_asset_records", ())
                 if item["id"] == self.selected_asset_id), None,
            )
            selection = str(record["name"]).upper() if record else ""
        elif self.active_view == "evidence":
            if self.selected_evidence_id:
                try:
                    store = self.active_evidence_store()
                    selection = store.get_asset(self.selected_evidence_id).display_name.upper() if store else ""
                except KeyError:
                    selection = ""
            if not selection:
                record = next(
                    (item for item in self.evidence_anchor_records()
                     if item["id"] == self.selected_evidence_anchor_id),
                    None,
                )
                selection = str(record["label"]).upper() if record else ""
        elif self.active_view == "scope":
            record = next(
                (item for item in self.scope_records()
                 if item["id"] == self.selected_scope_id),
                None,
            )
            selection = str(record["target"]).upper() if record else ""
        elif self.active_view == "runs":
            record = next(
                (item for item in self.filtered_run_records()
                 if item["id"] == self.selected_run_id),
                None,
            )
            selection = (
                f"{record['module']} / {record['id']}" if record else ""
            )
        return f"/ {page}" + (f" / {selection}" if selection else "")

    def render_workspace_breadcrumb(self) -> None:
        self.workspace_breadcrumb = ui.label(
            self.workspace_breadcrumb_text()
        ).classes("section-kicker workspace-breadcrumb")

    def update_workspace_breadcrumb(self) -> None:
        breadcrumb = getattr(self, "workspace_breadcrumb", None)
        if breadcrumb is not None:
            breadcrumb.set_text(self.workspace_breadcrumb_text())

    def _update_selected_row(
        self,
        view_id: str,
        previous_id: str | None,
        selected_id: str | None,
    ) -> None:
        rows = getattr(self, "_row_elements", {}).get(view_id, {})
        previous = rows.get(previous_id or "")
        selected = rows.get(selected_id or "")
        if previous is not None and previous is not selected:
            previous.classes(remove="selected")
        if selected is not None:
            selected.classes(add="selected")

    def open_settings(self) -> None:
        self.settings_open = True
        self.update_rail_selection()
        self.settings_dialog.open()

    def open_selected_module_settings(self) -> None:
        """Open the profile editor for the module currently shown in the inspector."""
        self.settings_module_id = self.selected_module_id
        self.settings_profile_index = 0
        self.settings_section = "modules"
        self.open_settings()
        self.render_settings_navigation()
        self.render_settings_content()
        asyncio.create_task(self.refresh_module_health())

    def close_settings(self) -> None:
        self.settings_open = False
        self.update_rail_selection()
        self.settings_dialog.close()

    def sync_settings_closed(self) -> None:
        """Keep rail selection correct when Escape or the backdrop closes Settings."""
        self.settings_open = False
        self.update_rail_selection()

    def select_settings_section(self, section: str) -> None:
        self.settings_section = section
        self.render_settings_navigation()
        self.render_settings_content()
        if section == "modules":
            asyncio.create_task(self.refresh_module_health())

    # === START: PROJECT DIALOGS ===
    # Thin NiceGUI forms; all filesystem work remains in nullbound_projects.
    def render_project_dialogs(self) -> None:
        with ui.dialog().classes("project-dialog") as self.create_project_dialog:
            with ui.card().classes("project-modal"):
                with ui.element("header").classes("settings-header"):
                    with ui.element("div"):
                        ui.label("PROJECT / CREATE").classes("section-kicker")
                        ui.label("Create project").classes("settings-title")
                    with ui.element("button").classes("settings-close").props(
                        'type=button aria-label="Close create project" data-escape-close=true'
                    ).on("click", self.create_project_dialog.close):
                        ui.label("×")
                with ui.element("div").classes("settings-field"):
                    ui.label("PROJECT NAME").classes("field-label")
                    self.create_project_name = ui.input().props(
                        "dense outlined autofocus maxlength=120"
                    ).classes("config-control")
                with ui.element("div").classes("settings-field"):
                    ui.label("PARENT DIRECTORY").classes("field-label")
                    with ui.element("div").classes("directory-path-row"):
                        self.create_project_location = ui.input().props("dense outlined").classes(
                            "config-control directory-path-input"
                        )
                        ui.button("BROWSE", on_click=self.browse_create_location).props(
                            "flat dense no-caps"
                        ).classes("settings-action")
                with ui.element("div").classes("settings-actions"):
                    ui.button("CREATE", icon="create_new_folder", on_click=self.create_project).props(
                        "flat no-caps"
                    ).classes("settings-action primary")

        with ui.dialog().classes("project-dialog") as self.unattached_runs_dialog:
            with ui.card().classes("project-modal"):
                with ui.element("header").classes("settings-header"):
                    with ui.element("div"):
                        ui.label("PROJECT / SESSION RUNS").classes("section-kicker")
                        ui.label("Unattached runs detected").classes("settings-title")
                    with ui.element("button").classes("settings-close").props(
                        'type=button aria-label="Cancel project creation" data-escape-close=true'
                    ).on("click", self.unattached_runs_dialog.close):
                        ui.label("×")
                self.unattached_runs_message = ui.label("").classes("settings-section-copy")
                with ui.element("div").classes("settings-actions"):
                    ui.button(
                        "ADD TO PROJECT", icon="drive_file_move",
                        on_click=partial(self.finish_create_project, "attach"),
                    ).props("flat no-caps").classes("settings-action primary")
                    ui.button(
                        "DELETE PERMANENTLY", icon="delete_forever",
                        on_click=partial(self.finish_create_project, "delete"),
                    ).props("flat no-caps").classes("settings-action danger")
                    ui.button("CANCEL", on_click=self.unattached_runs_dialog.close).props(
                        "flat no-caps"
                    ).classes("settings-action")
    # === END: PROJECT DIALOGS ===

    # === START: SCOPE DIALOG ===
    def render_scope_dialog(self) -> None:
        with ui.dialog().classes("project-dialog") as self.scope_add_dialog:
            with ui.card().classes("project-modal scope-modal"):
                with ui.element("header").classes("settings-header"):
                    with ui.element("div"):
                        ui.label("AUTHORIZATION / SCOPE").classes("section-kicker")
                        ui.label("Add scope items").classes("settings-title")
                    with ui.element("button").classes("settings-close").props(
                        'type=button aria-label="Close add scope items" data-escape-close=true'
                    ).on("click", self.scope_add_dialog.close):
                        ui.icon("close")
                ui.label(
                    "One target per line. Supports domains, IPs, CIDRs, exact URLs, "
                    "*.example.com, and https://*.example.com/* patterns. Regex mode "
                    "matches each complete normalized asset value."
                ).classes("settings-section-copy scope-dialog-copy")
                with ui.element("div").classes("settings-field"):
                    ui.label("TARGETS").classes("field-label")
                    self.scope_add_targets = ui.textarea(
                        placeholder="*.example.com\nhttps://*.example.com/*"
                    ).props("dense outlined autogrow rows=3").classes(
                        "config-control scope-targets-control"
                    )
                with ui.element("div").classes("settings-field scope-regex-field"):
                    self.scope_add_regex = ui.checkbox(
                        "REGEX MATCHING", value=False
                    ).props("dense").classes("setting-check")
                with ui.element("div").classes("settings-field"):
                    ui.label("NOTES").classes("field-label")
                    self.scope_add_notes = ui.input(
                        placeholder="Authorization reference or operator note"
                    ).props("dense outlined").classes("config-control")
                with ui.element("div").classes("settings-actions"):
                    ui.button(
                        "ADD TO SCOPE", icon="add_task", on_click=self.add_manual_scope_rules
                    ).props("flat no-caps").classes("settings-action primary")
                    ui.button("CANCEL", on_click=self.scope_add_dialog.close).props(
                        "flat no-caps"
                    ).classes("settings-action")
    # === END: SCOPE DIALOG ===

    def open_scope_add_dialog(self) -> None:
        if self.active_project is None:
            ui.notify("Open a project before adding scope items", type="warning")
            return
        self.scope_add_targets.value = ""
        self.scope_add_regex.value = False
        self.scope_add_notes.value = ""
        self.scope_add_dialog.open()

    def add_manual_scope_rules(self) -> None:
        project = self.active_project
        if project is None:
            ui.notify("Open a project before adding scope items", type="warning")
            return
        values = tuple(
            value.strip()
            for value in re.split(r"[\r\n]+", str(self.scope_add_targets.value or ""))
            if value.strip()
        )
        try:
            if not values:
                raise ScopeValidationError("enter at least one scope target")
            regex_mode = bool(self.scope_add_regex.value)
            created = ScopeStore(project.path).add_rules(
                tuple(
                    Target(TargetKind.REGEX, value) if regex_mode else Target.parse(value)
                    for value in values
                ),
                scope_status=ScopeStatus.ALLOWED,
                ownership_confidence=OwnershipConfidence.UNKNOWN,
                review_required=False,
                source="manual",
                notes=str(self.scope_add_notes.value or "").strip(),
            )
        except (OSError, ScopeValidationError, ValueError) as error:
            ui.notify(str(error), type="negative")
            return
        if not created:
            ui.notify("Those targets already have scope rules", type="warning")
            return
        self.selected_scope_id = created[-1].id
        self._sync_active_scope()
        self.scope_add_dialog.close()
        self._refresh_scope_surfaces()
        ui.notify(f"Added {len(created)} scope rule(s)", type="positive")

    @staticmethod
    def _target_for_asset(record: dict[str, str]) -> Target:
        kind = record.get("target_kind", "")
        supported = {
            "domain": TargetKind.DOMAIN,
            "ipv4": TargetKind.IPV4,
            "ipv6": TargetKind.IPV6,
            "cidr": TargetKind.CIDR,
            "url": TargetKind.URL,
        }
        if kind == "host":
            return Target.parse(record["normalized"])
        if kind not in supported:
            raise ScopeValidationError(
                f"{record.get('type', kind).lower()} assets cannot be used as scope targets"
            )
        return Target(supported[kind], record["normalized"])

    def add_assets_to_scope(self, asset_ids: tuple[str, ...]) -> None:
        project = self.active_project
        if project is None:
            ui.notify("Open a project before adding assets to scope", type="warning")
            return
        store = self.active_evidence_store()
        records = {asset.id: {"target_kind": asset.kind.value, "normalized": asset.normalized_key}
                   for asset in store.get_assets(asset_ids)} if store else {}
        targets: list[Target] = []
        unsupported = 0
        for asset_id in dict.fromkeys(asset_ids):
            record = records.get(asset_id)
            if record is None:
                continue
            try:
                targets.append(self._target_for_asset(record))
            except ScopeValidationError:
                unsupported += 1
        if not targets:
            ui.notify("Select a domain, host, IP, CIDR, or URL asset", type="warning")
            return
        try:
            created = ScopeStore(project.path).add_rules(
                tuple(targets), scope_status=ScopeStatus.ALLOWED,
                ownership_confidence=OwnershipConfidence.UNKNOWN,
                source="assets", notes="Added from the Assets workspace",
            )
        except (OSError, ScopeValidationError, ValueError) as error:
            ui.notify(str(error), type="negative")
            return
        self._sync_active_scope()
        self._refresh_scope_surfaces()
        if not created and not unsupported:
            ui.notify("The selected assets already have scope rules", type="warning")
            return
        skipped = len(targets) - len(created)
        details = []
        if skipped:
            details.append(f"{skipped} already scoped")
        if unsupported:
            details.append(f"{unsupported} unsupported")
        suffix = f" ({', '.join(details)})" if details else ""
        ui.notify(
            f"Added {len(created)} asset(s) to scope{suffix}",
            type="positive" if created else "warning",
        )

    def add_selected_assets_to_scope(self) -> None:
        self.add_assets_to_scope(tuple(self.selected_asset_ids))

    def _asset_action_ids(self, asset_id: str | None = None) -> tuple[str, ...]:
        if asset_id is not None and asset_id not in self.selected_asset_ids:
            return (asset_id,)
        return tuple(sorted(self.selected_asset_ids))

    def _asset_action_records(self, asset_id: str | None = None) -> tuple[dict[str, str], ...]:
        ids = self._asset_action_ids(asset_id)
        store = self.active_evidence_store()
        assets = store.get_assets(ids) if store else ()
        if len(assets) != len(ids):
            return ()
        return tuple({"target_kind": asset.kind.value, "normalized": asset.normalized_key} for asset in assets)

    def _update_asset_action_menu(self, items, asset_id: str | None = None) -> None:
        records = self._asset_action_records(asset_id)
        available = {module.adapter for module in self.module_catalog.modules}
        for adapter, item in items.items():
            try:
                asset_module_targets(records, adapter)
                compatible = adapter in available
            except (ScopeValidationError, ValueError):
                compatible = False
            item.set_enabled(compatible)

    def render_asset_actions(self, asset_id: str | None = None) -> None:
        items = {}
        for adapter, label in (("nmap", "Nmap"), ("ffuf", "FFUF")):
            items[adapter] = ui.menu_item(f"SEND TO {label}", partial(self.send_assets_to_module, adapter, asset_id))
            items[adapter].disable()
        # Check only the menu being opened, rather than loading selected assets for every row.
        ui.context.slot.parent.on("before-show", partial(self._update_asset_action_menu, items, asset_id))
        ui.menu_item("MARK INTERESTING", partial(self.set_assets_interesting, True, asset_id))
        ui.menu_item("REMOVE INTERESTING", partial(self.set_assets_interesting, False, asset_id))

    def send_assets_to_module(self, adapter: str, asset_id: str | None = None) -> None:
        if adapter not in {"nmap", "ffuf"}:
            return
        module = next((item for item in self.module_catalog.modules if item.adapter == adapter), None)
        if module is None:
            ui.notify("This module is unavailable", type="warning")
            return
        try:
            targets = asset_module_targets(self._asset_action_records(asset_id), adapter)
        except (ScopeValidationError, ValueError):
            ui.notify(f"Every selected asset must be compatible with {module.bin}", type="warning")
            return
        self.direct_targets[module.id] = "\n".join(target.normalized for target in targets)
        self.target_modes[module.id] = "direct"
        self.selected_module_id = module.id
        self.inspector_collapsed = False
        self.update_inspector_layout()
        self.navigate("launchpad")

    def set_assets_interesting(self, interesting: bool, asset_id: str | None = None) -> None:
        with self._client or ui.context.client:
            store = self.active_evidence_store()
            if store is None:
                ui.notify("Open a project before labeling assets", type="warning")
                return
            try:
                count = store.set_assets_interesting(self._asset_action_ids(asset_id), interesting)
            except (KeyError, ValueError, OSError, sqlite3.Error) as error:
                ui.notify(f"Could not label assets: {error}", type="negative")
                return
            self._invalidate_project_record_cache("assets")
            self.refresh_asset_results()
            self.render_inspector()
            ui.notify(
                f"{count} asset(s) marked Interesting" if interesting else f"Interesting label removed from {count} asset(s)",
                type="positive",
            )

    def _sync_active_scope(self) -> None:
        project = self.active_project
        if project is None:
            return
        scope_store = ScopeStore(project.path)
        key = project.path.resolve()
        evidence_store = self.evidence_stores.get(key)
        if evidence_store is None:
            evidence_store = EvidenceStore(key)
            self.evidence_stores[key] = evidence_store
        evidence_store.sync_scope(scope_store.load())
        self._invalidate_project_record_cache(
            "assets", "findings", "evidence", "evidence_anchors", "scope"
        )
        stat = scope_store.path.stat()
        self.evidence_scope_versions[key] = (stat.st_mtime_ns, stat.st_size)

    def _refresh_scope_surfaces(self) -> None:
        if self.active_view == "assets" and hasattr(self, "assets_result_host"):
            self.refresh_asset_results()
            self.render_inspector()
        elif self.active_view == "scope":
            self.render_workspace()
            self.render_inspector()

    def select_settings_module(self, module_id: str) -> None:
        self.settings_module_id = module_id
        self.settings_profile_index = 0
        self.render_settings_content()

    def select_finding(self, finding_id: str) -> None:
        previous_id = self.selected_finding_id
        self.selected_finding_id = finding_id
        self._update_selected_row("findings", previous_id, finding_id)
        if self.inspector_collapsed:
            self.inspector_collapsed = False
            self.update_inspector_layout()
        self.update_workspace_breadcrumb()
        self.render_inspector()

    def set_finding_state(
        self,
        finding_id: str,
        event: events.ValueChangeEventArguments,
    ) -> None:
        store = self.active_evidence_store()
        if store is None:
            ui.notify("Open a project before updating a finding", type="warning")
            return
        try:
            state = store.set_finding_state(finding_id, str(event.value))
        except (KeyError, ValueError) as error:
            ui.notify(f"Could not update finding: {error}", type="negative")
            return
        self._invalidate_project_record_cache("findings")
        if self.active_view == "findings" and hasattr(self, "findings_result_host"):
            self.refresh_finding_results()
        self.render_inspector()
        ui.notify(f"Finding marked {state.value.replace('_', ' ')}", type="positive")

    @staticmethod
    def copy_finding_password(password: str) -> None:
        ui.clipboard.write(password)
        ui.notify("Password copied", type="positive")

    def render_finding_password(self, password: str) -> None:
        """Render a masked local credential with explicit reveal and copy actions."""
        with ui.element("section").classes("finding-detail-section"):
            ui.label("PASSWORD").classes("field-label")
            with ui.element("div").classes("finding-secret-row"):
                ui.input(
                    value=password,
                    password=True,
                    password_toggle_button=True,
                ).props(
                    'dense outlined readonly aria-label="Matched password"'
                ).classes("config-control finding-secret-input")
                ui.button(
                    "COPY",
                    icon="content_copy",
                    on_click=partial(self.copy_finding_password, password),
                ).props(
                    'flat dense no-caps aria-label="Copy matched password"'
                ).classes("settings-action finding-secret-copy")

    def select_module(self, module_id: str) -> None:
        self.selected_module_id = module_id
        module = self.selected_module
        self.target_modes.setdefault(module.id, "direct")
        self.direct_targets.setdefault(module.id, "")
        self.selected_profiles.setdefault(module.id, module.default_profile.name)
        self.module_config_values.setdefault(
            module.id, {field.id: "" for field in module.config_fields}
        )
        if self.inspector_collapsed:
            self.inspector_collapsed = False
            self.update_inspector_layout()
        self.render_workspace()
        self.render_inspector()

    def select_web_discovery_module(self) -> None:
        self.selected_module_id = WEB_DISCOVERY_ID
        if self.inspector_collapsed:
            self.inspector_collapsed = False
            self.update_inspector_layout()
        self.render_workspace()
        self.render_inspector()

    def select_web_enumeration_module(self) -> None:
        self.selected_module_id = WEB_ENUMERATION_ID
        if self.inspector_collapsed:
            self.inspector_collapsed = False
            self.update_inspector_layout()
        self.render_workspace()
        self.render_inspector()

    def set_target_mode(self, mode: str) -> None:
        self.target_modes[self.selected_module_id] = mode
        self.render_inspector()

    def set_direct_target(self, module_id: str, event: events.ValueChangeEventArguments) -> None:
        self.direct_targets[module_id] = str(event.value or "")
        self.refresh_single_tool_command_preview()

    def set_profile(self, module_id: str, event: events.ValueChangeEventArguments) -> None:
        self.selected_profiles[module_id] = str(event.value)
        self.render_inspector()

    def set_target_set(self, module_id: str, event: events.ValueChangeEventArguments) -> None:
        self.selected_target_sets[module_id] = str(event.value)
        self.refresh_single_tool_command_preview()

    def set_additional_arguments(self, module_id: str, event: events.ValueChangeEventArguments) -> None:
        self.additional_arguments[module_id] = str(event.value or "")
        self.refresh_single_tool_command_preview()

    def refresh_single_tool_command_preview(self) -> None:
        host = getattr(self, "command_preview_host", None)
        if (
            host is None or self.active_view != "launchpad"
            or self.selected_module_id in {WEB_DISCOVERY_ID, WEB_ENUMERATION_ID}
        ):
            return
        host.clear()
        target_count = 0
        with host:
            try:
                module = self.selected_module
                selection = self._target_selection(module)
                target_count = len(selection.targets)
                project = self.active_project
                request = RunRequest(
                    module, self._selected_profile(module),
                    ExecutionContext(
                        selection=selection,
                        project_id=project.id if project else None,
                        project_name=project.name if project else None,
                        scope_enforced=self.scope_enforced,
                    ),
                    options=tuple(
                        (field.id, self.module_config_values[module.id].get(field.id, ""))
                        for field in module.config_fields
                    ),
                    proxy=self.proxy_config(),
                    additional_arguments=parse_additional_arguments(self.additional_arguments.get(module.id, "")),
                )
                adapter = self.execution_manager.adapters.get(module.adapter)
                try:
                    executable = adapter.resolve_executable(request)
                except ExecutionError:
                    executable = module.path
                if module.adapter == "ffuf" and len(selection.targets) > 1:
                    request = replace(request, context=replace(request.context, selection=replace(
                        selection, targets=selection.targets[:1],
                    )))
                    ui.label(f"{target_count} targets / first FFUF command shown; review all before launch").classes("field-help")
                command = self.execution_manager.preview_command(request, executable)
                ui.label(shlex.join(command.argv)).classes("command-argument")
            except (ExecutionError, ScopeValidationError, KeyError, ValueError) as error:
                ui.label(str(error)).classes("field-help")
        count_label = getattr(self, "command_target_count", None)
        if count_label is not None:
            count_label.set_text(f"{target_count:02d} / {self.target_modes[self.selected_module_id].upper()}")

    def set_module_config(
        self,
        module_id: str,
        field_id: str,
        event: events.ValueChangeEventArguments,
    ) -> None:
        self.module_config_values.setdefault(module_id, {})[field_id] = str(event.value or "")

    def set_web_discovery_scope_items(
        self, event: events.ValueChangeEventArguments
    ) -> None:
        values = event.value if isinstance(event.value, (list, tuple, set)) else (event.value,)
        self.selected_discovery_scope_ids = tuple(
            str(value) for value in values if value not in (None, "")
        )
        self.render_inspector()

    def set_web_discovery_profile(self, event: events.ValueChangeEventArguments) -> None:
        self.selected_discovery_profile_id = str(event.value or "standard")
        self.render_inspector()

    def set_web_discovery_timeout(self, event: events.ValueChangeEventArguments) -> None:
        self.web_discovery_timeout = str(event.value or "").strip()

    def set_web_enumeration_chain(self, event: events.ValueChangeEventArguments) -> None:
        self.selected_enumeration_chain_id = str(event.value or "")
        self.render_inspector()

    def set_web_enumeration_scope_item(
        self, event: events.ValueChangeEventArguments
    ) -> None:
        self.selected_enumeration_scope_id = str(event.value or "") or None
        self.render_inspector()

    def set_web_enumeration_wordlist(self, event: events.ValueChangeEventArguments) -> None:
        self.web_enumeration_wordlist = str(event.value or "").strip()
        self.render_inspector()

    def set_web_enumeration_depth(self, event: events.ValueChangeEventArguments) -> None:
        self.web_enumeration_depth = str(event.value or "").strip()
        self.render_inspector()

    def set_web_enumeration_timeout(self, event: events.ValueChangeEventArguments) -> None:
        self.web_enumeration_timeout = str(event.value or "").strip()

    def ffuf_wordlist_options(self, current: str = "") -> dict[str, str]:
        options: dict[str, str] = {}
        project_root = self.project_wordlist_root("web")
        project_wordlists = (
            discover_ffuf_wordlists(project_root, all_files=True)
            if project_root is not None else ()
        )
        for path in (*self.ffuf_wordlists, *project_wordlists):
            try:
                label = path.relative_to(SECLISTS_WEB_CONTENT_ROOT).as_posix()
            except ValueError:
                label = f"PROJECT / {path.relative_to(project_root).as_posix()}"
            options[str(path)] = label
        if current and current not in options:
            options[current] = f"CUSTOM / {current}"
        return options

    def _reset_ffuf_wordlist_defaults(self) -> None:
        project_root = self.project_wordlist_root("web")
        project_wordlists = (
            discover_ffuf_wordlists(project_root, all_files=True)
            if project_root is not None else ()
        )
        available = (*self.ffuf_wordlists, *project_wordlists)
        default = str(available[0]) if available else ""
        self.web_enumeration_wordlist = default
        for module in self.module_catalog.modules:
            if module.adapter == "ffuf" and "wordlist" in self.module_config_values[module.id]:
                self.module_config_values[module.id]["wordlist"] = default

    def password_wordlist_options(self, current: str = "") -> dict[str, str]:
        options: dict[str, str] = {}
        project_root = self.project_wordlist_root("password")
        project_wordlists = (
            discover_password_wordlists(project_root, all_files=True)
            if project_root is not None else ()
        )
        for path in (*self.password_wordlists, *project_wordlists):
            try:
                label = path.relative_to(SECLISTS_PASSWORD_ROOT).as_posix()
            except ValueError:
                label = f"PROJECT / {path.relative_to(project_root).as_posix()}"
            options[str(path)] = label
        if current and current not in options:
            options[current] = f"CUSTOM / {current}"
        return options

    def _reset_password_wordlist_defaults(self) -> None:
        project_root = self.project_wordlist_root("password")
        project_wordlists = (
            discover_password_wordlists(project_root, all_files=True)
            if project_root is not None else ()
        )
        available = (*self.password_wordlists, *project_wordlists)
        default = str(available[0]) if available else ""
        for module in self.module_catalog.modules:
            if module.adapter == "brutepyweb" and "password_file" in self.module_config_values[module.id]:
                self.module_config_values[module.id]["password_file"] = default

    @staticmethod
    def _enumeration_scope_label(rule: dict[str, object]) -> str:
        target = str(rule["original_target"])
        kind = str(rule["target_kind"]).upper()
        if kind == "DOMAIN":
            kind = "WILDCARD DOMAIN" if target.startswith("*.") else "EXACT DOMAIN"
        elif kind == "URL" and "*." in target:
            kind = "WILDCARD URL"
        return f"{target} / {kind}"

    def set_search_query(self, event: events.ValueChangeEventArguments) -> None:
        self.search_query = str(event.value or "")
        if self.active_view == "assets":
            self.asset_page_index = 0
        elif self.active_view in getattr(self, "record_page_indexes", {}):
            self.record_page_indexes[self.active_view] = 0
        if self.active_view == "assets" and hasattr(self, "assets_result_host"):
            self.refresh_asset_results()
            self.render_inspector()
        elif self.active_view == "evidence" and hasattr(self, "evidence_result_host"):
            self.refresh_evidence_results()
            self.render_inspector()
        elif self.active_view in FUNCTIONAL_VIEWS:
            self.render_workspace()

    def set_run_state_filter(self, state: str) -> None:
        self.run_state_filter = state
        self.record_page_indexes["runs"] = 0
        self.render_workspace()
        self.render_inspector()

    def set_finding_severity_filter(self, severity: str) -> None:
        if severity not in {"all", "critical", "high", "medium", "low", "info"}:
            raise ValueError(f"unsupported finding severity: {severity}")
        self.finding_severity_filter = severity
        self.record_page_indexes["findings"] = 0
        self.refresh_finding_results()
        self.render_inspector()

    def set_scope_decision_filter(self, decision: str) -> None:
        if decision not in {"ALL", "ALLOWED", "DENIED", "REVIEW REQUIRED"}:
            raise ValueError(f"unsupported scope decision: {decision}")
        self.scope_decision_filter = decision
        self.record_page_indexes["scope"] = 0
        for label, button in getattr(self, "scope_filter_buttons", {}).items():
            if label == decision:
                button.classes(add="active")
            else:
                button.classes(remove="active")
        self.refresh_scope_results()
        self.render_inspector()

    def set_record_scope_filter(
        self,
        view_id: str,
        event: events.ValueChangeEventArguments,
    ) -> None:
        state = event.value if event.value is None or type(event.value) is bool else False
        self.record_scope_filters[view_id] = state
        checkbox = getattr(self, f"{view_id}_scope_filter", None)
        if checkbox is not None:
            checkbox.set_text(SCOPE_FILTER_LABELS[state])
        if view_id == "assets":
            self.asset_page_index = 0
            self.refresh_asset_results()
        elif view_id == "findings":
            self.record_page_indexes["findings"] = 0
            self.refresh_finding_results()
        elif view_id == "runs":
            self.record_page_indexes["runs"] = 0
            self.refresh_run_results()
        self.render_inspector()

    def set_proxy_enabled(self, event: events.ValueChangeEventArguments) -> None:
        try:
            self.settings_store.update(proxy_enabled=bool(event.value))
            self.proxy_config()
        except (OSError, ValueError, ExecutionError) as error:
            try:
                self.settings_store.update(proxy_enabled=False)
            except OSError:
                pass
            ui.notify(str(error), type="negative")
        asyncio.create_task(self.refresh_module_health())
        if self.settings_open and self.settings_section == "proxy":
            self.render_settings_content()

    def set_scope_enforced(self, event: events.ValueChangeEventArguments) -> None:
        self.scope_enforced = bool(event.value)

    def _selected_profile(self, module: ModuleDefinition):
        name = self.selected_profiles.get(module.id, module.default_profile.name)
        return next((profile for profile in module.profiles if profile.name == name), module.default_profile)

    def _target_selection(self, module: ModuleDefinition) -> TargetSelection:
        if self.target_modes[module.id] == "direct":
            values = tuple(
                value.strip() for value in re.split(r"[\r\n]+", self.direct_targets[module.id])
                if value.strip()
            )
            if not values:
                raise ScopeValidationError("enter at least one target")
            return TargetSelection.direct(Target.parse(value) for value in values)

        project = self.active_project
        if project is None:
            raise ScopeValidationError("open a project before selecting a saved target set")
        document = ScopeStore(project.path).load()
        target_set_id = self.selected_target_sets.get(module.id)
        if not target_set_id and document.target_sets:
            target_set_id = document.target_sets[0].id
        if not target_set_id:
            raise ScopeValidationError("this project has no saved target sets")
        return TargetSelection.saved(document.get_target_set(target_set_id))

    async def launch_selected_module(self) -> None:
        """Translate UI state into a typed request; execution remains outside the UI."""
        module = self.selected_module
        project = self.active_project
        try:
            selection = self._target_selection(module)
            rules = ScopeStore(project.path).load().rules if project else ()
            evaluations = evaluate_targets(selection.targets, rules, enforce=self.scope_enforced)
            blocked = tuple(item for item in evaluations if not item.launch_allowed)
            if blocked:
                targets = ", ".join(item.target.value for item in blocked)
                raise ScopeValidationError(f"scope enforcement blocked: {targets}")
            context = ExecutionContext(
                selection=selection,
                project_id=project.id if project else None,
                project_name=project.name if project else None,
                scope_enforced=self.scope_enforced,
            )
            options = tuple(
                (field.id, self.module_config_values.get(module.id, {}).get(field.id, ""))
                for field in module.config_fields
            )
            request = RunRequest(
                module=module,
                profile=self._selected_profile(module),
                context=context,
                options=options,
                proxy=self.proxy_config(),
                additional_arguments=parse_additional_arguments(self.additional_arguments.get(module.id, "")),
            )
            if module.adapter == "ffuf" and len(selection.targets) > 1:
                self.review_ffuf_batch(request, project.path if project else None)
                return
            run = await self.execution_manager.start(request, project.path if project else None)
        except (ExecutionError, OSError, ScopeValidationError, KeyError, ValueError) as error:
            ui.notify(str(error), type="negative")
            return

        self._activate_run(run)
        ui.notify(f"Started {run.id}", type="positive")

    def review_ffuf_batch(self, request: RunRequest, project_path: Path | None) -> None:
        requests = ffuf_batch_requests(request)
        adapter = self.execution_manager.adapters.get("ffuf")
        try:
            executable = adapter.resolve_executable(requests[0])
        except ExecutionError:
            executable = request.module.path
        command = self.execution_manager.preview_command(requests[0], executable)
        # A page-owned dialog survives inspector and action-menu redraws.
        with self._client or ui.context.client:
            with ui.dialog().classes("project-dialog") as dialog:
                with ui.card().classes("project-modal asset-batch-modal"):
                    ui.label("Review FFUF runs").classes("settings-title")
                    ui.label(
                        f"{len(requests)} runs / {request.context.project_name or 'Session only'} / "
                        f"{request.profile.name} / up to {self.execution_manager.max_concurrent} concurrent runs"
                    ).classes("settings-section-copy")
                    ui.label(
                        f"Scope enforcement {'ON' if request.context.scope_enforced else 'OFF (advisory)'} / "
                        f"Proxy: {request.proxy.url if request.proxy else 'off'}"
                    ).classes("settings-section-copy")
                    ui.textarea(value="\n".join(item.context.selection.targets[0].normalized for item in requests)).props(
                        'readonly outlined rows=5 aria-label="Reviewed FFUF targets"'
                    ).classes("config-control")
                    preview = ui.label(shlex.join(command.argv)).classes("workflow-command-text")

                    def show_command(event: events.ValueChangeEventArguments) -> None:
                        command = self.execution_manager.preview_command(requests[int(event.value)], executable)
                        preview.set_text(shlex.join(command.argv))

                    ui.select(
                        {index: item.context.selection.targets[0].normalized for index, item in enumerate(requests)},
                        value=0, on_change=show_command,
                    ).props('outlined dense aria-label="Preview target command"').classes("config-control")
                    with ui.element("div").classes("settings-actions"):
                        confirm = ui.button(f"START {len(requests)} RUNS").props("flat no-caps").classes("settings-action primary")
                        confirm.on("click", partial(self.start_ffuf_batch, requests, project_path, dialog, confirm))
                        ui.button("CANCEL", on_click=dialog.close).props("flat no-caps").classes("settings-action")
            dialog.on("hide", dialog.delete)
            dialog.open()

    async def start_ffuf_batch(
        self, requests: tuple[RunRequest, ...], project_path: Path | None, dialog: ui.dialog, confirm: ui.button,
    ) -> None:
        with self._client or ui.context.client:
            if not confirm.enabled:
                return
            confirm.disable()
            dialog.close()
            started = 0
            last_run = None
            try:
                # Command previews touch the filesystem; keep large reviews off the UI thread.
                for request in requests:
                    await asyncio.to_thread(self.execution_manager.preview_command, request, request.module.path)
                project = self.active_project
                context = requests[0].context
                if context.project_id != (project.id if project else None) or context.scope_enforced != self.scope_enforced:
                    raise ScopeValidationError("Execution context changed; review the batch again")
                rules = ScopeStore(project_path).load().rules if project_path else ()
                targets = tuple(item.context.selection.targets[0] for item in requests)
                blocked = tuple(item for item in evaluate_targets(targets, rules, enforce=context.scope_enforced) if not item.launch_allowed)
                if blocked:
                    raise ScopeValidationError(f"Scope enforcement blocked {len(blocked)} target(s); review the batch again")
                for request in requests:
                    run = await self.execution_manager.start(request, project_path)
                    started += 1
                    last_run = run
            except (ExecutionError, OSError, ScopeValidationError, KeyError, ValueError) as error:
                dialog.close()
                ui.notify(f"FFUF batch stopped after {started} run(s): {error}", type="negative")
                return
            finally:
                if last_run is not None:
                    self._activate_run(last_run)
            ui.notify(f"Submitted {started} FFUF runs; follow them in Runs", type="positive")

    def _activate_run(self, run: RunManifest) -> None:
        if self._run_unsubscribe:
            self._run_unsubscribe()
        self.active_run_id = run.id
        self.selected_run_id = run.id
        self._run_unsubscribe = self.execution_manager.subscribe(run.id, self.handle_run_event)
        self.console_minimized = False
        self.update_console_layout()
        self.render_console()

    def _activate_discovery_stage(
        self, stage_number: int, stage_count: int, run: RunManifest
    ) -> None:
        self._activate_run(run)
        ui.notify(
            f"Web Discovery {stage_number}/{stage_count}: started {run.module_bin}",
            type="positive",
        )

    def _activate_enumeration_stage(
        self, stage_number: int, stage_count: int, run: RunManifest
    ) -> None:
        self._activate_run(run)
        ui.notify(
            f"Web Enumeration {stage_number}/{stage_count}: started {run.module_bin}",
            type="positive",
        )

    async def launch_web_discovery(self) -> None:
        # Inspector redraws can delete the launch button's original slot.
        with self._client or nullcontext():
            if self.web_discovery_running:
                ui.notify("Web Discovery is already running", type="warning")
                return
            project = self.active_project
            if project is None:
                ui.notify("Open a project before launching Web Discovery", type="negative")
                return
            try:
                document = ScopeStore(project.path).load()
                seeds = self.web_discovery_module.scope_seeds(
                    document.rules, self.selected_discovery_scope_ids
                )
                timeout_text = self.web_discovery_timeout.strip()
                timeout_seconds = int(timeout_text) if timeout_text else None
                if timeout_seconds is not None and timeout_seconds < 1:
                    raise ValueError("per-stage timeout must be a positive number of seconds")
            except (ScopeValidationError, ValueError) as error:
                ui.notify(str(error), type="negative")
                return

            self.web_discovery_running = True
            launch_button = getattr(self, "web_discovery_launch_button", None)
            if launch_button is not None:
                launch_button.disable()
            try:
                result = await self.web_discovery_module.run(
                    seeds,
                    project_id=project.id,
                    project_name=project.name,
                    project_path=project.path,
                    scope_rules=document.rules,
                    scope_enforced=self.scope_enforced,
                    profile_id=self.selected_discovery_profile_id,
                    timeout_seconds=timeout_seconds,
                    proxy=self.proxy_config(),
                    on_stage_started=self._activate_discovery_stage,
                )
            except (ExecutionError, OSError, ScopeValidationError, KeyError, ValueError) as error:
                ui.notify(str(error), type="negative")
                return
            finally:
                self.web_discovery_running = False
                if self.active_view == "launchpad" and self.selected_module_id == WEB_DISCOVERY_ID:
                    self.render_inspector()

            ui.notify(
                "Web Discovery completed: "
                f"{result.discovered_domains} discovered, "
                f"{result.resolved_hosts} resolved, "
                f"{result.live_web_services} live web services"
                + (f", {result.excluded_targets} excluded by scope" if result.excluded_targets else ""),
                type="positive",
            )

    async def launch_web_enumeration(self) -> None:
        # Inspector redraws can delete the launch button's original slot.
        with self._client or nullcontext():
            if self.web_enumeration_running:
                ui.notify("Web Enumeration is already running", type="warning")
                return
            project = self.active_project
            store = self.active_evidence_store()
            scope_id = self.selected_enumeration_scope_id
            if project is None or store is None:
                ui.notify("Open a project before launching Web Enumeration", type="negative")
                return
            if not scope_id:
                ui.notify("Select a scope item before launching Web Enumeration", type="negative")
                return
            try:
                timeout_text = self.web_enumeration_timeout.strip()
                timeout_seconds = int(timeout_text) if timeout_text else None
                if timeout_seconds is not None and timeout_seconds < 1:
                    raise ValueError("per-stage timeout must be a positive number of seconds")
                chain = self.web_enumeration_module.get_chain(
                    self.selected_enumeration_chain_id
                )
                uses_ffuf = any(stage.module_id == "07" for stage in chain.stages)
                recursion_depth = int(self.web_enumeration_depth or "2") if uses_ffuf else 2
                if uses_ffuf and not 1 <= recursion_depth <= 10:
                    raise ValueError("ffuf recursion depth must be from 1 to 10")
                scope_rules = ScopeStore(project.path).load().rules
            except (ScopeValidationError, ValueError) as error:
                ui.notify(str(error), type="negative")
                return

            self.web_enumeration_running = True
            launch_button = getattr(self, "web_enumeration_launch_button", None)
            if launch_button is not None:
                launch_button.disable()
            try:
                result = await self.web_enumeration_module.run(
                    store,
                    scope_id,
                    self.selected_enumeration_chain_id,
                    project_id=project.id,
                    project_name=project.name,
                    project_path=project.path,
                    scope_rules=scope_rules,
                    scope_enforced=self.scope_enforced,
                    timeout_seconds=timeout_seconds,
                    proxy=self.proxy_config(),
                    wordlist=self.web_enumeration_wordlist,
                    recursion_depth=recursion_depth,
                    on_stage_started=self._activate_enumeration_stage,
                )
            except (ExecutionError, OSError, ScopeValidationError, KeyError, ValueError) as error:
                ui.notify(str(error), type="negative")
                return
            finally:
                self.web_enumeration_running = False
                if self.active_view == "launchpad" and self.selected_module_id == WEB_ENUMERATION_ID:
                    self.render_inspector()

            ui.notify(
                f"Web Enumeration completed: {result.target_count} assets across "
                f"{len(result.runs)} runs"
                + (f", {result.omitted_count} excluded by scope" if result.omitted_count else ""),
                type="positive",
            )

    def handle_run_event(self, event: RunEvent) -> None:
        """Route a background run event through the owning page context."""
        if event.run.id != self.active_run_id:
            return
        if self._client is not None:
            self._client.safe_invoke(lambda: self._apply_run_event(event))
            return
        self._apply_run_event(event)

    def handle_workspace_event(self, event: RunEvent) -> None:
        """Apply metadata changes to visible data surfaces without rebuilding them."""
        if event.text is not None:
            return

        module_id = getattr(event.run, "module_id", "")
        state = getattr(getattr(event.run, "state", None), "value", "")
        if module_id:
            if state in {"completed", "failed", "cancelled"}:
                self._running_module_runs.pop(event.run.id, None)
            elif state:
                self._running_module_runs[event.run.id] = module_id

        evidence_marker = None
        if (
            event.run.project_id == self.active_project_id
            and event.run.evidence_state in {"indexed", "failed", "no_artifact"}
        ):
            evidence_marker = (event.run.id, event.run.evidence_state)
            if evidence_marker == self._last_evidence_refresh:
                evidence_marker = None

        launchpad_module_id = module_id if self.active_view == "launchpad" else ""
        if (
            self.active_view != "runs" and evidence_marker is None and not launchpad_module_id
            and not getattr(self, "nav_badges", {})
        ):
            return
        if self._client is not None:
            self._client.safe_invoke(
                lambda: self._apply_workspace_refresh(evidence_marker, launchpad_module_id)
            )
            return
        self._apply_workspace_refresh(evidence_marker, launchpad_module_id)

    def _apply_workspace_refresh(
        self,
        evidence_marker: tuple[str, str] | None,
        launchpad_module_id: str = "",
    ) -> None:
        """Refresh only the active table host after a run metadata event."""
        self.refresh_navigation_badges()
        if launchpad_module_id:
            label = self.module_state_labels.get(launchpad_module_id)
            if label is not None:
                state = self.single_tool_run_state(launchpad_module_id)
                label.set_text(state)
                label.classes(
                    add="interactive" if state == "RUNNING" else "muted",
                    remove="muted" if state == "RUNNING" else "interactive",
                )

        if self.active_view == "runs" and hasattr(self, "runs_result_host"):
            self.refresh_run_results()
            self.render_inspector()

        if evidence_marker is None:
            return
        self._last_evidence_refresh = evidence_marker
        self._invalidate_project_record_cache("assets", "findings", "evidence", "evidence_anchors")
        if self.active_view == "assets" and hasattr(self, "assets_result_host"):
            self.refresh_asset_results()
            self.render_inspector()
        elif self.active_view == "findings" and hasattr(self, "findings_result_host"):
            self.refresh_finding_results()
            self.render_inspector()
        elif self.active_view == "evidence" and hasattr(self, "evidence_result_host"):
            self.refresh_evidence_results()
            self.render_inspector()

    def dispose(self) -> None:
        """Detach page-owned listeners when NiceGUI discards this client."""
        if self._run_unsubscribe:
            self._run_unsubscribe()
            self._run_unsubscribe = None
        if self._workspace_unsubscribe:
            self._workspace_unsubscribe()
            self._workspace_unsubscribe = None

    def _apply_run_event(self, event: RunEvent) -> None:
        """Apply a run event after the page's NiceGUI context is active."""
        if event.text is not None and hasattr(self, "run_output"):
            self.push_run_output(event.text)
        elif event.text is None:
            self.flush_run_output()
        if hasattr(self, "console_state_label"):
            self.console_state_label.set_text(f"{event.run.id} / {event.run.state.value.upper()}")
        if hasattr(self, "cancel_run_button"):
            self.cancel_run_button.set_visibility(not event.run.state.terminal)

    async def cancel_active_run(self) -> None:
        if self.active_run_id and await self.execution_manager.cancel(self.active_run_id):
            ui.notify(f"Cancellation requested for {self.active_run_id}")

    def push_run_output(self, text: str) -> None:
        """Queue live output so bursts become one browser update per timer tick."""
        pending = getattr(self, "_pending_run_output", [])
        pending.append(text)
        self._pending_run_output = pending

    def flush_run_output(self) -> None:
        """Append one bounded output batch without server-side elements per line."""
        if not hasattr(self, "run_output_content"):
            return
        pending = getattr(self, "_pending_run_output", [])
        if not pending:
            return
        self._pending_run_output = []
        payload = json.dumps("".join(f"{line}\n" for line in pending))
        line_count = len(pending)
        ui.run_javascript(
            f'const output = document.querySelector("#c{self.run_output.id}");'
            f'const content = document.querySelector("#c{self.run_output_content.id}");'
            'if (output && content) {'
            f'content.textContent += {payload};'
            f'let count = Number(content.dataset.lineCount || "0") + {line_count};'
            f'if (count > {CONSOLE_MAX_LINES + 500}) {{'
            'const lines = content.textContent.split("\\n");'
            f'content.textContent = lines.slice(-{CONSOLE_MAX_LINES + 1}).join("\\n");'
            f'count = {CONSOLE_MAX_LINES};'
            '}'
            'content.dataset.lineCount = String(count);'
            'output.scrollTop = output.scrollHeight;'
            '}'
        )

    # Project-tab actions delegate persistence and validation to nullbound_projects.
    def select_project(self, project_id: str) -> None:
        self.project_workspace.select(project_id)
        self.refresh_project_surfaces()
        if self.active_view == "launchpad":
            self.render_inspector()

    def add_project_tab(self) -> None:
        self.create_project_name.value = f"UNTITLED PROJECT {len(self.projects) + 1:02d}"
        self.create_project_location.value = str(self.project_workspace.store.root)
        self.create_project_dialog.open()

    def create_project(self) -> None:
        name = str(self.create_project_name.value or "")
        parent = Path(str(self.create_project_location.value or "")).expanduser()
        unattached = self.execution_manager.unattached_runs()
        if any(not run.state.terminal for run in unattached):
            ui.notify("Wait for or cancel active standalone runs before creating a project", type="warning")
            return
        if unattached:
            self._pending_project = (name, parent)
            self.unattached_runs_message.set_text(
                f"{len(unattached)} session run(s) are not attached to a project. "
                "Add them to the new project or remove them permanently."
            )
            self.unattached_runs_dialog.open()
            return
        self._create_project(name, parent)

    def finish_create_project(self, policy: str) -> None:
        if self._pending_project is None:
            self.unattached_runs_dialog.close()
            return
        name, parent = self._pending_project
        self._create_project(name, parent, policy)

    def _create_project(self, name: str, parent: Path, run_policy: str | None = None) -> None:
        try:
            project = self.project_workspace.create(name, parent)
            if run_policy == "attach":
                self.execution_manager.adopt_unattached(project)
            elif run_policy == "delete":
                self.execution_manager.delete_unattached()
        except (ExecutionError, OSError, ProjectValidationError) as error:
            ui.notify(str(error), type="negative")
            return
        self._pending_project = None
        self.unattached_runs_dialog.close()
        self.create_project_dialog.close()
        self.execution_manager.recover_incomplete((project.path,))
        evidence_store = EvidenceStore(project.path)
        evidence_store.recover_incomplete()
        evidence_store.sync_scope(ScopeStore(project.path).load())
        key = project.path.resolve()
        self.evidence_stores[key] = evidence_store
        scope_path = ScopeStore(project.path).path
        self.evidence_scope_versions[key] = (
            (scope_path.stat().st_mtime_ns, scope_path.stat().st_size)
            if scope_path.exists() else None
        )
        ui.notify(f"Created {project.id} / {project.name}", type="positive")
        self.refresh_project_surfaces()

    def browse_create_location(self) -> None:
        requested = Path(str(self.create_project_location.value or self.project_workspace.store.root))
        try:
            if requested.expanduser().resolve(strict=False) == self.project_workspace.store.root:
                requested.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            ui.notify(f"Cannot open default project location: {error}", type="negative")
            return
        self.create_location_picker.open(requested)

    def set_create_project_parent(self, path: Path) -> None:
        self.create_project_location.value = str(path)

    def browse_for_project(self) -> None:
        start = self.project_workspace.store.root.parent
        start.mkdir(parents=True, exist_ok=True)
        self.open_project_picker.open(start)

    def open_project(self, reference: str | Path) -> None:
        try:
            project = self.project_workspace.open(reference)
        except (OSError, ProjectValidationError) as error:
            ui.notify(str(error), type="negative")
            return
        ui.notify(f"Opened {project.id} / {project.name}", type="positive")
        self.execution_manager.recover_incomplete((project.path,))
        evidence_store = EvidenceStore(project.path)
        evidence_store.recover_incomplete()
        evidence_store.sync_scope(ScopeStore(project.path).load())
        key = project.path.resolve()
        self.evidence_stores[key] = evidence_store
        scope_path = ScopeStore(project.path).path
        self.evidence_scope_versions[key] = (
            (scope_path.stat().st_mtime_ns, scope_path.stat().st_size)
            if scope_path.exists() else None
        )
        self.refresh_project_surfaces()

    def refresh_project_surfaces(self) -> None:
        if self._asset_selection_project_id != self.active_project_id:
            self.selected_asset_ids.clear()
            self.selected_asset_id = None
            self._asset_selection_project_id = self.active_project_id
        if self._discovery_scope_project_id != self.active_project_id:
            self.selected_discovery_scope_ids = ()
            self._discovery_scope_project_id = self.active_project_id
        if self._enumeration_scope_project_id != self.active_project_id:
            self.selected_enumeration_scope_id = None
            self._enumeration_scope_project_id = self.active_project_id
        if self._ffuf_wordlist_project_id != self.active_project_id:
            self._reset_ffuf_wordlist_defaults()
            self._ffuf_wordlist_project_id = self.active_project_id
        if self._password_wordlist_project_id != self.active_project_id:
            self._reset_password_wordlist_defaults()
            self._password_wordlist_project_id = self.active_project_id
        self.refresh_navigation_badges()
        self.render_topbar()
        if self.active_view in FUNCTIONAL_VIEWS:
            self.render_workspace()
            self.render_inspector()
        if self.settings_open and self.settings_section == "projects":
            self.render_settings_content()

    def close_project_tab(self, project_id: str) -> None:
        self.project_workspace.close(project_id)
        self.refresh_project_surfaces()

    # Collapsible console and module-inspector state.
    def toggle_console_minimized(self) -> None:
        self.console_minimized = not self.console_minimized
        if self.console_minimized:
            self.console_fullscreen = False
        self.update_console_layout()
        self.render_console()

    def toggle_console_fullscreen(self) -> None:
        self.console_fullscreen = not self.console_fullscreen
        if self.console_fullscreen:
            self.console_minimized = False
        self.update_console_layout()
        self.render_console()

    def set_console_wrap(self, event: events.ValueChangeEventArguments) -> None:
        self.console_wrap = bool(event.value)
        if hasattr(self, "run_output"):
            if self.console_wrap:
                self.run_output.classes(add="wrap-output")
                ui.run_javascript(
                    f'document.querySelector("#c{self.run_output.id}")?.scrollTo({{left: 0}})'
                )
            else:
                self.run_output.classes(remove="wrap-output")

    def toggle_inspector_collapsed(self) -> None:
        self.inspector_collapsed = not self.inspector_collapsed
        self.update_inspector_layout()
        self.render_inspector()

    def toggle_navigation_collapsed(self) -> None:
        self.navigation_collapsed = not self.navigation_collapsed
        self.shell.classes(
            add="navigation-collapsed" if self.navigation_collapsed else "",
            remove="navigation-collapsed" if not self.navigation_collapsed else "",
        )
        self.render_rail()

    def update_inspector_layout(self) -> None:
        if self.inspector_collapsed:
            self.shell.classes(add="inspector-collapsed")
        else:
            self.shell.classes(remove="inspector-collapsed")

    def update_console_layout(self) -> None:
        self.shell.classes(
            remove="console-minimized console-fullscreen",
            add=(
                "console-fullscreen"
                if self.console_fullscreen
                else "console-minimized" if self.console_minimized else ""
            ),
        )

    # === START: LEFT RAIL ===
    # Left navigation rail. All standard entries are generated from NAV_ITEMS.
    def render_rail(self) -> None:
        self.rail.clear()
        self.nav_buttons = {}
        self.nav_badges = {}
        with self.rail:
            with ui.element("div").classes("brand"):
                with ui.element("div").classes("brand-mark").props('role=img aria-label="NullBound logo"'):
                    ui.element("span").classes("brand-null").props('aria-hidden=true')
                with ui.element("div").classes("brand-copy"):
                    ui.label("NULL//BOUND").classes("brand-title")
                    ui.label("RECON WORKSPACE").classes("brand-sub")

            with ui.element("div").classes("rail-heading"):
                ui.label("WORKSPACE").classes("rail-label")
                with ui.element("button").classes("navigation-toggle").props(
                    f'type=button aria-label="{"Expand" if self.navigation_collapsed else "Collapse"} navigation" '
                    f'aria-expanded={str(not self.navigation_collapsed).lower()}'
                ).on("click", self.toggle_navigation_collapsed):
                    icon("chevron_right" if self.navigation_collapsed else "chevron_left")
            for icon_name, label, view_id, count in NAV_ITEMS:
                classes = "nav-item active" if self.active_view == view_id else "nav-item"
                with ui.element("button").classes(classes).props(
                    f'type=button aria-label="{label}" title="{label}"'
                ).on(
                    "click", partial(self.navigate, view_id)
                ) as nav_button:
                    self.nav_buttons[view_id] = nav_button
                    icon(icon_name)
                    ui.label(label)
                    if view_id != "launchpad":
                        self.nav_badges[view_id] = ui.label(count).classes("nav-count")

            ui.element("div").classes("rail-spacer")
            ui.label("SYSTEM").classes("rail-label")
            classes = "nav-item active" if self.settings_open else "nav-item"
            with ui.element("button").classes(classes).props(
                'type=button aria-label="Settings" title="Settings"'
            ).on(
                "click", self.open_settings
            ) as settings_button:
                self.nav_buttons["settings"] = settings_button
                icon("settings")
                ui.label("Settings")

        self.refresh_navigation_badges()

    def refresh_navigation_badges(self) -> None:
        badges = getattr(self, "nav_badges", {})
        if not badges or not self.settings_store.settings.navigation_badges:
            return
        store = self.active_evidence_store()
        counts = {}
        if store is not None:
            token = (self.active_project_id, store.view_token("assets", "findings", "evidence_records", "scope_rules"))
            cached = getattr(self, "_navigation_count_cache", None)
            if cached is None or cached[0] != token:
                cached = (token, store.navigation_counts())
                self._navigation_count_cache = cached
            counts = dict(cached[1])
        run_root = (
            self.active_project.path / "runs" if self.active_project is not None
            else self.execution_manager.store.standalone_root
        )
        try:
            run_version = run_root.stat().st_mtime_ns
        except FileNotFoundError:
            run_version = None
        run_token = (run_root, run_version)
        run_cached = getattr(self, "_navigation_run_count_cache", None)
        if run_cached is None or run_cached[0] != run_token:
            run_cached = (run_token, sum(
                run.project_id == self.active_project_id
                for run in self.execution_manager.list_runs(tuple(project.path for project in self.projects))
            ))
            self._navigation_run_count_cache = run_cached
        counts["runs"] = run_cached[1]
        for view_id, label in badges.items():
            label.set_text(f"{counts.get(view_id, 0):02d}")

    def update_rail_selection(self) -> None:
        self.refresh_navigation_badges()
        for view_id, button in self.nav_buttons.items():
            if view_id == "settings":
                if self.settings_open:
                    button.classes(add="active")
                else:
                    button.classes(remove="active")
            elif view_id == self.active_view:
                button.classes(add="active")
            else:
                button.classes(remove="active")

    # === END: LEFT RAIL ===

    # === START: TOP BAR ===
    # Top bar containing execution toggles, project tabs, search, and utilities.
    def render_topbar(self) -> None:
        self.topbar.clear()
        with self.topbar:
            with ui.element("div").classes("project-stack"):
                with ui.element("div").classes("execution-toggles"):
                    ui.checkbox(
                        "PROXY",
                        value=self.proxy_enabled,
                        on_change=self.set_proxy_enabled,
                    ).props("dense").classes("project-toggle")
                    ui.checkbox(
                        "SCOPE",
                        value=self.scope_enforced,
                        on_change=self.set_scope_enforced,
                    ).props("dense").classes("project-toggle")
                with ui.element("nav").classes("project-tabs"):
                    for project in self.projects:
                        classes = "project-tab active" if self.active_project_id == project.id else "project-tab"
                        with ui.element("div").classes(classes):
                            with ui.element("button").classes("project-tab-select").props("type=button").on(
                                "click", partial(self.select_project, project.id)
                            ):
                                ui.label(project.name)
                                ui.label(project.id).classes("project-tab-count")
                            with ui.element("button").classes("project-tab-close").props(
                                f'type=button aria-label="Close {project.name}"'
                            ).on("click", partial(self.close_project_tab, project.id)):
                                ui.label("×")
                    with ui.element("button").classes("project-tab-add").props(
                        'type=button aria-label="Create project tab"'
                    ).on("click", self.add_project_tab):
                        ui.label("+")

            ui.element("div").classes("top-spacer")
            with ui.element("div").classes("command-search"):
                icon("search")
                search_subject = {
                    "launchpad": "MODULES", "findings": "FINDINGS", "assets": "ASSETS",
                    "evidence": "EVIDENCE", "scope": "SCOPE", "runs": "RUNS",
                }.get(self.active_view, "WORKSPACE")
                ui.input(
                    value=self.search_query,
                    placeholder=f"SEARCH {search_subject}",
                    on_change=self.set_search_query,
                ).props(f"borderless dense debounce=150 aria-label=Search-{search_subject.lower()}").classes(
                    "command-search-input"
                )
                ui.label("CTRL K").classes("keycap")
            with ui.element("button").classes("icon-button").props(
                "type=button aria-label=Fullscreen"
            ).on(
                "click",
                js_handler=(
                    "() => document.fullscreenElement ? document.exitFullscreen() : "
                    "document.documentElement.requestFullscreen()"
                ),
            ):
                icon("fullscreen")

    # === END: TOP BAR ===

    # === START: WORKSPACE ROUTER ===
    # Main content region dispatches to the active workspace renderer.
    def render_workspace(self) -> None:
        self.workspace.clear()
        with self.workspace:
            if self.active_view == "launchpad":
                self.render_launchpad()
                return
            if self.active_view == "findings":
                self.render_findings_workspace()
                return
            if self.active_view == "assets":
                self.render_assets_workspace()
                return
            if self.active_view == "evidence":
                self.render_evidence_workspace()
                return
            if self.active_view == "scope":
                self.render_scope_workspace()
                return
            if self.active_view == "runs":
                self.render_runs_workspace()
                return
            self.render_nyi_view()

    # === END: WORKSPACE ROUTER ===

    # === START: LAUNCHPAD VIEW ===
    def render_launchpad(self) -> None:
        """Render the module selection workspace."""
        self.module_state_labels = {}
        self.render_workspace_breadcrumb()
        with ui.element("div").classes("title-row"):
            ui.label("Recon modules").classes("page-title")

        query = self.search_query.strip().casefold()
        visible_modules = tuple(
            module
            for module in self.module_catalog
            if not query
            or query in " ".join((module.description, module.bin, module.eyebrow)).casefold()
        )
        discovery_visible = not query or query in (
            "web discovery multi-step subfinder dnsx httpx domain dns live services"
        )
        enumeration_visible = not query or query in (
            "web enumeration multi-step httpx tlsx assets scope fingerprint tls"
        )
        with ui.element("div").classes("module-group-heading"):
            ui.label("MULTI-STEP MODULES").classes("module-group-title")
        if discovery_visible or enumeration_visible:
            with ui.element("section").classes("module-grid task-module-grid"):
                if discovery_visible:
                    self.render_web_discovery_card()
                if enumeration_visible:
                    self.render_web_enumeration_card()
        else:
            ui.label("NO MULTI-STEP MODULES MATCH").classes("module-empty")

        attack_modules = tuple(module for module in visible_modules if module.eyebrow == "attack")
        launcher_modules = tuple(module for module in visible_modules if module.eyebrow != "attack")
        with ui.element("div").classes("module-separator"):
            ui.label("ATTACK LAUNCHERS").classes("module-group-title")
            ui.label("ONE TOOL / OPERATOR CONTROLLED").classes("module-group-note")
        if attack_modules:
            with ui.element("section").classes("module-grid"):
                for module in attack_modules:
                    self.render_module_card(module)
        else:
            ui.label("NO ATTACK LAUNCHERS MATCH").classes("module-empty")

        with ui.element("div").classes("module-separator"):
            ui.label("SINGLE-TOOL LAUNCHERS").classes("module-group-title")
            ui.label("DIRECT / INDEPENDENT").classes("module-group-note")
        if launcher_modules:
            with ui.element("section").classes("module-grid"):
                for module in launcher_modules:
                    self.render_module_card(module)
        else:
            ui.label("NO SINGLE-TOOL LAUNCHERS MATCH").classes("module-empty")

    # === END: LAUNCHPAD VIEW ===

    # === START: FINDINGS VIEW ===
    def render_scope_state_filter(self, view_id: str, classes: str = "") -> None:
        state = self._scope_filter_state(view_id)
        checkbox = ui.checkbox(
            SCOPE_FILTER_LABELS[state],
            value=state,
            on_change=partial(self.set_record_scope_filter, view_id),
        ).props(
            f"dense toggle-indeterminate toggle-order=ft aria-label={view_id}-scope-filter"
        ).classes(f"scope-state-filter {classes}")
        setattr(self, f"{view_id}_scope_filter", checkbox)

    def render_record_pagination(self, view_id: str) -> None:
        with ui.element("div").classes("record-pagination"):
            previous = ui.button(
                icon="chevron_left",
                on_click=partial(self.change_record_page, view_id, -1),
            ).props(f"flat dense aria-label=Previous-{view_id}-page").classes(
                "asset-page-button"
            )
            label = ui.label("").classes("asset-page-label")
            following = ui.button(
                icon="chevron_right",
                on_click=partial(self.change_record_page, view_id, 1),
            ).props(f"flat dense aria-label=Next-{view_id}-page").classes(
                "asset-page-button"
            )
        setattr(self, f"{view_id}_prev_button", previous)
        setattr(self, f"{view_id}_page_label", label)
        setattr(self, f"{view_id}_next_button", following)

    def _update_record_pagination(
        self, view_id: str, page_index: int, page_count: int
    ) -> None:
        label = getattr(self, f"{view_id}_page_label", None)
        previous = getattr(self, f"{view_id}_prev_button", None)
        following = getattr(self, f"{view_id}_next_button", None)
        if label is None or previous is None or following is None:
            return
        label.set_text(f"PAGE {page_index + 1:02d} / {page_count:02d}")
        if page_index:
            previous.enable()
        else:
            previous.disable()
        if page_index + 1 < page_count:
            following.enable()
        else:
            following.disable()

    def change_record_page(self, view_id: str, delta: int) -> None:
        self.record_page_indexes[view_id] += delta
        if view_id == "findings":
            self.refresh_finding_results()
        elif view_id == "evidence":
            self.refresh_evidence_results()
        elif view_id == "runs":
            self.refresh_run_results()
        elif view_id == "scope":
            self.refresh_scope_results()
        self.render_inspector()

    def render_findings_workspace(self) -> None:
        """Render a compact, packet-list-inspired finding table."""
        findings = self.filtered_finding_records()
        if findings and self.selected_finding_id not in {item["id"] for item in findings}:
            self.selected_finding_id = findings[0]["id"]
        elif not findings:
            self.selected_finding_id = None
        self.render_workspace_breadcrumb()
        with ui.element("div").classes("title-row"):
            ui.label("Findings").classes("page-title")
            self.findings_index_label = ui.label().classes("view-index")

        with ui.element("div").classes("finding-scope-controls"):
            self.render_scope_state_filter("findings")
            self.render_record_pagination("findings")
        self.findings_result_host = ui.element("div").classes("findings-results")
        self.refresh_finding_results(findings)

    def refresh_finding_results(
        self,
        findings: tuple[dict[str, str], ...] | None = None,
    ) -> None:
        """Refresh the Findings summary and rows without replacing the workspace."""
        if not hasattr(self, "findings_result_host"):
            return
        findings = self.filtered_finding_records() if findings is None else findings
        visible_sets = getattr(self, "_visible_record_sets", {})
        visible_sets["findings"] = findings
        self._visible_record_sets = visible_sets
        page, page_index, page_count, start = self._record_page(
            findings, self.record_page_indexes["findings"]
        )
        self.record_page_indexes["findings"] = page_index
        finding_ids = {finding["id"] for finding in page}
        if self.selected_finding_id not in finding_ids:
            self.selected_finding_id = page[0]["id"] if page else None
        self.update_workspace_breadcrumb()
        if hasattr(self, "findings_index_label"):
            end = start + len(page)
            self.findings_index_label.set_text(
                f"{start + 1:,}-{end:,} / {len(findings):,} RECORDS"
                if findings else "0 / 0 RECORDS"
            )
        self._update_record_pagination("findings", page_index, page_count)
        self.findings_result_host.clear()
        row_elements: dict[str, object] = {}
        with self.findings_result_host:
            with ui.element("div").classes("finding-summary"):
                available_findings = self.filtered_finding_records("all")
                selected_severity = getattr(self, "finding_severity_filter", "all")
                for severity in ("all", "critical", "high", "medium", "low", "info"):
                    count = sum(
                        finding["severity"] == severity for finding in available_findings
                    )
                    label = "ALL" if severity == "all" else f"{severity.upper()} {count:02d}"
                    classes = "finding-filter active" if severity == selected_severity else "finding-filter"
                    with ui.element("button").classes(classes).props(
                        f'type=button aria-pressed="{str(severity == selected_severity).lower()}"'
                    ).on("click", partial(self.set_finding_severity_filter, severity)):
                        ui.label(label)

            with ui.element("section").classes("finding-table"):
                with ui.element("div").classes("finding-row finding-header"):
                    ui.label("SEVERITY").classes("finding-cell finding-severity")
                    ui.label("FINDING").classes("finding-cell finding-name")
                    ui.label("ASSET").classes("finding-cell finding-asset")
                    ui.label("SOURCE").classes("finding-cell finding-source")
                    ui.label("CONFIDENCE").classes("finding-cell finding-confidence")
                    ui.label("SEEN").classes("finding-cell finding-seen")

                for finding in page:
                    selected = finding["id"] == self.selected_finding_id
                    classes = f"finding-row severity-{finding['severity']}"
                    if selected:
                        classes += " selected"
                    with ui.element("button").classes(classes).props(
                        f'type=button aria-label="Open finding {finding["id"]}: {finding["title"]}"'
                    ).on("click", partial(self.select_finding, finding["id"])) as row:
                        row_elements[finding["id"]] = row
                        ui.label(finding["severity"].upper()).classes(
                            "finding-cell finding-severity"
                        )
                        with ui.element("div").classes("finding-cell finding-name"):
                            ui.label(finding["title"]).classes("finding-title")
                            ui.label(finding["id"]).classes("finding-id")
                        ui.label(finding["asset"]).classes("finding-cell finding-asset")
                        ui.label(finding["source"].upper()).classes(
                            "finding-cell finding-source"
                        )
                        ui.label(finding["confidence"].upper()).classes(
                            "finding-cell finding-confidence"
                        )
                        ui.label(finding["seen"]).classes("finding-cell finding-seen")
            if not page:
                ui.label("NO FINDINGS MATCH THE CURRENT SEARCH").classes("module-empty")
        rows = getattr(self, "_row_elements", {})
        rows["findings"] = row_elements
        self._row_elements = rows

    # === END: FINDINGS VIEW ===

    # === START: PROJECT RECORD VIEWS ===
    def render_assets_workspace(self) -> None:
        self.render_workspace_breadcrumb()
        with ui.element("div").classes("title-row"):
            ui.label("Assets").classes("page-title")
            self.assets_index_label = ui.label("").classes("view-index")

        with ui.element("div").classes("asset-controls"):
            self.render_scope_state_filter("assets", "asset-scope-filter")
            with ui.button(icon="filter_alt").props(
                'flat dense aria-label="Filter assets"'
            ).classes("asset-action-button") as self.asset_filter_button:
                with ui.menu().classes("asset-filter-menu"):
                    for key, label in (("enriched", "Enriched"), ("interesting", "Interesting")):
                        ui.checkbox(
                            label, value=self.asset_filters[key],
                            on_change=partial(self.set_asset_filter, key),
                        ).props("dense").classes("setting-check")
            self.asset_filter_button.props(f'aria-pressed={str(any(self.asset_filters.values())).lower()}')
            with ui.element("div").classes("asset-pagination"):
                self.asset_prev_button = ui.button(
                    icon="chevron_left", on_click=partial(self.change_asset_page, -1)
                ).props("flat dense aria-label=Previous-assets-page").classes(
                    "asset-page-button"
                )
                self.asset_page_label = ui.label("").classes("asset-page-label")
                self.asset_next_button = ui.button(
                    icon="chevron_right", on_click=partial(self.change_asset_page, 1)
                ).props("flat dense aria-label=Next-assets-page").classes(
                    "asset-page-button"
                )
            self.asset_selection_label = ui.label("").classes("asset-selection-count")
            with ui.button("ACTIONS", icon="more_horiz").props(
                "flat dense no-caps"
            ).classes("asset-action-button") as self.asset_action_button:
                with ui.menu().classes("asset-action-menu"):
                    ui.menu_item("ADD SELECTED TO SCOPE", self.add_selected_assets_to_scope)
                    self.render_asset_actions()
                    ui.menu_item("CLEAR SELECTION", self.clear_asset_selection)
        self.assets_result_host = ui.element("div").classes("asset-results")
        self.refresh_asset_results()

    def open_asset(self, asset_id: str) -> None:
        with self._client or ui.context.client:
            store = self.active_evidence_store()
            if store is None:
                ui.notify("Open a project before viewing an asset", type="warning")
                return
            try:
                store.get_asset(asset_id)
            except KeyError:
                ui.notify("This asset no longer exists", type="warning")
                return
            self.search_query = ""
            position = store.asset_view_position(asset_id, **self._asset_view_filters())
            if position is None:
                self.asset_filters = {"enriched": False, "interesting": False}
                self.record_scope_filters["assets"] = False
                position = store.asset_view_position(asset_id, **self._asset_view_filters())
            if position is None:
                ui.notify("This asset no longer exists", type="warning")
                return
            self.asset_page_index = position // ASSET_PAGE_SIZE
            self.selected_asset_id = asset_id
            self.inspector_collapsed = False
            self.update_inspector_layout()
            self.navigate("assets")
            row = self._row_elements.get("assets", {}).get(asset_id)
            if row is not None:
                ui.run_javascript(
                    f"requestAnimationFrame(() => getHtmlElement({row.id})?.scrollIntoView("
                    "{block: 'start', inline: 'nearest', behavior: 'instant'}));"
                )

    def select_asset_record(self, asset_id: str) -> None:
        previous_id = self.selected_asset_id
        self.selected_asset_id = asset_id
        self._update_selected_row("assets", previous_id, asset_id)
        if self.inspector_collapsed:
            self.inspector_collapsed = False
            self.update_inspector_layout()
        self.update_workspace_breadcrumb()
        self.render_inspector()

    def toggle_asset_selection(
        self, asset_id: str, event: events.ValueChangeEventArguments
    ) -> None:
        if event.value:
            self.selected_asset_ids.add(asset_id)
        else:
            self.selected_asset_ids.discard(asset_id)
        self.refresh_asset_results()

    def toggle_visible_asset_selection(self, event: events.ValueChangeEventArguments) -> None:
        store = self.active_evidence_store()
        visible_ids = set(store.asset_view_ids(**self._asset_view_filters())) if store else set()
        if event.value:
            self.selected_asset_ids.update(visible_ids)
        else:
            self.selected_asset_ids.difference_update(visible_ids)
        self.refresh_asset_results()

    def set_asset_filter(self, name: str, event: events.ValueChangeEventArguments) -> None:
        self.asset_filters[name] = bool(event.value)
        self.asset_page_index = 0
        self.asset_filter_button.props(f'aria-pressed={str(any(self.asset_filters.values())).lower()}')
        self.refresh_asset_results()
        self.render_inspector()

    def sort_assets(self, column: str) -> None:
        if column not in {"type", "name", "relations", "ports", "scope", "source"}:
            raise ValueError(f"unsupported asset sort column: {column}")
        self.asset_sort_descending = not self.asset_sort_descending if self.asset_sort_column == column else False
        self.asset_sort_column = column
        self.asset_page_index = 0
        self.refresh_asset_results()
        self.render_inspector()

    def toggle_asset_selection_from_menu(self, asset_id: str) -> None:
        if asset_id in self.selected_asset_ids:
            self.selected_asset_ids.remove(asset_id)
        else:
            self.selected_asset_ids.add(asset_id)
        self.refresh_asset_results()

    def clear_asset_selection(self) -> None:
        self.selected_asset_ids.clear()
        self.refresh_asset_results()

    def _update_asset_action_state(self) -> None:
        count = len(self.selected_asset_ids)
        if hasattr(self, "asset_selection_label"):
            self.asset_selection_label.set_text(
                f"{count:02d} SELECTED" if count else "NO SELECTION"
            )
        if hasattr(self, "asset_action_button"):
            if count:
                self.asset_action_button.enable()
            else:
                self.asset_action_button.disable()

    @staticmethod
    def _record_page(
        records: tuple[dict[str, object], ...],
        page_index: int,
        page_size: int = RECORD_PAGE_SIZE,
    ) -> tuple[tuple[dict[str, object], ...], int, int, int]:
        """Return one bounded page plus its clamped index and starting offset."""
        page_count = max(1, (len(records) + page_size - 1) // page_size)
        page_index = min(max(page_index, 0), page_count - 1)
        start = page_index * page_size
        return records[start:start + page_size], page_index, page_count, start

    @staticmethod
    def _asset_page(
        records: tuple[dict[str, str], ...], page_index: int
    ) -> tuple[tuple[dict[str, str], ...], int, int, int]:
        page, page_index, page_count, start = DashboardUI._record_page(
            records, page_index, ASSET_PAGE_SIZE
        )
        return page, page_index, page_count, start  # type: ignore[return-value]

    def change_asset_page(self, delta: int) -> None:
        self.asset_page_index += delta
        self.refresh_asset_results()
        self.render_inspector()

    def refresh_asset_results(self) -> None:
        if not hasattr(self, "assets_result_host"):
            return
        store = self.active_evidence_store()
        if store is None:
            visible_records, total, self.asset_page_index = (), 0, 0
            selected_count = 0
        else:
            filters = self._asset_view_filters()
            visible_records, total, self.asset_page_index = store.asset_view_page(
                page_index=self.asset_page_index, page_size=ASSET_PAGE_SIZE, **filters
            )
            selected_count = store.asset_view_selected_count(self.selected_asset_ids, **filters)
        page_count = max(1, (total + ASSET_PAGE_SIZE - 1) // ASSET_PAGE_SIZE)
        start = self.asset_page_index * ASSET_PAGE_SIZE
        visible_sets = getattr(self, "_visible_record_sets", {})
        visible_sets["assets"] = visible_records
        self._visible_record_sets = visible_sets
        self._visible_asset_records = visible_records
        visible_ids = {record["id"] for record in visible_records}
        if self.selected_asset_id not in visible_ids:
            self.selected_asset_id = visible_records[0]["id"] if visible_records else None
        self.update_workspace_breadcrumb()
        if hasattr(self, "assets_index_label"):
            end = start + len(visible_records)
            self.assets_index_label.set_text(
                f"{start + 1:,}-{end:,} / {total:,} RECORDS"
                if total else "0 / 0 RECORDS"
            )
        if hasattr(self, "asset_page_label"):
            self.asset_page_label.set_text(
                f"PAGE {self.asset_page_index + 1:02d} / {page_count:02d}"
            )
            if self.asset_page_index:
                self.asset_prev_button.enable()
            else:
                self.asset_prev_button.disable()
            if self.asset_page_index + 1 < page_count:
                self.asset_next_button.enable()
            else:
                self.asset_next_button.disable()
        self._update_asset_action_state()

        self.assets_result_host.clear()
        row_elements: dict[str, object] = {}
        with self.assets_result_host:
            with ui.element("section").classes("record-table assets-table"):
                with ui.element("div").classes("record-row record-header"):
                    select_all = ui.checkbox(
                        value=(True if total and selected_count == total
                               else None if selected_count else False),
                        on_change=self.toggle_visible_asset_selection,
                    ).props('dense aria-label="Select all matching assets, including other pages"').classes(
                        "record-cell asset-select-cell"
                    )
                    if not total:
                        select_all.disable()
                    for key, label in (
                        ("type", "TYPE"), ("name", "ASSET"), ("relations", "RELATIONS"),
                        ("ports", "PORTS"), ("scope", "SCOPE"), ("source", "SOURCE"),
                    ):
                        direction = (
                            "descending" if self.asset_sort_descending else "ascending"
                        ) if self.asset_sort_column == key else "none"
                        next_direction = "descending" if direction == "ascending" else "ascending"
                        with ui.element("div").classes(f"record-cell record-{key} asset-sort-header").props(
                            f'role=columnheader aria-sort={direction}'
                        ):
                            with ui.element("button").classes("asset-sort-button").props(
                                f'type=button aria-label="Sort by {label.lower()} {next_direction}"'
                            ).on("click", partial(self.sort_assets, key)):
                                ui.label(label)

                for record in visible_records:
                    tone = record["scope"].lower().replace(" ", "-")
                    classes = f"record-row tone-{tone}"
                    if record["id"] == self.selected_asset_id:
                        classes += " selected"
                    with ui.element("div").classes(classes).props(
                        f'role=button tabindex=0 aria-label="Open asset {record["id"]}"'
                    ).on(
                        "click", partial(self.select_asset_record, record["id"])
                    ).on(
                        "keydown.enter", partial(self.select_asset_record, record["id"])
                    ) as row:
                        row_elements[record["id"]] = row
                        ui.checkbox(
                            value=record["id"] in self.selected_asset_ids,
                            on_change=partial(self.toggle_asset_selection, record["id"]),
                        ).props(f'dense aria-label="Select asset {record["id"]}"').classes(
                            "record-cell asset-select-cell"
                        ).on("click", js_handler="event => event.stopPropagation()")
                        ui.label(record["type"]).classes("record-cell record-type")
                        with ui.element("div").classes("record-cell record-name record-primary"):
                            ui.label(record["name"]).classes("record-primary-value")
                            ui.label(record["id"]).classes("record-id")
                            if record.get("interesting"):
                                ui.label("INTERESTING").classes("asset-interesting-label")
                        ui.label(record["relations"]).classes("record-cell record-relations").props(
                            'title="Distinct directly related assets"'
                        )
                        ui.label(record["ports"]).classes("record-cell record-ports")
                        ui.label(record["scope"]).classes("record-cell record-scope")
                        ui.label(record["source"]).classes("record-cell record-source")
                        with ui.context_menu().classes("asset-context-menu"):
                            scope_target_supported = record["target_kind"] in {
                                "domain", "host", "ipv4", "ipv6", "cidr", "url",
                            }
                            add_label = (
                                "ALREADY IN SCOPE" if record["scope_rule"]
                                else "ADD TO SCOPE" if scope_target_supported
                                else "NOT A SCOPE TARGET"
                            )
                            add_item = ui.menu_item(
                                add_label,
                                partial(self.add_assets_to_scope, (record["id"],)),
                            )
                            if record["scope_rule"] or not scope_target_supported:
                                add_item.disable()
                            self.render_asset_actions(record["id"])
                            ui.menu_item(
                                "DESELECT" if record["id"] in self.selected_asset_ids else "SELECT",
                                partial(self.toggle_asset_selection_from_menu, record["id"]),
                            )
        rows = getattr(self, "_row_elements", {})
        rows["assets"] = row_elements
        self._row_elements = rows
        if not visible_records:
            with self.assets_result_host:
                ui.label("NO ASSETS MATCH THE CURRENT FILTERS").classes("module-empty")

    def render_evidence_workspace(self) -> None:
        records = self.evidence_anchor_records()
        self.render_workspace_breadcrumb()
        with ui.element("div").classes("title-row"):
            ui.label("Evidence").classes("page-title")
            self.evidence_index_label = ui.label("").classes("view-index")
        with ui.element("div").classes("record-filters evidence-filters"):
            ui.label("SCOPE-FIRST HIERARCHY / EXPAND ONE BRANCH AT A TIME").classes(
                "record-filter-note"
            )
            self.render_record_pagination("evidence")
        self.evidence_result_host = ui.element("section").classes("evidence-tree")
        self.refresh_evidence_results(records)

    def refresh_evidence_results(
        self,
        records: tuple[dict[str, object], ...] | None = None,
    ) -> None:
        """Refresh the bounded Evidence hierarchy while preserving expansion state."""
        if not hasattr(self, "evidence_result_host"):
            return
        records = records if records is not None else self.evidence_anchor_records()
        record_ids = {str(record["id"]) for record in records}
        if self.selected_evidence_anchor_id not in record_ids:
            self.selected_evidence_anchor_id = str(records[0]["id"]) if records else None
            self.selected_evidence_id = None
        if self.expanded_evidence_anchor_id not in record_ids:
            self.expanded_evidence_anchor_id = None
            self.expanded_evidence_bucket = None
            self.expanded_evidence_asset_id = None
        self.update_workspace_breadcrumb()

        page, page_index, page_count, start = self._record_page(
            records, self.record_page_indexes["evidence"]
        )
        self.record_page_indexes["evidence"] = page_index
        end = start + len(page)
        self.evidence_index_label.set_text(
            f"{start + 1:,}-{end:,} / {len(records):,} ROOTS"
            if records else "0 / 0 ROOTS"
        )
        self._update_record_pagination("evidence", page_index, page_count)

        self._evidence_anchor_hosts = {}
        self._evidence_visible_anchors = {str(record["id"]): record for record in page}
        self._evidence_link_hosts = {}
        self.evidence_result_host.clear()
        with self.evidence_result_host:
            with ui.element("div").classes("evidence-anchor-row evidence-tree-header"):
                ui.label("").classes("evidence-tree-toggle")
                ui.label("SCOPE / ROOT").classes("evidence-tree-name")
                ui.label("HOSTS").classes("evidence-tree-metric")
                ui.label("IPS").classes("evidence-tree-metric")
                ui.label("SERVICES").classes("evidence-tree-metric")
                ui.label("FINDINGS").classes("evidence-tree-metric")
                ui.label("SOURCES").classes("evidence-tree-metric")
                ui.label("SEEN").classes("evidence-tree-seen")
            for record in page:
                anchor_id = str(record["id"])
                host = ui.element("section")
                self._evidence_anchor_hosts[anchor_id] = host
                self._render_evidence_anchor(record, host)
            if not page:
                ui.label("NO EVIDENCE ROOTS MATCH THE CURRENT SEARCH").classes("module-empty")

    def _render_evidence_anchor(self, record, host) -> None:
        anchor_id = str(record["id"])
        expanded = anchor_id == self.expanded_evidence_anchor_id
        selected = anchor_id == self.selected_evidence_anchor_id and not self.selected_evidence_id
        classes = f"evidence-anchor-group tone-{str(record['scope']).lower()}"
        host.classes(replace=classes + (" expanded" if expanded else "") + (" selected" if selected else ""))
        host.clear()
        with host:
            with ui.element("button").classes("evidence-anchor-row").props(
                f'type=button aria-label="{"Collapse" if expanded else "Expand"} evidence root {record["label"]}"'
            ).on("click", partial(self.toggle_evidence_anchor, anchor_id)):
                icon("expand_more" if expanded else "chevron_right", "evidence-tree-toggle")
                with ui.element("div").classes("evidence-tree-name"):
                    ui.label(str(record["label"])).classes("evidence-anchor-name")
                    rule_count = len(record["rule_ids"])
                    ui.label(
                        f"{record['kind']} / {record['scope']} / "
                        f"{rule_count:02d} RULE{'S' if rule_count != 1 else ''}"
                    ).classes("record-id")
                ui.label(f"{int(record['hostnames']):,}").classes("evidence-tree-metric")
                ui.label(f"{int(record['addresses']):,}").classes("evidence-tree-metric")
                ui.label(f"{int(record['services']):,}").classes("evidence-tree-metric")
                ui.label(f"{int(record['findings']):,}").classes("evidence-tree-metric")
                ui.label(f"{int(record['sources']):,}").classes("evidence-tree-metric")
                ui.label(str(record["updated"] or "—")).classes("evidence-tree-seen")
            if expanded:
                self._render_evidence_anchor_children(record)

    def _refresh_evidence_branches(self, *anchor_ids: str | None) -> None:
        hosts = getattr(self, "_evidence_anchor_hosts", {})
        records = getattr(self, "_evidence_visible_anchors", {})
        for anchor_id in dict.fromkeys(anchor_ids):
            if anchor_id in hosts and anchor_id in records:
                self._render_evidence_anchor(records[anchor_id], hosts[anchor_id])

    def toggle_evidence_anchor(self, anchor_id: str) -> None:
        previous_expanded = self.expanded_evidence_anchor_id
        previous_selected = self.selected_evidence_anchor_id
        if self.expanded_evidence_anchor_id == anchor_id:
            self.expanded_evidence_anchor_id = None
            self.expanded_evidence_bucket = None
            self.expanded_evidence_asset_id = None
        else:
            self.expanded_evidence_anchor_id = anchor_id
            record = next(
                item for item in self.evidence_anchor_records() if item["id"] == anchor_id
            )
            self.expanded_evidence_bucket = next(
                (key for key, _label, _icon in EVIDENCE_BUCKETS if int(record[key]) > 0),
                None,
            )
            self.expanded_evidence_asset_id = None
            self.evidence_bucket_page_index = 0
        self.selected_evidence_anchor_id = anchor_id
        self.selected_evidence_id = None
        self._refresh_evidence_branches(previous_expanded, previous_selected, anchor_id)
        self.update_workspace_breadcrumb()
        self.render_inspector()

    def toggle_evidence_bucket(self, anchor_id: str, category: str) -> None:
        self.expanded_evidence_anchor_id = anchor_id
        self.expanded_evidence_bucket = None if self.expanded_evidence_bucket == category else category
        self.expanded_evidence_asset_id = None
        self.evidence_bucket_page_index = 0
        self._refresh_evidence_branches(anchor_id)

    def change_evidence_bucket_page(self, delta: int) -> None:
        self.evidence_bucket_page_index = max(0, self.evidence_bucket_page_index + delta)
        self.expanded_evidence_asset_id = None
        self._refresh_evidence_branches(self.expanded_evidence_anchor_id)

    def select_evidence_asset(self, asset_id: str) -> None:
        previous_id = self.selected_evidence_id
        self.selected_evidence_id = asset_id
        self._update_selected_row("evidence_assets", previous_id, asset_id)
        anchor_host = getattr(self, "_evidence_anchor_hosts", {}).get(self.selected_evidence_anchor_id)
        if anchor_host is not None:
            anchor_host.classes(remove="selected")
        if self.inspector_collapsed:
            self.inspector_collapsed = False
            self.update_inspector_layout()
        self.update_workspace_breadcrumb()
        self.render_inspector()

    def toggle_evidence_asset_links(self, asset_id: str) -> None:
        previous = self.expanded_evidence_asset_id
        self.expanded_evidence_asset_id = None if previous == asset_id else asset_id
        for current in dict.fromkeys((previous, asset_id)):
            if current not in getattr(self, "_evidence_link_hosts", {}):
                continue
            host, button = self._evidence_link_hosts[current]
            host.clear()
            expanded = current == self.expanded_evidence_asset_id
            button.props(f"icon={'expand_more' if expanded else 'chevron_right'}")
            if expanded:
                with host:
                    self._render_evidence_asset_links(current)
        self.select_evidence_asset(asset_id)

    def _render_evidence_anchor_children(self, record: dict[str, object]) -> None:
        self._evidence_link_hosts = {}
        anchor_id = str(record["id"])
        if not int(record["assets"]):
            ui.label("NO ASSETS OBSERVED FOR THIS SCOPE ROOT").classes("evidence-tree-empty")
            return
        with ui.element("div").classes("evidence-buckets"):
            for category, label, icon_name in EVIDENCE_BUCKETS:
                count = int(record[category])
                if not count:
                    continue
                active = category == self.expanded_evidence_bucket
                with ui.element("button").classes(
                    "evidence-bucket active" if active else "evidence-bucket"
                ).props(f'type=button aria-label="Open {label.lower()}"').on(
                    "click", partial(self.toggle_evidence_bucket, anchor_id, category)
                ):
                    icon(icon_name)
                    ui.label(label)
                    ui.label(f"{count:,}").classes("evidence-bucket-count")
        category = self.expanded_evidence_bucket
        if category is None:
            return
        store = self.active_evidence_store()
        if store is None:
            return
        offset = self.evidence_bucket_page_index * EVIDENCE_CHILD_PAGE_SIZE
        assets, total = store.list_evidence_anchor_assets(
            anchor_id,
            category,
            query=self.search_query,
            limit=EVIDENCE_CHILD_PAGE_SIZE,
            offset=offset,
        )
        page_count = max(1, (total + EVIDENCE_CHILD_PAGE_SIZE - 1) // EVIDENCE_CHILD_PAGE_SIZE)
        page_index = min(self.evidence_bucket_page_index, page_count - 1)
        if page_index != self.evidence_bucket_page_index:
            self.evidence_bucket_page_index = page_index
            assets, total = store.list_evidence_anchor_assets(
                anchor_id,
                category,
                query=self.search_query,
                limit=EVIDENCE_CHILD_PAGE_SIZE,
                offset=page_index * EVIDENCE_CHILD_PAGE_SIZE,
            )
        row_elements: dict[str, object] = {}
        with ui.element("div").classes("evidence-asset-list"):
            for summary in assets:
                asset = summary.asset
                selected = asset.id == self.selected_evidence_id
                expanded = asset.id == self.expanded_evidence_asset_id
                with ui.element("div").classes(
                    "evidence-asset-branch selected" if selected else "evidence-asset-branch"
                ) as row:
                    row_elements[asset.id] = row
                    with ui.element("div").classes("evidence-asset-row"):
                        expand_button = ui.button(
                            icon="expand_more" if expanded else "chevron_right",
                            on_click=partial(self.toggle_evidence_asset_links, asset.id),
                        ).props("flat dense aria-label=Expand-related-assets").classes(
                            "evidence-asset-expand"
                        )
                        if not summary.relationship_count:
                            expand_button.disable()
                        with ui.element("button").classes("evidence-asset-select").props(
                            f'type=button aria-label="Open evidence for {asset.display_name}"'
                        ).on("click", partial(self.select_evidence_asset, asset.id)):
                            ui.label(asset_kind_label(asset.kind, asset.normalized_key)).classes("evidence-asset-kind")
                            with ui.element("div").classes("evidence-asset-copy"):
                                ui.label(asset.display_name).classes("evidence-asset-name")
                                ui.label(asset.id).classes("record-id")
                            ui.label(f"{summary.evidence_count:02d} EVIDENCE").classes("evidence-asset-stat")
                            ui.label(f"{summary.relationship_count:02d} LINKS").classes("evidence-asset-stat")
                            ui.label(f"{summary.finding_count:02d} FINDINGS").classes("evidence-asset-stat")
                    link_host = ui.element("div")
                    self._evidence_link_hosts[asset.id] = (link_host, expand_button)
                    if expanded:
                        with link_host:
                            self._render_evidence_asset_links(asset.id)
            if not assets:
                ui.label("NO ASSETS IN THIS GROUP MATCH THE CURRENT SEARCH").classes(
                    "evidence-tree-empty"
                )
        rows = getattr(self, "_row_elements", {})
        rows["evidence_assets"] = row_elements
        self._row_elements = rows
        if total > EVIDENCE_CHILD_PAGE_SIZE:
            with ui.element("div").classes("evidence-child-pagination"):
                previous = ui.button(
                    icon="chevron_left", on_click=partial(self.change_evidence_bucket_page, -1)
                ).props("flat dense aria-label=Previous-evidence-assets").classes("asset-page-button")
                if not page_index:
                    previous.disable()
                ui.label(f"PAGE {page_index + 1:02d} / {page_count:02d} · {total:,} ITEMS").classes(
                    "asset-page-label evidence-child-page-label"
                )
                following = ui.button(
                    icon="chevron_right", on_click=partial(self.change_evidence_bucket_page, 1)
                ).props("flat dense aria-label=Next-evidence-assets").classes("asset-page-button")
                if page_index + 1 >= page_count:
                    following.disable()

    def _render_evidence_asset_links(self, asset_id: str) -> None:
        store = self.active_evidence_store()
        if store is None:
            return
        links, total = store.list_evidence_asset_links(asset_id, limit=EVIDENCE_LINK_LIMIT)
        with ui.element("div").classes("evidence-linked-assets"):
            for link in links:
                with ui.element("button").classes("evidence-linked-row").props(
                    f'type=button aria-label="Open linked asset {link.asset.display_name}"'
                ).on("click", partial(self.open_asset, link.asset.id)):
                    ui.label("↳").classes("evidence-link-glyph")
                    ui.label(link.relation.replace("_", " ").upper()).classes("evidence-link-relation")
                    ui.label(asset_kind_label(link.asset.kind, link.asset.normalized_key)).classes("evidence-linked-kind")
                    ui.label(link.asset.display_name).classes("evidence-linked-name")
                    ui.label(link.confidence.upper()).classes("evidence-link-confidence")
            if total > len(links):
                ui.label(f"{total - len(links):,} ADDITIONAL LINKS NOT SHOWN").classes(
                    "evidence-tree-limit"
                )

    def render_scope_workspace(self) -> None:
        records = self.filtered_scope_records()
        if records and self.selected_scope_id not in {item["id"] for item in records}:
            self.selected_scope_id = records[0]["id"]
        elif not records:
            self.selected_scope_id = None
        self.render_record_workspace(
            view_id="scope", title="Scope",
            index=f"{len(records):02d} RULES",
            filters=("ALL", "ALLOWED", "DENIED", "REVIEW REQUIRED"), records=records,
            columns=(("decision", "DECISION"), ("target", "TARGET"), ("type", "TYPE"),
                     ("ownership", "OWNERSHIP"), ("source", "SOURCE"), ("updated", "UPDATED")),
            selected_id=self.selected_scope_id, tone_key="decision",
        )

    def refresh_scope_results(self) -> None:
        if not hasattr(self, "scope_result_host"):
            return
        records = self.filtered_scope_records()
        if records and self.selected_scope_id not in {record["id"] for record in records}:
            self.selected_scope_id = records[0]["id"]
        elif not records:
            self.selected_scope_id = None
        self._refresh_record_results(
            view_id="scope", index=f"{len(records):02d} RULES", records=records,
            columns=(("decision", "DECISION"), ("target", "TARGET"), ("type", "TYPE"),
                     ("ownership", "OWNERSHIP"), ("source", "SOURCE"),
                     ("updated", "UPDATED")),
            selected_id=self.selected_scope_id or "", tone_key="decision",
        )

    def render_runs_workspace(self) -> None:
        records = self.filtered_run_records()
        if records and self.selected_run_id not in {record["id"] for record in records}:
            self.selected_run_id = records[0]["id"]
        elif not records:
            self.selected_run_id = None
        self.render_record_workspace(
            view_id="runs", title="Runs", index=f"{len(records):02d} RECORDS",
            filters=("ALL", "ACTIVE", "COMPLETED", "FAILED", "QUEUED", "CANCELLED"), records=records,
            columns=(("state", "STATE"), ("module", "MODULE"), ("target", "TARGET"),
                     ("scope", "SCOPE"), ("duration", "DURATION"), ("started", "STARTED")),
            selected_id=self.selected_run_id or "", tone_key="state",
        )

    def refresh_run_results(self) -> None:
        """Refresh run rows and state labels without rebuilding the Runs workspace."""
        if not hasattr(self, "runs_result_host"):
            return
        records = self.filtered_run_records()
        record_ids = {record["id"] for record in records}
        if self.selected_run_id not in record_ids:
            self.selected_run_id = records[0]["id"] if records else None
        self._refresh_record_results(
            view_id="runs",
            index=f"{len(records):02d} RECORDS",
            records=records,
            columns=(
                ("state", "STATE"), ("module", "MODULE"), ("target", "TARGET"),
                ("scope", "SCOPE"), ("duration", "DURATION"),
                ("started", "STARTED"),
            ),
            selected_id=self.selected_run_id or "",
            tone_key="state",
        )

    def render_record_workspace(
        self,
        *,
        view_id: str,
        title: str,
        index: str,
        filters: tuple[str, ...],
        records: tuple[dict[str, object], ...],
        columns: tuple[tuple[str, str], ...],
        selected_id: str,
        tone_key: str,
    ) -> None:
        """Render one of the project-aware record lists with a shared dense pattern."""
        self.render_workspace_breadcrumb()
        with ui.element("div").classes("title-row"):
            ui.label(title).classes("page-title")
            index_label = ui.label(index).classes("view-index")
            setattr(self, f"{view_id}_index_label", index_label)

        with ui.element("div").classes(f"record-filters {view_id}-filters"):
            if view_id == "scope":
                add_scope_button = ui.button(
                    "ADD SCOPE ITEM", icon="add", on_click=self.open_scope_add_dialog
                ).props("flat dense no-caps").classes("record-filter-button scope-add-button")
                if self.active_project is None:
                    add_scope_button.disable()
                self.scope_filter_buttons = {}
            for label in filters:
                if view_id == "runs":
                    ui.button(label, on_click=partial(self.set_run_state_filter, label)).props(
                        "flat dense no-caps"
                    ).classes(
                        "record-filter-button active"
                        if label == self.run_state_filter else "record-filter-button"
                    )
                elif view_id == "scope":
                    button = ui.button(
                        label, on_click=partial(self.set_scope_decision_filter, label)
                    ).props("flat dense no-caps").classes(
                        "record-filter-button active"
                        if label == self.scope_decision_filter else "record-filter-button"
                    )
                    self.scope_filter_buttons[label] = button
            if view_id == "runs":
                self.render_scope_state_filter("runs", "run-scope-filter")
            if view_id in {"evidence", "scope", "runs"}:
                self.render_record_pagination(view_id)

        result_host = ui.element("section").classes(f"record-table {view_id}-table")
        setattr(self, f"{view_id}_result_host", result_host)
        self._refresh_record_results(
            view_id=view_id,
            index=index,
            records=records,
            columns=columns,
            selected_id=selected_id,
            tone_key=tone_key,
        )

    def _refresh_record_results(
        self,
        *,
        view_id: str,
        index: str,
        records: tuple[dict[str, object], ...],
        columns: tuple[tuple[str, str], ...],
        selected_id: str,
        tone_key: str,
    ) -> None:
        """Replace one generic record table's rows while preserving its controls."""
        result_host = getattr(self, f"{view_id}_result_host", None)
        if result_host is None:
            return
        index_label = getattr(self, f"{view_id}_index_label", None)
        if index_label is not None:
            index_label.set_text(index)
        query = self.search_query.strip().casefold()
        if query and view_id == "evidence":
            store = self.active_evidence_store()
            detailed_matches = store.search_evidence_asset_ids(query) if store else set()
            visible_records = tuple(
                record for record in records
                if str(record["id"]) in detailed_matches
                or query in " ".join(str(value) for value in record.values()).casefold()
            )
        else:
            visible_records = tuple(
                record for record in records
                if not query
                or query in " ".join(str(value) for value in record.values()).casefold()
            )
        visible_sets = getattr(self, "_visible_record_sets", {})
        visible_sets[view_id] = visible_records
        self._visible_record_sets = visible_sets
        page_index = self.record_page_indexes.get(view_id, 0)
        page, page_index, page_count, start = self._record_page(
            visible_records, page_index
        )
        self.record_page_indexes[view_id] = page_index
        page_ids = {str(record["id"]) for record in page}
        if selected_id not in page_ids:
            selected_id = str(page[0]["id"]) if page else ""
            attribute = f"selected_{view_id.rstrip('s')}_id"
            if hasattr(self, attribute):
                setattr(self, attribute, selected_id or None)
        self.update_workspace_breadcrumb()

        noun = index.rsplit(" ", 1)[-1]
        if index_label is not None:
            end = start + len(page)
            index_label.set_text(
                f"{start + 1:,}-{end:,} / {len(visible_records):,} {noun}"
                if visible_records else f"0 / 0 {noun}"
            )
        self._update_record_pagination(view_id, page_index, page_count)

        result_host.clear()
        row_elements: dict[str, object] = {}
        with result_host:
            with ui.element("div").classes("record-row record-header"):
                for key, label in columns:
                    ui.label(label).classes(f"record-cell record-{key}")

            for record in page:
                tone = record[tone_key].lower().replace(" ", "-").replace("/", "-")
                classes = f"record-row tone-{tone}"
                if record["id"] == selected_id:
                    classes += " selected"
                with ui.element("button").classes(classes).props(
                    f'type=button aria-label="Open {view_id} record {record["id"]}"'
                ).on("click", partial(self.select_record, view_id, record["id"])) as row:
                    row_elements[str(record["id"])] = row
                    for column_index, (key, _label) in enumerate(columns):
                        if column_index == 1:
                            with ui.element("div").classes(f"record-cell record-{key} record-primary"):
                                ui.label(record[key]).classes("record-primary-value")
                                ui.label(record["id"]).classes("record-id")
                        else:
                            ui.label(record[key]).classes(f"record-cell record-{key}")
            if not page:
                ui.label(
                    f"NO {view_id.upper()} RECORDS MATCH THE CURRENT SEARCH"
                ).classes("module-empty")
        rows = getattr(self, "_row_elements", {})
        rows[view_id] = row_elements
        self._row_elements = rows

    # === END: PROJECT RECORD VIEWS ===

    # === START: MODULE CARD ===
    # One reusable card renderer handles every data-driven recon module.
    def single_tool_run_state(self, module_id: str) -> str:
        return "RUNNING" if module_id in self._running_module_runs.values() else "READY"

    def render_module_card(self, module: ModuleDefinition) -> None:
        selected = module.id == self.selected_module_id
        classes = "module-card selected" if selected else "module-card"
        with ui.element("button").classes(classes).props(
            f'type=button aria-label="Configure {module.description}"'
        ).on("click", partial(self.select_module, module.id)):
            with ui.element("div").classes("card-head"):
                with ui.element("div").classes("card-copy"):
                    ui.label(f"/ LAUNCHPAD / {module.bin.upper()}").classes("card-eyebrow")
                    ui.label(module.bin.upper()).classes("module-name")
                    ui.label(module.summary or module.description).classes("module-tool")
                icon(module.icon, "module-icon")
            with ui.element("div").classes("card-footer"):
                ui.label("MANUAL / SCOPE").classes("target-count")
                state = self.single_tool_run_state(module.id)
                label = ui.label(state).classes(
                    f"state {'interactive' if state == 'RUNNING' else 'muted'}"
                )
                self.module_state_labels[module.id] = label

    def web_discovery_health_state(self) -> str:
        states = tuple(
            self.module_health.get(module_id).state
            if self.module_health.get(module_id) is not None else "UNCHECKED"
            for module_id in ("01", "02", "04")
        )
        if all(state == "AVAILABLE" for state in states):
            return "AVAILABLE"
        if any(state in {"MISSING", "INCOMPATIBLE"} for state in states):
            return "BLOCKED"
        return "UNCHECKED"

    def render_web_discovery_card(self) -> None:
        selected = self.selected_module_id == WEB_DISCOVERY_ID
        classes = "module-card task-module-card selected" if selected else "module-card task-module-card"
        with ui.element("button").classes(classes).props(
            'type=button aria-label="Configure Web Discovery"'
        ).on("click", self.select_web_discovery_module):
            with ui.element("div").classes("card-head"):
                with ui.element("div").classes("card-copy"):
                    ui.label("DISCOVERY / MULTI-STEP").classes("card-eyebrow")
                    ui.label("Web Discovery").classes("module-name")
                    ui.label("SUBFINDER > DNSX > HTTPX").classes("module-tool")
                icon("account_tree", "module-icon")
            with ui.element("div").classes("card-footer"):
                ui.label("PROJECT SCOPE").classes("target-count")
                state = self.web_discovery_health_state()
                tone = "interactive" if state == "AVAILABLE" else "muted"
                ui.label(state).classes(f"state {tone}")

    def web_enumeration_health_state(self) -> str:
        try:
            chain = self.web_enumeration_module.get_chain(
                self.selected_enumeration_chain_id
            )
        except ScopeValidationError:
            return "BLOCKED"
        states = tuple(
            self.module_health.get(stage.module_id).state
            if self.module_health.get(stage.module_id) is not None else "UNCHECKED"
            for stage in chain.stages
        )
        if all(state == "AVAILABLE" for state in states):
            return "AVAILABLE"
        if any(state in {"MISSING", "INCOMPATIBLE"} for state in states):
            return "BLOCKED"
        return "UNCHECKED"

    def render_web_enumeration_card(self) -> None:
        selected = self.selected_module_id == WEB_ENUMERATION_ID
        classes = "module-card task-module-card selected" if selected else "module-card task-module-card"
        with ui.element("button").classes(classes).props(
            'type=button aria-label="Configure Web Enumeration"'
        ).on("click", self.select_web_enumeration_module):
            with ui.element("div").classes("card-head"):
                with ui.element("div").classes("card-copy"):
                    ui.label("ENUMERATION / MULTI-STEP").classes("card-eyebrow")
                    ui.label("Web Enumeration").classes("module-name")
                    ui.label("GAU / HTTPX / TLSX / FFUF").classes("module-tool")
                icon("manage_search", "module-icon")
            with ui.element("div").classes("card-footer"):
                ui.label("PROJECT ASSETS").classes("target-count")
                state = self.web_enumeration_health_state()
                tone = "interactive" if state == "AVAILABLE" else "muted"
                ui.label(state).classes(f"state {tone}")

    # === END: MODULE CARD ===

    # === START: NYI VIEW ===
    # Placeholder shared by navigation destinations that do not have a view yet.
    def render_nyi_view(self) -> None:
        view_name = VIEW_NAMES[self.active_view]
        with ui.element("section").classes("nyi-view"):
            with ui.element("div").classes("nyi-frame"):
                ui.label(f"/ {self.active_view.upper()}").classes("section-kicker")
                ui.label(view_name).classes("nyi-title")
                ui.label("NOT YET IMPLEMENTED").classes("nyi-status")
                ui.label("Launchpad is the current development focus.").classes("nyi-copy")
                ui.button(
                    "RETURN TO LAUNCHPAD",
                    icon="grid_view",
                    on_click=partial(self.navigate, "launchpad"),
                ).props("flat no-caps").classes("nyi-return")

    # === END: NYI VIEW ===

    # === START: RIGHT INSPECTOR ===
    # Shared right inspector dispatches to the active view's selected object.
    def render_empty_inspector(self, label: str, message: str | None = None) -> None:
        with ui.element("div").classes("inspector-header"):
            with ui.element("button").classes("inspector-toggle").props(
                f'type=button aria-label="{"Expand" if self.inspector_collapsed else "Collapse"} details" '
                f'aria-expanded={str(not self.inspector_collapsed).lower()}'
            ).on("click", self.toggle_inspector_collapsed):
                icon("chevron_left" if self.inspector_collapsed else "chevron_right")
            with ui.element("div").classes("inspector-header-copy"):
                ui.label(label.upper()).classes("panel-number")
                ui.label(
                    message or ("Open a project to view indexed records"
                    if self.active_project is None else "No indexed records yet")
                ).classes("panel-title")

    def render_inspector(self) -> None:
        self.command_preview_host = None
        self.command_target_count = None
        self.inspector.clear()
        if self.inspector_collapsed and self.active_view in {"assets", "evidence"}:
            with self.inspector:
                self.render_empty_inspector(self.active_view.title(), "Details collapsed")
            return
        if self.active_view == "findings":
            with self.inspector:
                visible_sets = getattr(self, "_visible_record_sets", {})
                records = (
                    visible_sets["findings"]
                    if "findings" in visible_sets else self.filtered_finding_records()
                )
                if not records:
                    self.render_empty_inspector("Findings")
                    return
                record = self._record(records, self.selected_finding_id or records[0]["id"])
                self.render_finding_inspector(record)
            return
        if self.active_view == "assets":
            with self.inspector:
                visible_sets = getattr(self, "_visible_record_sets", {})
                records = (
                    visible_sets["assets"]
                    if "assets" in visible_sets else ()
                )
                if not records:
                    self.render_empty_inspector("Assets")
                    return
                record = self._record(records, self.selected_asset_id or records[0]["id"])
                store = self.active_evidence_store()
                details = store.asset_related_details(record["id"]) if store else {}
                related_fields = tuple(
                    (label, value if len(value) <= 2000 else value[:2000] + "...")
                    for label, value in ((label, details.get(key) or "\u2014") for key, label in (
                        ("ips", "IP"), ("urls", "URL"), ("hosts", "HOSTS"),
                    ))
                )
                self.render_record_inspector(
                    record, "ASSET", record["name"], f"{record['type']} / {record['scope']}",
                    (*related_fields, ("RELATIONS", record["relations"]), ("PORTS", record["ports"]),
                     ("SCOPE", record["scope"]), ("SOURCE", record["source"]),
                     ("FIRST SEEN", record["first_seen"]), ("LAST SEEN", record["last_seen"])),
                    (("TECHNOLOGY", record["technology"]), ("PROVENANCE", record["provenance"]),
                     ("NOTES", record["notes"])), record["scope"],
                )
            return
        if self.active_view == "evidence":
            with self.inspector:
                if self.selected_evidence_id:
                    try:
                        record = self.evidence_node_record(self.selected_evidence_id)
                    except KeyError:
                        self.selected_evidence_id = None
                    else:
                        self.render_evidence_inspector(record)
                        return
                records = self.evidence_anchor_records()
                record = next(
                    (
                        item for item in records
                        if item["id"] == self.selected_evidence_anchor_id
                    ),
                    records[0] if records else None,
                )
                if record is None:
                    self.render_empty_inspector("Evidence")
                    return
                self.render_evidence_anchor_inspector(record)
            return
        if self.active_view == "scope":
            with self.inspector:
                visible_sets = getattr(self, "_visible_record_sets", {})
                records = (
                    visible_sets["scope"]
                    if "scope" in visible_sets else self.scope_records()
                )
                if not records:
                    self.render_empty_inspector("Scope")
                    return
                record = self._record(records, self.selected_scope_id or records[0]["id"])
                self.render_record_inspector(
                    record, "SCOPE RULE", record["target"], record["decision"],
                    (("DECISION", record["decision"]), ("OWNERSHIP", record["ownership"]),
                     ("TYPE", record["type"]), ("SOURCE", record["source"]),
                     ("UPDATED", record["updated"])),
                    (("APPLIES TO", record["applies"]), ("RATIONALE", record["reason"]),
                     ("NOTES", record["notes"])), record["decision"],
                )
            return
        if self.active_view == "runs":
            with self.inspector:
                visible_sets = getattr(self, "_visible_record_sets", {})
                records = (
                    visible_sets["runs"]
                    if "runs" in visible_sets else self.filtered_run_records()
                )
                if not records:
                    self.render_empty_inspector("Runs", "No runs match the current filters")
                    return
                record = self._record(records, self.selected_run_id or records[0]["id"])
                self.render_run_inspector(record)
            return
        if self.active_view != "launchpad":
            return

        if self.selected_module_id == WEB_DISCOVERY_ID:
            with self.inspector:
                self.render_web_discovery_inspector()
            return
        if self.selected_module_id == WEB_ENUMERATION_ID:
            with self.inspector:
                self.render_web_enumeration_inspector()
            return

        module = self.selected_module
        profile = self._selected_profile(module)
        target_mode = self.target_modes[module.id]
        with self.inspector:
            with ui.element("div").classes("inspector-header"):
                with ui.element("button").classes("inspector-toggle").props(
                    f'type=button aria-label="{"Expand module configuration" if self.inspector_collapsed else "Collapse module configuration"}"'
                ).on("click", self.toggle_inspector_collapsed):
                    icon("chevron_left" if self.inspector_collapsed else "chevron_right")
                with ui.element("div").classes("inspector-header-copy"):
                    ui.label(f"CONFIG / {module.bin.upper()}").classes("panel-number")
                    ui.label(module.description).classes("panel-title")
                    health = self.module_health.get(module.id)
                    ui.label(
                        f"{module.bin.upper()} / {health.state if health else 'UNCHECKED'}"
                    ).classes("panel-tool")

            if self.inspector_collapsed:
                return

            with ui.element("div").classes("inspector-body"):
                with ui.element("div").classes("field"):
                    ui.label("TARGETS").classes("field-label")
                    with ui.element("div").classes("target-mode"):
                        for label, mode in (("DIRECT", "direct"), ("PROJECT ASSETS", "project")):
                            classes = "target-mode-item active" if target_mode == mode else "target-mode-item"
                            with ui.element("button").classes(classes).props("type=button").on(
                                "click", partial(self.set_target_mode, mode)
                            ):
                                ui.label(label)

                    if target_mode == "direct":
                        ui.textarea(
                            value=self.direct_targets[module.id],
                            placeholder=module.target_placeholder,
                            on_change=partial(self.set_direct_target, module.id),
                        ).props("dense outlined autogrow").classes("config-control")
                        ui.button(
                            "+ ADD TARGET ON A NEW LINE",
                            on_click=lambda: ui.notify("Enter one target per line"),
                        ).props("flat dense no-caps").classes("text-action")
                    else:
                        project = self.active_project
                        target_sets = ScopeStore(project.path).load().target_sets if project else ()
                        options = {item.id: f"{item.name} / {len(item.targets)} targets" for item in target_sets}
                        selected_set = self.selected_target_sets.get(module.id)
                        if not selected_set and target_sets:
                            selected_set = target_sets[0].id
                            self.selected_target_sets[module.id] = selected_set
                        ui.select(
                            options, value=selected_set,
                            on_change=partial(self.set_target_set, module.id),
                        ).props("dense outlined options-dense").classes("config-control")
                        if not target_sets:
                            ui.label("NO SAVED TARGET SETS IN ACTIVE PROJECT").classes("field-help")

                with ui.element("div").classes("field"):
                    ui.label("SCAN PROFILE").classes("field-label")
                    ui.select(
                        list(module.profile_names), value=profile.name,
                        on_change=partial(self.set_profile, module.id),
                    ).props(
                        "dense outlined options-dense"
                    ).classes("config-control")
                    ui.button(
                        "EDIT / CREATE PROFILES",
                        on_click=self.open_selected_module_settings,
                    ).props("flat dense no-caps").classes("text-action")

                with ui.element("div").classes("field"):
                    ui.label("ADDITIONAL ARGUMENTS").classes("field-label")
                    placeholder = {
                        "ffuf": '-w "/path/to/wordlist" -recursion-depth 2',
                        "brutepyweb": '-p "/path/to/passwords" --username user',
                        "nmap": "--top-ports 100",
                        "subfinder": "-all",
                        "dnsx": "-a -resp",
                        "gau": "--providers wayback",
                        "tlsx": "-san -cn",
                        "nuclei": "-severity high,critical",
                        "sqlmap": "-p id",
                    }.get(module.adapter, 'e.g. -H "X-Test: value"')
                    ui.textarea(
                        value=self.additional_arguments.get(module.id, ""),
                        placeholder=placeholder,
                        on_change=partial(self.set_additional_arguments, module.id),
                    ).props("dense outlined autogrow debounce=200").classes("config-control")

                with ui.element("div").classes("field"):
                    ui.label("COMMAND PREVIEW").classes("field-label")
                    self.command_preview_host = ui.element("div").classes("command-preview")

                with ui.element("div").classes("run-context"):
                    ui.label("TARGET COUNT")
                    self.command_target_count = ui.label("").classes("run-context-value")
                self.refresh_single_tool_command_preview()

                ui.button(
                    "LAUNCH",
                    icon="play_arrow",
                    on_click=self.launch_selected_module,
                ).props("unelevated no-caps").classes("launch-button")

    def render_web_discovery_inspector(self) -> None:
        with ui.element("div").classes("inspector-header"):
            with ui.element("button").classes("inspector-toggle").props(
                f'type=button aria-label="{"Expand module configuration" if self.inspector_collapsed else "Collapse module configuration"}"'
            ).on("click", self.toggle_inspector_collapsed):
                icon("chevron_left" if self.inspector_collapsed else "chevron_right")
            with ui.element("div").classes("inspector-header-copy"):
                ui.label("CONFIG / WEB DISCOVERY").classes("panel-number")
                ui.label("Web Discovery").classes("panel-title")
                ui.label(
                    f"MULTI-STEP / {self.web_discovery_health_state()}"
                ).classes("panel-tool")

        if self.inspector_collapsed:
            return

        project = self.active_project
        rules = ScopeStore(project.path).load().rules if project else ()
        compatible_rules = tuple(
            rule for rule in rules if self.web_discovery_module.supports_scope_rule(rule)
        )
        compatible_ids = {rule.id for rule in compatible_rules}
        selected_ids = tuple(
            rule_id for rule_id in self.selected_discovery_scope_ids
            if rule_id in compatible_ids
        )
        if selected_ids != self.selected_discovery_scope_ids:
            self.selected_discovery_scope_ids = selected_ids

        with ui.element("div").classes("inspector-body"):
            with ui.element("div").classes("field"):
                ui.label("DISCOVERY PROFILE").classes("field-label")
                ui.select(
                    {profile.id: profile.name for profile in WEB_DISCOVERY_PROFILES},
                    value=self.selected_discovery_profile_id,
                    on_change=self.set_web_discovery_profile,
                ).props("dense outlined options-dense").classes("config-control")
                profile = self.web_discovery_module.get_profile(
                    self.selected_discovery_profile_id
                )
                ui.label(profile.description.upper()).classes("field-help")

            with ui.element("div").classes("field"):
                ui.label("SCOPE SEEDS").classes("field-label")
                options = {
                    rule.id: f"{rule.target.value} / {asset_kind_label(rule.target.kind.value, rule.target.normalized)}"
                    for rule in compatible_rules
                }
                ui.select(
                    options,
                    value=list(selected_ids),
                    on_change=self.set_web_discovery_scope_items,
                    multiple=True,
                ).props("dense outlined options-dense use-chips").classes("config-control")
                if project is None:
                    ui.label("OPEN A PROJECT TO SELECT SCOPE ITEMS").classes("field-help")
                elif not compatible_rules:
                    ui.label(
                        "ADD AN ALLOWED DOMAIN OR HTTP/S URL TO SCOPE"
                    ).classes("field-help")
                else:
                    ui.label(
                        "WILDCARD DOMAINS USE THEIR BASE DOMAIN AS THE DISCOVERY SEED"
                    ).classes("field-help")

            with ui.element("div").classes("field"):
                ui.label("STAGES").classes("field-label")
                for index, (tool, purpose) in enumerate((
                    ("SUBFINDER", "PASSIVE SUBDOMAIN DISCOVERY"),
                    ("DNSX", "DNS RESOLUTION"),
                    ("HTTPX", "LIVE WEB VALIDATION"),
                ), start=1):
                    with ui.element("div").classes("workflow-stage"):
                        ui.label(f"{index:02d}").classes("workflow-stage-number")
                        with ui.element("div"):
                            ui.label(tool).classes("workflow-stage-tool")
                            ui.label(purpose).classes("workflow-stage-purpose")

            with ui.element("div").classes("field"):
                ui.label("PER-STAGE TIMEOUT / SECONDS").classes("field-label")
                ui.input(
                    value=self.web_discovery_timeout,
                    placeholder="optional / no limit",
                    on_change=self.set_web_discovery_timeout,
                ).props("dense outlined clearable type=number min=1").classes("config-control")

            seeds: tuple[Target, ...] = ()
            seed_error = ""
            if project is not None and selected_ids:
                try:
                    seeds = self.web_discovery_module.scope_seeds(rules, selected_ids)
                except ScopeValidationError as error:
                    seed_error = str(error)

            with ui.element("div").classes("field"):
                ui.label("COMMAND PREVIEW").classes("field-label")
                ui.label(
                    "DOWNSTREAM TARGET FILES ARE POPULATED FROM THE PREVIOUS STAGE"
                ).classes("field-help")
                with ui.element("div").classes("workflow-command-list"):
                    if project is not None and seeds:
                        try:
                            previews = self.web_discovery_module.preview(
                                seeds,
                                project_id=project.id,
                                project_name=project.name,
                                scope_enforced=self.scope_enforced,
                                profile_id=self.selected_discovery_profile_id,
                                proxy=self.proxy_config(),
                            )
                            for stage_name, command in previews:
                                with ui.element("div").classes("workflow-command"):
                                    ui.label(stage_name.upper()).classes("workflow-command-stage")
                                    ui.label(shlex.join(command.argv)).classes("workflow-command-text")
                        except (ExecutionError, KeyError, ValueError) as error:
                            ui.label(str(error)).classes("field-help")
                    else:
                        ui.label(seed_error or "SELECT SCOPE ITEMS TO PREVIEW").classes("field-help")

            with ui.element("div").classes("run-context"):
                ui.label("SEED COUNT")
                ui.label(f"{len(seeds):02d} / PROJECT SCOPE").classes("run-context-value")

            self.web_discovery_launch_button = ui.button(
                "LAUNCH WEB DISCOVERY",
                icon="play_arrow",
                on_click=self.launch_web_discovery,
            ).props("unelevated no-caps").classes("launch-button")
            if self.web_discovery_running or project is None or not seeds:
                self.web_discovery_launch_button.disable()

    def render_web_enumeration_inspector(self) -> None:
        with ui.element("div").classes("inspector-header"):
            with ui.element("button").classes("inspector-toggle").props(
                f'type=button aria-label="{"Expand module configuration" if self.inspector_collapsed else "Collapse module configuration"}"'
            ).on("click", self.toggle_inspector_collapsed):
                icon("chevron_left" if self.inspector_collapsed else "chevron_right")
            with ui.element("div").classes("inspector-header-copy"):
                ui.label("CONFIG / WEB ENUMERATION").classes("panel-number")
                ui.label("Web Enumeration").classes("panel-title")
                ui.label(
                    f"MULTI-STEP / {self.web_enumeration_health_state()}"
                ).classes("panel-tool")

        if self.inspector_collapsed:
            return

        project = self.active_project
        store = self.active_evidence_store()
        chains = self.web_enumeration_module.chains
        chain_ids = {chain.id for chain in chains}
        if self.selected_enumeration_chain_id not in chain_ids:
            self.selected_enumeration_chain_id = chains[0].id
        chain = self.web_enumeration_module.get_chain(
            self.selected_enumeration_chain_id
        )
        scope_items = tuple(
            rule for rule in store.list_scope_rules()
            if str(rule["scope_status"]) != "denied"
        ) if store is not None else ()
        scope_ids = {str(rule["id"]) for rule in scope_items}
        if self.selected_enumeration_scope_id not in scope_ids:
            self.selected_enumeration_scope_id = (
                str(scope_items[0]["id"]) if scope_items else None
            )

        summary = None
        summary_error = ""
        if store is not None and self.selected_enumeration_scope_id:
            try:
                summary = self.web_enumeration_module.summarize(
                    store,
                    self.selected_enumeration_scope_id,
                    chain.id,
                )
            except (KeyError, ScopeValidationError, ValueError) as error:
                summary_error = str(error)

        with ui.element("div").classes("inspector-body"):
            with ui.element("div").classes("field"):
                ui.label("TOOL CHAIN").classes("field-label")
                ui.select(
                    {item.id: item.name for item in chains},
                    value=chain.id,
                    on_change=self.set_web_enumeration_chain,
                ).props("dense outlined options-dense").classes("config-control")
                ui.label(chain.description.upper()).classes("field-help")

            with ui.element("div").classes("field"):
                ui.label("SCOPE ITEM").classes("field-label")
                ui.select(
                    {
                        str(rule["id"]): self._enumeration_scope_label(rule)
                        for rule in scope_items
                    },
                    value=self.selected_enumeration_scope_id,
                    on_change=self.set_web_enumeration_scope_item,
                ).props("dense outlined options-dense").classes("config-control")
                if project is None:
                    ui.label("OPEN A PROJECT TO SELECT SCOPE ITEMS").classes("field-help")
                elif not scope_items:
                    ui.label("ADD SCOPE AND RUN WEB DISCOVERY FIRST").classes("field-help")
                else:
                    ui.label(
                        "EXACT RULES EXCLUDE SUBDOMAINS; WILDCARDS INCLUDE THEM"
                    ).classes("field-help")

            with ui.element("div").classes("field"):
                ui.label("TARGET SNAPSHOT").classes("field-label")
                if summary is None:
                    ui.label(summary_error or "SELECT A SCOPE ITEM").classes("field-help")
                else:
                    ui.label(
                        f"{summary.compatible_count:,} COMPATIBLE / "
                        f"{summary.omitted_count:,} INCOMPATIBLE OMITTED"
                    ).classes("field-help")
                    for item in summary.preview:
                        ui.label(
                            f"{asset_kind_label(item.kind, item.target.normalized)} / {item.target.normalized}"
                        ).classes("workflow-command-text")
                    if summary.compatible_count > len(summary.preview):
                        ui.label(
                            f"+ {summary.compatible_count - len(summary.preview):,} MORE"
                        ).classes("field-help")

            with ui.element("div").classes("field"):
                ui.label("STAGES").classes("field-label")
                for index, stage in enumerate(chain.stages, start=1):
                    module = self.module_catalog.get(stage.module_id)
                    with ui.element("div").classes("workflow-stage"):
                        ui.label(f"{index:02d}").classes("workflow-stage-number")
                        with ui.element("div"):
                            ui.label(module.bin.upper()).classes("workflow-stage-tool")
                            ui.label(stage.purpose).classes("workflow-stage-purpose")

            if any(stage.module_id == "07" for stage in chain.stages):
                if not self.web_enumeration_wordlist:
                    self._reset_ffuf_wordlist_defaults()
                with ui.element("div").classes("field"):
                    ui.label("FFUF WORDLIST").classes("field-label")
                    ui.select(
                        self.ffuf_wordlist_options(self.web_enumeration_wordlist),
                        value=self.web_enumeration_wordlist or None,
                        on_change=self.set_web_enumeration_wordlist,
                        with_input=True,
                        new_value_mode="add-unique",
                        clearable=True,
                    ).props("dense outlined options-dense").classes("config-control")
                    ui.label(
                        "SECLISTS OR PROJECT WORDLISTS / CUSTOM ABSOLUTE PATHS ACCEPTED"
                    ).classes("field-help")
                    ui.label("ONE FFUF RUN IS CREATED PER INDEXED WEB URL").classes("field-help")
                with ui.element("div").classes("field"):
                    ui.label("RECURSION DEPTH").classes("field-label")
                    ui.input(
                        value=self.web_enumeration_depth,
                        on_change=self.set_web_enumeration_depth,
                    ).props("dense outlined type=number min=1 max=10").classes("config-control")
                    ui.label("DEFAULT RECURSION FOLLOWS DISCOVERED DIRECTORIES ONLY").classes("field-help")

            with ui.element("div").classes("field"):
                ui.label("PER-STAGE TIMEOUT / SECONDS").classes("field-label")
                ui.input(
                    value=self.web_enumeration_timeout,
                    placeholder="optional / no limit",
                    on_change=self.set_web_enumeration_timeout,
                ).props("dense outlined clearable type=number min=1").classes("config-control")

            with ui.element("div").classes("field"):
                ui.label("COMMAND PREVIEW").classes("field-label")
                ui.label(
                    "TARGET FILES CONTAIN THE COMPLETE LAUNCH-TIME ASSET SNAPSHOT"
                ).classes("field-help")
                with ui.element("div").classes("workflow-command-list"):
                    if project is not None and summary is not None and summary.preview:
                        try:
                            previews = self.web_enumeration_module.preview(
                                summary,
                                project_id=project.id,
                                project_name=project.name,
                                scope_enforced=self.scope_enforced,
                                wordlist=self.web_enumeration_wordlist,
                                recursion_depth=(
                                    int(self.web_enumeration_depth or "2")
                                    if any(stage.module_id == "07" for stage in chain.stages)
                                    else 2
                                ),
                                proxy=self.proxy_config(),
                            )
                            for stage, command in previews:
                                module = self.module_catalog.get(stage.module_id)
                                with ui.element("div").classes("workflow-command"):
                                    ui.label(module.bin.upper()).classes("workflow-command-stage")
                                    ui.label(shlex.join(command.argv)).classes("workflow-command-text")
                        except (ExecutionError, KeyError, ValueError) as error:
                            ui.label(str(error)).classes("field-help")
                    else:
                        ui.label(summary_error or "NO COMPATIBLE ASSETS TO PREVIEW").classes("field-help")

            with ui.element("div").classes("run-context"):
                ui.label("TARGET COUNT")
                ui.label(
                    f"{summary.compatible_count if summary else 0:,} / PROJECT SCOPE"
                ).classes("run-context-value")

            self.web_enumeration_launch_button = ui.button(
                "LAUNCH WEB ENUMERATION",
                icon="play_arrow",
                on_click=self.launch_web_enumeration,
            ).props("unelevated no-caps").classes("launch-button")
            if (
                self.web_enumeration_running
                or project is None
                or summary is None
                or summary.compatible_count == 0
                or (
                    any(stage.module_id == "07" for stage in chain.stages)
                    and not self.web_enumeration_wordlist
                )
            ):
                self.web_enumeration_launch_button.disable()

    def render_finding_inspector(self, finding: dict[str, str]) -> None:
        """Render details for the selected finding in the shared right inspector."""
        with ui.element("div").classes("inspector-header finding-inspector-header"):
            with ui.element("button").classes("inspector-toggle").props(
                f'type=button aria-label="{"Expand finding details" if self.inspector_collapsed else "Collapse finding details"}"'
            ).on("click", self.toggle_inspector_collapsed):
                icon("chevron_left" if self.inspector_collapsed else "chevron_right")
            with ui.element("div").classes("inspector-header-copy"):
                ui.label(f"FINDING / {finding['id']}").classes("panel-number")
                ui.label(finding["title"]).classes("panel-title finding-panel-title")
                ui.label(finding["severity"].upper()).classes(
                    f"finding-detail-severity severity-{finding['severity']}"
                )

        if self.inspector_collapsed:
            return

        with ui.element("div").classes("inspector-body finding-detail"):
            for label, value in (
                ("ASSET", finding["asset"]),
                ("SCOPE", finding["scope"]),
                ("LOCATION", finding["location"]),
                ("SOURCE", finding["source"].upper()),
                ("CONFIDENCE", finding["confidence"].upper()),
                ("FIRST SEEN", finding["seen"]),
            ):
                with ui.element("div").classes("finding-detail-row"):
                    ui.label(label).classes("finding-detail-label")
                    ui.label(value).classes("finding-detail-value")

            ui.label("LIFECYCLE").classes("field-label")
            ui.select(
                {
                    state.value: state.value.replace("_", " ").upper()
                    for state in FindingState
                },
                value=finding["state"],
                on_change=partial(self.set_finding_state, finding["id"]),
            ).props("dense outlined options-dense").classes("config-control")

            password = finding.get("password", "")
            if password:
                self.render_finding_password(password)

            for label, value in (
                ("DESCRIPTION", finding["description"]),
                ("EVIDENCE", finding["evidence"]),
                ("RECOMMENDATION", finding["recommendation"]),
            ):
                with ui.element("section").classes("finding-detail-section"):
                    ui.label(label).classes("field-label")
                    ui.label(value).classes("finding-detail-copy")

    def render_evidence_anchor_inspector(self, record: dict[str, object]) -> None:
        """Show a compact summary for the selected scope-derived Evidence root."""
        with ui.element("div").classes("inspector-header evidence-inspector-header"):
            with ui.element("button").classes("inspector-toggle").props(
                f'type=button aria-label="{"Expand" if self.inspector_collapsed else "Collapse"} evidence details"'
            ).on("click", self.toggle_inspector_collapsed):
                icon("chevron_left" if self.inspector_collapsed else "chevron_right")
            with ui.element("div").classes("inspector-header-copy"):
                ui.label(f"EVIDENCE ROOT / {record['id']}").classes("panel-number")
                ui.label(str(record["label"])).classes("panel-title evidence-panel-title")
                ui.label(f"{record['kind']} / {record['scope']}").classes(
                    f"panel-tool record-tone tone-{str(record['scope']).lower()}"
                )
        if self.inspector_collapsed:
            return
        with ui.element("div").classes("inspector-body evidence-detail"):
            ui.label("SCOPE ANCHOR SUMMARY").classes("field-label")
            with ui.element("div").classes("evidence-root-summary"):
                for label, value in (
                    ("ASSETS", record["assets"]),
                    ("HOSTS", record["hostnames"]),
                    ("ADDRESSES", record["addresses"]),
                    ("SERVICES", record["services"]),
                    ("URLS", record["urls"]),
                    ("FINDINGS", record["findings"]),
                    ("SOURCES", record["sources"]),
                    ("LAST SEEN", record["updated"] or "—"),
                ):
                    with ui.element("div").classes("evidence-root-stat"):
                        ui.label(label).classes("finding-detail-label")
                        ui.label(str(value)).classes("finding-detail-value")
            ui.label("SCOPE RULES").classes("field-label evidence-subheading")
            with ui.element("div").classes("evidence-identifiers"):
                for rule_id in record["rule_ids"]:
                    with ui.element("div").classes("evidence-identifier"):
                        ui.label("RULE").classes("evidence-identifier-type")
                        ui.label(str(rule_id)).classes("evidence-identifier-value")
                if not record["rule_ids"]:
                    ui.label("Assets without a matching scope rule.").classes("evidence-context")

    def render_evidence_inspector(self, record: dict[str, object]) -> None:
        """Show a bounded set of identifiers and observations for one asset."""
        with ui.element("div").classes("inspector-header evidence-inspector-header"):
            with ui.element("button").classes("inspector-toggle").props(
                f'type=button aria-label="{"Expand evidence details" if self.inspector_collapsed else "Collapse evidence details"}"'
            ).on("click", self.toggle_inspector_collapsed):
                icon("chevron_left" if self.inspector_collapsed else "chevron_right")
            with ui.element("div").classes("inspector-header-copy"):
                ui.label(f"EVIDENCE NODE / {record['id']}").classes("panel-number")
                ui.label(str(record["identifier"])).classes("panel-title evidence-panel-title")
                ui.label(f"{record['kind']} / {record['scope']}").classes("panel-tool record-tone tone-in-scope")

        if self.inspector_collapsed:
            return

        with ui.element("div").classes("inspector-body evidence-detail"):
            with ui.element("div").classes("evidence-scope-banner"):
                icon("gpp_good" if record["scope"] == "IN SCOPE" else "help_outline")
                with ui.element("div"):
                    ui.label(str(record["scope"])).classes("evidence-scope-state")
                    ui.label(f"ANCHOR / {record['scope_anchor']}").classes("evidence-scope-anchor")

            ui.label(str(record["context"])).classes("evidence-context")

            findings = record["findings"]
            if findings:
                ui.label("FINDINGS").classes("field-label evidence-subheading")
                for finding in findings:
                    with ui.element("section").classes("finding-detail-section evidence-finding"):
                        ui.label(str(finding["title"])).classes("evidence-artifact-name")
                        ui.select(
                            {
                                state.value: state.value.replace("_", " ").upper()
                                for state in FindingState
                            },
                            value=finding["state"],
                            on_change=partial(self.set_finding_state, finding["id"]),
                        ).props("dense outlined options-dense").classes("config-control")
                        password = str(finding["password"])
                        if password:
                            self.render_finding_password(password)

            ui.label("RELATED IDENTIFIERS").classes("field-label evidence-subheading")
            with ui.element("div").classes("evidence-identifiers"):
                for identifier_id, identifier_type, value in record["identifiers"]:
                    with ui.element("button").classes("evidence-identifier").props(
                        f'type=button aria-label="Open asset {identifier_id}"'
                    ).on("click", partial(self.open_asset, identifier_id)):
                        ui.label(identifier_type).classes("evidence-identifier-type")
                        ui.label(value).classes("evidence-identifier-value")

            with ui.element("div").classes("evidence-artifact-heading"):
                ui.label("LATEST EVIDENCE").classes("field-label")
                ui.label(f"UP TO {EVIDENCE_LINK_LIMIT:02d} RECORDS").classes("settings-meta")
            with ui.element("div").classes("evidence-artifacts"):
                for artifact_type, artifact_id, name, source, integrity, artifact_path in record["artifacts"]:
                    artifact_row = ui.element("button").classes("evidence-artifact").props(
                        f'type=button aria-label="Open asset {record["id"]} from evidence {artifact_id}"'
                    ).on("click", partial(self.open_asset, str(record["id"])))
                    with artifact_row:
                        ui.label(artifact_type).classes("evidence-artifact-type")
                        with ui.element("div").classes("evidence-artifact-copy"):
                            ui.label(name).classes("evidence-artifact-name")
                            ui.label(f"{artifact_id} / {source}").classes("record-id")
                        ui.label(integrity).classes("evidence-artifact-integrity")

    def render_record_inspector(
        self,
        record: dict[str, str],
        kind: str,
        title: str,
        subtitle: str,
        fields: tuple[tuple[str, str], ...],
        sections: tuple[tuple[str, str], ...],
        tone: str,
    ) -> None:
        """Render consistent details for assets, evidence, scope rules, and runs."""
        tone_class = tone.lower().replace(" ", "-").replace("/", "-")
        with ui.element("div").classes("inspector-header record-inspector-header"):
            with ui.element("button").classes("inspector-toggle").props(
                f'type=button aria-label="{"Expand details" if self.inspector_collapsed else "Collapse details"}"'
            ).on("click", self.toggle_inspector_collapsed):
                icon("chevron_left" if self.inspector_collapsed else "chevron_right")
            with ui.element("div").classes("inspector-header-copy"):
                ui.label(f"{kind} / {record['id']}").classes("panel-number")
                ui.label(title).classes("panel-title record-panel-title")
                ui.label(subtitle).classes(f"panel-tool record-tone tone-{tone_class}")

        if self.inspector_collapsed:
            return

        with ui.element("div").classes("inspector-body record-detail"):
            for label, value in fields:
                with ui.element("div").classes("finding-detail-row"):
                    ui.label(label).classes("finding-detail-label")
                    ui.label(value).classes("finding-detail-value")
            for label, value in sections:
                with ui.element("section").classes("finding-detail-section"):
                    ui.label(label).classes("field-label")
                    ui.label(value).classes("finding-detail-copy")

    def render_run_inspector(self, record: dict[str, str]) -> None:
        """Render run metadata plus safe artifact preview/download actions."""
        run = self.run_manifest(record["id"])
        self.render_record_inspector(
            record, "RUN", record["module"], record["state"],
            (("TARGET", record["target"]), ("SCOPE", record["scope"]),
             ("PROJECT", record["project"]),
             ("PROFILE", record["profile"]), ("DURATION", record["duration"]),
             ("STARTED", record["started"]), ("EXIT CODE", record["exit_code"]),
             ("EVIDENCE", record["evidence_state"])),
            (("EXECUTION CONTEXT", record["context"]), ("COMMAND", record["command"]),
             ("SUMMARY", record["summary"]),
             ("EVIDENCE INGESTION", record["evidence_summary"])), record["state"],
        )
        if self.inspector_collapsed:
            return
        with ui.element("section").classes("run-artifacts"):
            ui.label(f"ARTIFACTS / {len(run.artifacts):02d}").classes("field-label")
            for artifact in run.artifacts:
                with ui.element("div").classes("run-artifact-row"):
                    with ui.element("div").classes("run-artifact-copy"):
                        ui.label(artifact.path).classes("settings-project-name")
                        ui.label(f"{artifact.size} bytes / {artifact.sha256[:12]}").classes("settings-meta")
                    ui.button(
                        "VIEW", on_click=partial(self.open_artifact, run.id, artifact.path)
                    ).props("flat dense no-caps").classes("settings-action")
                    ui.button(
                        "GET", on_click=partial(self.download_artifact, run.id, artifact.path)
                    ).props("flat dense no-caps").classes("settings-action primary")

    # === END: RIGHT INSPECTOR ===

    # === START: SETTINGS DIALOG ===
    # Modal-style settings workspace with internal section navigation.
    def render_settings_dialog(self) -> None:
        with ui.dialog().classes("settings-dialog").on("hide", self.sync_settings_closed) as self.settings_dialog:
            with ui.card().classes("settings-modal"):
                with ui.element("header").classes("settings-header"):
                    with ui.element("div"):
                        ui.label("NULL//BOUND / CONTROL PLANE").classes("section-kicker")
                        ui.label("Settings").classes("settings-title")
                    with ui.element("button").classes("settings-close").props(
                        'type=button aria-label="Close settings" data-escape-close=true'
                    ).on("click", self.close_settings):
                        ui.label("×")

                with ui.element("div").classes("settings-layout"):
                    self.settings_nav = ui.element("nav").classes("settings-nav")
                    self.settings_content = ui.element("main").classes("settings-content")

        self.render_settings_navigation()
        self.render_settings_content()

    def render_settings_navigation(self) -> None:
        self.settings_nav.clear()
        with self.settings_nav:
            ui.label("CONFIGURATION").classes("settings-nav-label")
            for icon_name, label, section in SETTINGS_SECTIONS:
                classes = "settings-nav-item active" if section == self.settings_section else "settings-nav-item"
                with ui.element("button").classes(classes).props("type=button").on(
                    "click", partial(self.select_settings_section, section)
                ):
                    icon(icon_name)
                    ui.label(label)

    def render_settings_content(self) -> None:
        self.settings_content.clear()
        with self.settings_content:
            if self.settings_section == "general":
                self.render_general_settings()
            elif self.settings_section == "projects":
                self.render_project_settings()
            elif self.settings_section == "proxy":
                self.render_proxy_settings()
            elif self.settings_section == "modules":
                self.render_module_settings()
            else:
                self.render_appearance_settings()

    def render_settings_heading(self, title: str, copy: str) -> None:
        ui.label(f"SETTINGS / {title.upper()}").classes("section-kicker")
        ui.label(title).classes("settings-section-title")
        ui.label(copy).classes("settings-section-copy")

    def render_general_settings(self) -> None:
        self.render_settings_heading("General", "Local runtime, storage, and execution defaults.")
        with ui.element("section").classes("settings-group"):
            ui.label("APPLICATION").classes("settings-group-title")
            self.render_setting_field("DEFAULT PROJECT LOCATION", str(self.project_workspace.store.root), readonly=True)
            with ui.element("div").classes("settings-field-grid"):
                self.render_setting_field("NETWORK BIND", self.app_config.host, readonly=True)
                self.render_setting_field("PORT", str(self.app_config.port), readonly=True)
            if self.app_config.remote_access_warning:
                ui.label(self.app_config.remote_access_warning).classes("settings-note warning")
            else:
                ui.label("LOCALHOST ONLY / LAN ACCESS DISABLED").classes("settings-note")

        with ui.element("section").classes("settings-group"):
            ui.label("EXECUTION").classes("settings-group-title")
            settings = self.settings_store.settings
            field = self.render_setting_field("MAX CONCURRENT RUNS", str(settings.max_concurrent_runs))
            field.props("type=number min=1 step=1")
            field.on_value_change(partial(self.change_runtime_setting, "max_concurrent_runs"))
            ui.label("APPLIES TO QUEUED RUNS / ACTIVE RUNS ARE NOT STOPPED").classes("settings-note")
            ui.checkbox(
                "Preserve incomplete run artifacts", value=settings.preserve_incomplete_artifacts,
                on_change=partial(self.change_runtime_setting, "preserve_incomplete_artifacts"),
            ).props("dense").classes("setting-check")
            ui.label(
                "WHEN OFF: NEW FAILED/CANCELLED RUNS DISCARD PARTIAL TOOL ARTIFACTS; LOGS ARE KEPT"
            ).classes("settings-note")
            ui.checkbox(
                "Restore open project tabs on startup", value=settings.restore_project_tabs,
                on_change=partial(self.change_runtime_setting, "restore_project_tabs"),
            ).props("dense").classes("setting-check")
            ui.label("TAB RESTORATION TAKES EFFECT ON RESTART").classes("settings-note")

        settings = self.settings_store.settings
        with ui.element("section").classes("settings-group"):
            ui.label("PROJECT WORDLISTS").classes("settings-group-title")
            self.web_wordlist_directory_field = self.render_setting_field(
                "WEB CONTENT DIRECTORY",
                settings.web_wordlist_directory,
            )
            self.password_wordlist_directory_field = self.render_setting_field(
                "PASSWORD DIRECTORY",
                settings.password_wordlist_directory,
            )
            ui.label(
                "PROJECT-RELATIVE FALLBACKS / KALI SECLISTS REMAINS THE FIRST SOURCE WHEN INSTALLED"
            ).classes("settings-note")
            with ui.element("div").classes("settings-actions"):
                ui.button(
                    "SAVE WORDLIST PATHS",
                    icon="save",
                    on_click=self.save_wordlist_settings,
                ).props("flat no-caps").classes("settings-action primary")

    def render_project_settings(self) -> None:
        self.render_settings_heading("Projects", "Open tabs and portable local project directories.")
        with ui.element("section").classes("settings-group"):
            with ui.element("div").classes("settings-group-head"):
                ui.label("OPEN PROJECTS").classes("settings-group-title")
                ui.label(f"{len(self.projects):02d} OPEN").classes("settings-meta")
            for project in self.projects:
                with ui.element("div").classes("settings-project-row"):
                    icon("folder_open")
                    with ui.element("div").classes("settings-project-copy"):
                        ui.label(project.name).classes("settings-project-name")
                        ui.label(f"{project.id}  /  {project.path}").classes(
                            "settings-project-path"
                        )
                    ui.button("FOCUS", on_click=partial(self.select_project, project.id)).props(
                        "flat dense no-caps"
                    ).classes("settings-action project-open-action")

            if not self.projects:
                ui.label("NO PROJECT TABS ARE OPEN").classes("settings-note")

        with ui.element("section").classes("settings-group"):
            ui.label("PROJECT ACTIONS").classes("settings-group-title")
            with ui.element("div").classes("settings-actions"):
                ui.button("CREATE PROJECT", icon="create_new_folder", on_click=self.add_project_tab).props(
                    "flat no-caps"
                ).classes("settings-action primary")
                ui.button("OPEN PROJECT", icon="folder_open", on_click=self.browse_for_project).props(
                    "flat no-caps"
                ).classes("settings-action")

    def save_wordlist_settings(self) -> None:
        try:
            self.settings_store.update(
                web_wordlist_directory=str(self.web_wordlist_directory_field.value or ""),
                password_wordlist_directory=str(
                    self.password_wordlist_directory_field.value or ""
                ),
            )
            self.project_wordlist_root("web")
            self.project_wordlist_root("password")
            self._reset_ffuf_wordlist_defaults()
            self._reset_password_wordlist_defaults()
        except (OSError, ValueError) as error:
            ui.notify(str(error), type="negative")
            return
        ui.notify("Saved project wordlist directories", type="positive")

    def apply_proxy_preset(self, protocol: str, host: str, port: int) -> None:
        try:
            self.settings_store.update(
                proxy_protocol=protocol, proxy_host=host, proxy_port=port
            )
        except (OSError, ValueError) as error:
            ui.notify(str(error), type="negative")
            return
        self.render_settings_content()

    def save_proxy_settings(self) -> None:
        try:
            protocol = str(self.proxy_protocol_field.value or "").casefold()
            host = str(self.proxy_host_field.value or "")
            port = int(str(self.proxy_port_field.value or ""))
            certificate = str(self.proxy_ca_field.value or "").strip()
            ProxyConfig(protocol, host, port, certificate)
            self.settings_store.update(
                proxy_protocol=protocol,
                proxy_host=host,
                proxy_port=port,
                proxy_ca_certificate=certificate,
            )
        except (OSError, ValueError, ExecutionError) as error:
            ui.notify(str(error), type="negative")
            return
        ui.notify("Saved application proxy", type="positive")
        asyncio.create_task(self.refresh_module_health())
        self.render_topbar()
        self.render_settings_content()

    async def test_proxy_connection(self) -> None:
        settings = self.settings_store.settings
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(settings.proxy_host, settings.proxy_port),
                timeout=5,
            )
            writer.close()
            await writer.wait_closed()
        except (OSError, TimeoutError) as error:
            ui.notify(f"Proxy connection failed: {error}", type="negative")
            return
        ui.notify("Proxy TCP connection succeeded", type="positive")

    def render_proxy_settings(self) -> None:
        settings = self.settings_store.settings
        self.render_settings_heading(
            "Proxy",
            "Route compatible launcher modules through an HTTP or SOCKS proxy.",
        )
        with ui.element("section").classes("settings-group"):
            with ui.element("div").classes("settings-group-head"):
                ui.label("CONNECTION").classes("settings-group-title")
                ui.label(f"CONFIGURED / {'ON' if self.proxy_enabled else 'OFF'}").classes(
                    "settings-state ready" if self.proxy_enabled else "settings-state missing"
                )

            ui.label("LOCAL INTERCEPT PRESETS").classes("field-label proxy-preset-label")
            with ui.element("div").classes("proxy-presets"):
                ui.button(
                    "ZAP / 127.0.0.1:8080",
                    on_click=partial(self.apply_proxy_preset, "http", "127.0.0.1", 8080),
                ).props("flat dense no-caps").classes("proxy-preset")
                ui.button(
                    "SOCKS5 / 127.0.0.1:1080",
                    on_click=partial(self.apply_proxy_preset, "socks5", "127.0.0.1", 1080),
                ).props("flat dense no-caps").classes("proxy-preset")

            with ui.element("div").classes("settings-field-grid proxy-connection-grid"):
                with ui.element("div").classes("settings-field"):
                    ui.label("PROTOCOL").classes("field-label")
                    self.proxy_protocol_field = ui.select(
                        {"http": "HTTP", "socks5": "SOCKS5"},
                        value=settings.proxy_protocol,
                    ).props(
                        "dense outlined options-dense"
                    ).classes("config-control settings-select-control")
                self.proxy_host_field = self.render_setting_field("HOST", settings.proxy_host)
                self.proxy_port_field = self.render_setting_field("PORT", str(settings.proxy_port))

            with ui.element("div").classes("settings-actions"):
                ui.button(
                    "SAVE", icon="save", on_click=self.save_proxy_settings
                ).props("flat no-caps").classes("settings-action primary")
                ui.button(
                    "TEST CONNECTION", icon="network_check", on_click=self.test_proxy_connection
                ).props("flat no-caps").classes("settings-action")

        with ui.element("section").classes("settings-group"):
            ui.label("TLS").classes("settings-group-title")
            self.proxy_ca_field = self.render_setting_field(
                "INTERCEPTION CA CERTIFICATE (OPTIONAL)",
                settings.proxy_ca_certificate,
            )
            ui.label(
                "HTTPS interception through ZAP, Burp, or another intercepting proxy requires the launcher "
                "environment to trust that proxy's CA certificate."
            ).classes("settings-note")

        with ui.element("section").classes("settings-group"):
            ui.label("ROUTING POLICY").classes("settings-group-title")
            ui.label(
                "WHEN PROXY IS CHECKED, UNSUPPORTED TOOLS ARE BLOCKED BEFORE A RUN IS CREATED. "
                "WHEN UNCHECKED, NULLBOUND REMOVES INHERITED PROXY ENVIRONMENT VARIABLES."
            ).classes("settings-note warning")

    # === START: MODULE SETTINGS ===
    def _profile_drafts(self, key: str, module: ModuleDefinition) -> list[dict[str, object]]:
        if key not in self.settings_profile_drafts:
            self.settings_profile_drafts[key] = [profile.to_mapping() for profile in module.profiles]
        return self.settings_profile_drafts[key]

    def select_settings_profile(self, index: int) -> None:
        self.settings_profile_index = index
        self.render_settings_content()

    def add_settings_profile(self) -> None:
        module = self.module_catalog.get(self.settings_module_id)
        drafts = self._profile_drafts(self.settings_module_id, module)
        template = dict(drafts[min(self.settings_profile_index, len(drafts) - 1)]) if drafts else module.default_profile.to_mapping()
        number = len(drafts) + 1
        while f"Profile {number}".casefold() in {str(draft["name"]).casefold() for draft in drafts}:
            number += 1
        template["name"] = f"Profile {number}"
        drafts.append(template)
        self.settings_profile_index = len(drafts) - 1
        self.render_settings_content()

    def delete_settings_profile(self, index: int) -> None:
        module = self.module_catalog.get(self.settings_module_id)
        drafts = self._profile_drafts(self.settings_module_id, module)
        if not 0 <= index < len(drafts):
            return
        if len(drafts) <= 1 or str(drafts[index]["name"]) in self.required_profile_names(module.id):
            ui.notify("Keep at least one profile and all built-in workflow profiles", type="warning")
            return
        drafts.pop(index)
        self.settings_profile_index = max(0, min(self.settings_profile_index, len(drafts) - 1))
        self.render_settings_content()

    def update_settings_profile(self, index: int, field: str, event: events.ValueChangeEventArguments) -> None:
        drafts = self.settings_profile_drafts[self.settings_module_id]
        drafts[index][field] = str(event.value or "")

    async def refresh_module_health(self) -> None:
        modules = self.module_catalog.modules
        requests = tuple(
            RunRequest(
                module=module, profile=module.default_profile,
                context=ExecutionContext(selection=TargetSelection.direct((Target.parse("example.com"),))),
                proxy=self.proxy_config(),
            )
            for module in modules
        )
        results = await asyncio.gather(
            *(self.execution_manager.check_tool(request) for request in requests)
        )
        self.module_health.update({module.id: health for module, health in zip(modules, results)})
        if self.settings_open and self.settings_section == "modules":
            self.render_settings_content()
        if self.active_view == "launchpad":
            self.render_workspace()

    @staticmethod
    def _parse_argument_template(value: str) -> tuple[str, ...]:
        """Split an argv editor value without consuming Windows path backslashes."""
        return parse_additional_arguments(value)

    @staticmethod
    def required_profile_names(module_id: str) -> set[str]:
        names = {profile.name for owner, profile in builtin_stage_profiles() if owner == module_id}
        if module_id == "01":
            names.update(profile.subfinder_profile for profile in WEB_DISCOVERY_PROFILES)
        return names

    def save_settings_module(self) -> None:
        original = None
        try:
            drafts = self.settings_profile_drafts.get(self.settings_module_id, [])
            if not drafts:
                raise ValueError("add at least one scan profile")
            profiles: list[ScanProfile] = []
            for draft in drafts:
                arguments = draft.get("arguments", ())
                if isinstance(arguments, str):
                    arguments = self._parse_argument_template(arguments)
                if not any(token in arguments for token in ("{target}", "{targets}", "{target_file}")):
                    raise ValueError(f"profile {draft.get('name')!r} needs a target placeholder")
                payload = dict(draft)
                payload["arguments"] = arguments
                profiles.append(ScanProfile.from_mapping(payload))
            original = self.module_catalog.get(self.settings_module_id)
            if not self.required_profile_names(original.id).issubset({profile.name for profile in profiles}):
                raise ValueError("Built-in workflow profiles cannot be removed or renamed")
            module = self.module_catalog.replace_module(
                original.id, path=str(self.module_path.value or ""),
                summary=str(self.module_summary.value or ""), profiles=profiles,
            )
            self.module_catalog.save()
        except (OSError, ValueError, ExecutionError) as error:
            if original is not None:
                self.module_catalog.replace_module(
                    original.id, path=original.path, summary=original.summary, profiles=original.profiles,
                )
            ui.notify(str(error), type="negative")
            return
        self.settings_module_id = module.id
        self.settings_module_edits.pop(module.id, None)
        self.settings_profile_drafts[module.id] = [profile.to_mapping() for profile in module.profiles]
        self.target_modes.setdefault(module.id, "direct")
        self.direct_targets.setdefault(module.id, "")
        if self.selected_profiles.get(module.id) not in module.profile_names:
            self.selected_profiles[module.id] = module.default_profile.name
        self.module_config_values.setdefault(module.id, {})
        ui.notify(f"Saved module {module.id} / {module.bin}", type="positive")
        self.render_settings_content()
        if self.active_view == "launchpad":
            self.render_workspace()
            if hasattr(self, "inspector"):
                self.render_inspector()

    def edit_workflow_profile(self, module_id: str, name: str) -> None:
        self.settings_module_id = module_id
        self.settings_profile_index = self.module_catalog.get(module_id).profile_names.index(name)
        self.render_settings_content()

    def render_workflow_settings(self) -> None:
        from nullbound_modules import WEB_ENUMERATION_CHAINS
        ui.label("Web Discovery" if self.settings_module_id == WEB_DISCOVERY_ID else "Web Enumeration").classes("settings-section-title")
        ui.label("Built-in stage order is fixed. Edit the tool profiles used by each stage below.").classes("settings-note")
        if self.settings_module_id == WEB_DISCOVERY_ID:
            refs = [("01", profile.subfinder_profile, profile.name) for profile in WEB_DISCOVERY_PROFILES]
            refs.extend((owner, profile.name, "Web validation") for owner, profile in builtin_stage_profiles() if profile.name == "Discovery web metadata")
            refs.append(("02", self.module_catalog.get("02").default_profile.name, "DNS resolution"))
        else:
            refs = [(stage.module_id, stage.profile.name, chain.name) for chain in WEB_ENUMERATION_CHAINS for stage in chain.stages]
        for owner, name, label in refs:
            tool = self.module_catalog.get(owner)
            ui.button(
                f"{label} / {tool.bin.upper()} / {name}",
                on_click=partial(self.edit_workflow_profile, owner, name),
            ).props("flat no-caps").classes("settings-action")

    def render_module_settings(self) -> None:
        self.render_settings_heading("Modules", "Edit Launchpad tools and their scan profiles.")
        with ui.element("div").classes("module-settings-layout"):
            with ui.element("aside").classes("settings-module-list"):
                ui.button("ADD MODULE").props("flat no-caps").classes("settings-module-add").disable()
                ui.label("MULTI-STEP MODULES").classes("settings-group-title")
                for module_id, name in ((WEB_DISCOVERY_ID, "Web Discovery"), (WEB_ENUMERATION_ID, "Web Enumeration")):
                    classes = "settings-module-item active" if module_id == self.settings_module_id else "settings-module-item"
                    ui.button(name, on_click=partial(self.select_settings_module, module_id)).props("flat no-caps").classes(classes)
                attack_modules = tuple(module for module in self.module_catalog if module.eyebrow == "attack")
                launchers = tuple(module for module in self.module_catalog if module.eyebrow != "attack")
                for module in (*attack_modules, *launchers):
                    if attack_modules and module == attack_modules[0]:
                        ui.label("ATTACK LAUNCHERS").classes("settings-group-title")
                    if launchers and module == launchers[0]:
                        ui.label("SINGLE-TOOL LAUNCHERS").classes("settings-group-title")
                    classes = "settings-module-item active" if module.id == self.settings_module_id else "settings-module-item"
                    with ui.element("button").classes(classes).props("type=button").on(
                        "click", partial(self.select_settings_module, module.id)
                    ):
                        icon(module.icon)
                        with ui.element("div").classes("settings-module-copy"):
                            ui.label(module.bin.upper())
                            ui.label(f"{module.id} / {module.bin.upper()}").classes("settings-meta")
                        health = self.module_health.get(module.id)
                        state = health.state if health else "UNCHECKED"
                        ui.label(state).classes(
                            "settings-state ready" if state == "AVAILABLE" else "settings-state missing"
                        )

            with ui.element("section").classes("settings-module-editor"):
                if self.settings_module_id in {WEB_DISCOVERY_ID, WEB_ENUMERATION_ID}:
                    self.render_workflow_settings()
                    return
                module = self.module_catalog.get(self.settings_module_id)

                drafts = self._profile_drafts(self.settings_module_id, module)
                self.render_setting_field("TOOL", module.bin.upper(), readonly=True)
                edits = self.settings_module_edits.setdefault(module.id, {
                    "summary": module.summary or module.description, "path": module.path,
                })
                self.module_summary = self.render_setting_field(
                    "LAUNCHPAD DESCRIPTION", edits["summary"],
                )
                self.module_summary.on_value_change(lambda event: edits.__setitem__("summary", str(event.value or "")))
                self.module_path = self.render_setting_field(
                    "EXECUTABLE PATH", edits["path"],
                    placeholder="binary name or full executable path",
                )
                self.module_path.on_value_change(lambda event: edits.__setitem__("path", str(event.value or "")))
                ui.label(
                    "Profiles supply the base arguments; Launchpad Additional arguments are appended at launch. "
                    "Keep one target placeholder: {target}, {targets}, or {target_file}. "
                    "Output files and proxy routing are managed by NullBound."
                ).classes("settings-note")

                if module:
                    health = self.module_health.get(module.id)
                    with ui.element("div").classes("tool-health"):
                        ui.label(f"HEALTH / {health.state if health else 'UNCHECKED'}").classes("field-label")
                        if health:
                            ui.label(health.executable or health.detail).classes("settings-note")
                            if health.version:
                                ui.label(health.version).classes("settings-meta")
                        ui.button("CHECK", icon="health_and_safety", on_click=lambda: asyncio.create_task(
                            self.refresh_module_health()
                        )).props("flat dense no-caps").classes("settings-action")

                ui.label("SCAN PROFILES").classes("settings-group-title profile-heading")
                with ui.element("div").classes("profile-list"):
                    for index, draft in enumerate(drafts):
                        classes = "profile-row active" if index == self.settings_profile_index else "profile-row"
                        with ui.element("button").classes(classes).props("type=button").on(
                            "click", partial(self.select_settings_profile, index)
                        ):
                            ui.label(f"{index + 1:02d}").classes("profile-index")
                            ui.label(str(draft["name"])).classes("profile-name")
                            ui.label("DEFAULT" if index == 0 else "PROFILE").classes("settings-meta")
                    with ui.element("button").classes("profile-add").props("type=button").on(
                        "click", self.add_settings_profile
                    ):
                        ui.label("+ ADD PROFILE")

                if drafts:
                    index = min(self.settings_profile_index, len(drafts) - 1)
                    draft = drafts[index]
                    ui.label("PROFILE NAME").classes("field-label")
                    ui.input(
                        value=str(draft["name"]),
                        on_change=partial(self.update_settings_profile, index, "name"),
                    ).props("dense outlined" + (" readonly" if str(draft["name"]) in self.required_profile_names(module.id) else "")).classes("config-control settings-input")
                    ui.label("ARGUMENT TEMPLATE / ONE ARGUMENT STRING").classes("field-label")
                    ui.textarea(
                        value=shlex.join(tuple(draft.get("arguments", ())))
                        if not isinstance(draft.get("arguments"), str) else str(draft["arguments"]),
                        placeholder=shlex.join(module.default_profile.arguments),
                        on_change=partial(self.update_settings_profile, index, "arguments"),
                    ).props("dense outlined autogrow").classes("config-control settings-input")

                    ui.button(
                        "REMOVE PROFILE", on_click=partial(self.delete_settings_profile, index)
                    ).props("flat dense no-caps").classes("settings-action danger").set_enabled(
                        len(drafts) > 1 and str(draft["name"]) not in self.required_profile_names(module.id)
                    )
                    if str(draft["name"]) in self.required_profile_names(module.id):
                        ui.label("Used by a multi-step module; its name is fixed, but its arguments are editable.").classes("settings-note")

                with ui.element("div").classes("settings-actions editor-actions"):
                    ui.button("SAVE MODULE", icon="save", on_click=self.save_settings_module).props(
                        "flat no-caps"
                    ).classes("settings-action primary")


    # === END: MODULE SETTINGS ===

    def render_appearance_settings(self) -> None:
        self.render_settings_heading("Appearance", "Choose a color palette for NullBound.")
        with ui.element("section").classes("settings-group"):
            ui.label("THEME").classes("settings-group-title")
            with ui.element("div").classes("theme-picker"):
                ui.radio(
                    THEME_NAMES,
                    value=self.settings_store.settings.theme,
                    on_change=self.change_theme,
                ).props('aria-label="Color palette"').classes("theme-list")
                with ui.element("div").classes("theme-swatches").props('aria-hidden="true"'):
                    ui.element("span").classes("swatch void")
                    ui.element("span").classes("swatch structure")
                    ui.element("span").classes("swatch interactive")

        with ui.element("section").classes("settings-group"):
            ui.label("DISPLAY").classes("settings-group-title")
            settings = self.settings_store.settings
            ui.checkbox(
                "Show navigation badges", value=settings.navigation_badges,
                on_change=partial(self.change_runtime_setting, "navigation_badges"),
            ).props("dense").classes("setting-check")

    async def change_runtime_setting(self, name: str, event: events.ValueChangeEventArguments) -> None:
        previous = getattr(self.settings_store.settings, name)
        try:
            value = int(str(event.value)) if name == "max_concurrent_runs" else event.value
            if value == previous:
                return
            settings = self.settings_store.update(**{name: value})
        except (OSError, ValueError, TypeError) as error:
            event.sender.set_value(str(previous) if name == "max_concurrent_runs" else previous)
            ui.notify(str(error), type="negative")
            return
        if name == "max_concurrent_runs":
            await self.execution_manager.set_max_concurrent(settings.max_concurrent_runs)
        elif name == "preserve_incomplete_artifacts":
            self.execution_manager.preserve_incomplete_artifacts = settings.preserve_incomplete_artifacts
        elif name == "navigation_badges":
            ui.run_javascript(
                f"document.documentElement.dataset.navigationBadges = {json.dumps(str(value).lower())};"
            )
            self.refresh_navigation_badges()

    def change_theme(self, event: events.ValueChangeEventArguments) -> None:
        previous = self.settings_store.settings.theme
        if event.value == previous:
            return
        try:
            settings = self.settings_store.update(theme=event.value)
        except (OSError, ValueError) as error:
            event.sender.set_value(previous)
            ui.notify(str(error), type="negative")
            return
        self.dark_mode.set_value(settings.theme != "stinky_bright")
        ui.run_javascript(
            f"document.documentElement.dataset.theme = {json.dumps(settings.theme)};"
        )

    def render_setting_field(
        self,
        label: str,
        value: str,
        *,
        readonly: bool = False,
        password: bool = False,
        placeholder: str = "",
    ):
        with ui.element("div").classes("settings-field"):
            ui.label(label).classes("field-label")
            field = ui.input(value=value, placeholder=placeholder).props("dense outlined").classes(
                "config-control settings-input"
            )
            if readonly:
                field.props("readonly")
            if password:
                field.props("type=password")
            return field

    # === END: SETTINGS DIALOG ===

    # === START: RUN OUTPUT ===
    # Bottom output region backed by persistent stdout/stderr logs.
    @staticmethod
    def _tail_text_lines(
        path: Path,
        max_lines: int = CONSOLE_MAX_LINES,
        max_bytes: int = CONSOLE_TAIL_BYTES,
    ) -> tuple[tuple[str, ...], bool]:
        """Read a bounded UTF-8 tail without loading an arbitrarily large log."""
        with path.open("rb") as stream:
            stream.seek(0, 2)
            size = stream.tell()
            read_size = min(size, max_bytes)
            stream.seek(-read_size, 2)
            data = stream.read(read_size)

        truncated = read_size < size
        if truncated:
            newline = data.find(b"\n")
            if newline >= 0:
                data = data[newline + 1:]
        lines = data.decode("utf-8", errors="replace").splitlines()
        if len(lines) > max_lines:
            lines = lines[-max_lines:]
            truncated = True
        return tuple(lines), truncated

    def render_console(self) -> None:
        # The persisted log already contains pending live lines; avoid replaying them.
        self._pending_run_output = []
        self.console.clear()
        run = next(
            (
                item for item in self.execution_manager.list_runs(
                    tuple(project.path for project in self.projects)
                )
                if item.id == self.active_run_id
            ),
            None,
        )
        with self.console:
            with ui.element("div").classes("console-head"):
                with ui.element("div").classes("console-title"):
                    icon("terminal")
                    ui.label("RUN OUTPUT")
                self.console_state_label = ui.label(
                    f"{run.id} / {run.state.value.upper()}" if run else "IDLE / NO ACTIVE RUN"
                ).classes("console-tab active" + ("" if run else " empty"))
                ui.checkbox(
                    "WRAP", value=self.console_wrap, on_change=self.set_console_wrap
                ).props("dense").classes("console-wrap-toggle")
                ui.element("div").classes("console-spacer")
                with ui.element("button").classes("console-action").props(
                    'type=button aria-label="Cancel active run" title="Cancel active run"'
                ).on("click", self.cancel_active_run) as self.cancel_run_button:
                    icon("stop")
                self.cancel_run_button.set_visibility(bool(run and not run.state.terminal))
                with ui.element("button").classes("console-action").props(
                    f'type=button aria-label="{"Exit fullscreen" if self.console_fullscreen else "Fullscreen run output"}"'
                ).on("click", self.toggle_console_fullscreen):
                    icon("close_fullscreen" if self.console_fullscreen else "open_in_full")
                with ui.element("button").classes("console-action").props(
                    f'type=button aria-label="{"Restore run output" if self.console_minimized else "Minimize run output"}"'
                ).on("click", self.toggle_console_minimized):
                    icon("keyboard_arrow_up" if self.console_minimized else "keyboard_arrow_down")

            log_classes = "console-log wrap-output" if self.console_wrap else "console-log"
            self.run_output = ui.element("div").classes(log_classes).props(
                'aria-label="Run output" role=log aria-live=polite'
            )
            output_lines: list[str] = []
            output_truncated = False
            if run and run.run_path:
                console_path = run.run_path / "console.log"
                paths = (console_path,) if console_path.is_file() else (
                    run.run_path / "stderr.log",
                    run.run_path / "stdout.log",
                )
                for path in paths:
                    if not path.is_file():
                        continue
                    try:
                        lines, truncated = self._tail_text_lines(path)
                        output_lines.extend(lines)
                        output_truncated = output_truncated or truncated
                    except OSError:
                        output_lines.append(f"Unable to read {path.name}")
            if len(output_lines) > CONSOLE_MAX_LINES:
                output_lines = output_lines[-CONSOLE_MAX_LINES:]
                output_truncated = True
            if output_truncated:
                output_lines.insert(
                    0,
                    f"[NULLBOUND] OUTPUT TRUNCATED — SHOWING LAST {CONSOLE_MAX_LINES:,} LINES",
                )
            with self.run_output:
                self.run_output_content = ui.label("\n".join(output_lines)).classes(
                    "console-content"
                ).props(f'data-line-count="{len(output_lines)}"')

    # === END: RUN OUTPUT ===


# NiceGUI root callable used by nullbound.py.
def build_ui(
    app_config: AppConfig | None = None,
    execution_manager: ExecutionManager | None = None,
    settings_store: OperatorSettingsStore | None = None,
    project_workspace: ProjectWorkspace | None = None,
) -> None:
    DashboardUI(
        app_config=app_config,
        execution_manager=execution_manager,
        settings_store=settings_store,
        project_workspace=project_workspace,
    ).build()
