"""Focused regressions for per-page dashboard event handling."""

from __future__ import annotations

import asyncio
import inspect
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import AsyncMock, Mock, patch

from app.app_gui import ASSET_PAGE_SIZE, ESCAPE_KEY_BEHAVIOR, RECORD_PAGE_SIZE, DashboardUI
from modules.workflows import WEB_DISCOVERY_ID, WEB_ENUMERATION_ID
from evidence import FindingState
from settings.app_settings import OperatorSettingsStore
from execution import ExecutionError, ExecutionManager, RunStore
from projects import ProjectStore, ProjectWorkspace
from scope import ScopeRule, ScopeStatus, ScopeValidationError, Target, TargetKind


class RuntimeSettingsTests(IsolatedAsyncioTestCase):
    async def test_single_tool_inspector_has_only_additional_arguments_and_updates_preview_in_place(self) -> None:
        from nicegui import ui
        from nicegui.client import Client
        from nicegui.page import page

        with TemporaryDirectory() as root:
            dashboard = DashboardUI(
                settings_store=OperatorSettingsStore(Path(root) / "settings.json"),
                project_store=ProjectStore(Path(root) / "projects"),
                execution_manager=ExecutionManager(store=RunStore(Path(root) / "runs")),
            )
            dashboard.direct_targets["04"] = "https://example.com/"
            with Client(page("/")), ui.column() as host:
                dashboard.inspector = host
                dashboard.render_inspector()
            labels = [element.text for element in host.descendants() if isinstance(element, ui.label)]
            self.assertIn("ADDITIONAL ARGUMENTS", labels)
            self.assertNotIn("RUN OPTIONS", labels)
            self.assertNotIn("MODULE OPTIONS", labels)
            self.assertNotIn("RUN TIMEOUT / SECONDS", labels)
            fields = [element for element in host.descendants() if isinstance(element, ui.textarea)]
            extra = next(element for element in fields if element.value == "")
            previous_id = extra.id
            extra.set_value('-H "X-Test: literal value"')
            self.assertEqual(extra.id, previous_id)
            self.assertIn(extra, list(host.descendants()))
            preview = [element.text for element in dashboard.command_preview_host.descendants() if isinstance(element, ui.label)]
            self.assertTrue(any("X-Test: literal value" in text for text in preview))
            self.assertIn("01 / DIRECT", [element.text for element in host.descendants() if isinstance(element, ui.label)])
            with (
                patch.object(dashboard.execution_manager, "start", new_callable=AsyncMock) as start,
                patch.object(dashboard, "_activate_run"),
                patch("app.app_gui.ui.notify"),
            ):
                start.return_value = SimpleNamespace(id="RUN-FIXTURE")
                await dashboard.launch_selected_module()
                self.assertEqual(start.call_args.args[0].additional_arguments, ("-H", "X-Test: literal value"))
                self.assertIsNone(start.call_args.args[0].timeout_seconds)
            extra.set_value('--output=elsewhere.jsonl')
            self.assertTrue(any("managed by NullBound" in element.text for element in dashboard.command_preview_host.descendants() if isinstance(element, ui.label)))
            host.delete()

    async def test_attack_inspectors_have_no_authorization_checkbox_and_still_validate_targets(self) -> None:
        from nicegui import ui
        from nicegui.client import Client
        from nicegui.page import page

        with TemporaryDirectory() as root, Client(page("/confirmation-removal")):
            dashboard = DashboardUI(
                settings_store=OperatorSettingsStore(Path(root) / "settings.json"),
                project_workspace=ProjectWorkspace(ProjectStore(Path(root) / "projects"), restore_tabs=False),
                execution_manager=ExecutionManager(store=RunStore(Path(root) / "runs")),
            )
            dashboard.inspector = ui.element("aside")
            for module in dashboard.module_catalog.modules:
                if module.adapter not in {"sqlmap", "brutepyweb"}:
                    continue
                with self.subTest(adapter=module.adapter):
                    dashboard.selected_module_id = module.id
                    dashboard.target_modes[module.id] = "direct"
                    dashboard.direct_targets[module.id] = ""
                    dashboard.render_inspector()
                    self.assertFalse(any(
                        isinstance(element, ui.checkbox) and "authorization" in element.text.casefold()
                        for element in dashboard.inspector.descendants()
                    ))
                    with patch("app.app_gui.ui.notify") as notify, patch.object(
                        dashboard.execution_manager, "start", new_callable=AsyncMock,
                    ) as start:
                        await dashboard.launch_selected_module()
                        notify.assert_called_once_with("enter at least one target", type="negative")
                        start.assert_not_awaited()

    async def test_workflow_notifications_survive_deleted_launch_slot(self) -> None:
        from nicegui import ui
        from nicegui.client import Client
        from nicegui.page import page

        with TemporaryDirectory() as root, Client(page("/")) as client:
            dashboard = DashboardUI(
                settings_store=OperatorSettingsStore(Path(root) / "settings.json"),
                project_workspace=ProjectWorkspace(ProjectStore(Path(root) / "projects"), restore_tabs=False),
                execution_manager=ExecutionManager(store=RunStore(Path(root) / "runs")),
            )
            dashboard.project_workspace.create("Context regression")
            dashboard._client = client
            dashboard.proxy_config = Mock(return_value=None)
            dashboard.active_evidence_store = Mock(return_value=object())
            dashboard.selected_enumeration_scope_id = "SC-0001"
            dashboard._activate_run = Mock(side_effect=lambda run: self.assertIs(ui.context.client, client))
            dashboard.render_inspector = Mock(side_effect=lambda: self.assertIs(ui.context.client, client))
            result = SimpleNamespace(
                discovered_domains=2, resolved_hosts=2, live_web_services=1,
                excluded_targets=0, target_count=2, runs=(), omitted_count=0,
            )
            for workflow in ("discovery", "enumeration"):
                for fail in (False, True):
                    with self.subTest(workflow=workflow, fail=fail):
                        dashboard.selected_module_id = WEB_DISCOVERY_ID if workflow == "discovery" else WEB_ENUMERATION_ID
                        dashboard.render_inspector.reset_mock()
                        with ui.column() as host:
                            source = ui.column()

                        async def fake_run(*args, **kwargs):
                            host.clear()
                            await asyncio.sleep(0)
                            callback = kwargs["on_stage_started"]
                            callback(1, 2, SimpleNamespace(module_bin="first"))
                            callback(2, 2, SimpleNamespace(module_bin="second"))
                            if fail:
                                raise ExecutionError("fixture failure")
                            return result

                        module = Mock()
                        module.scope_seeds.return_value = ()
                        module.get_chain.return_value = SimpleNamespace(stages=())
                        module.run = fake_run
                        setattr(dashboard, f"web_{workflow}_module", module)
                        with source, patch("app.app_gui.ui.notify", wraps=ui.notify) as notify:
                            await getattr(dashboard, f"launch_web_{workflow}")()
                        self.assertTrue(source.is_deleted)
                        self.assertFalse(getattr(dashboard, f"web_{workflow}_running"))
                        self.assertEqual(notify.call_count, 3)
                        dashboard.render_inspector.assert_called_once()
                        if fail:
                            self.assertEqual(notify.call_args.args[0], "fixture failure")
                        else:
                            self.assertIn("completed", notify.call_args.args[0])
                        host.delete()

    async def test_runtime_changes_persist_and_apply_without_restart(self) -> None:
        with TemporaryDirectory() as root:
            dashboard = DashboardUI.__new__(DashboardUI)
            dashboard.settings_store = OperatorSettingsStore(Path(root) / "settings.json")
            dashboard.execution_manager = ExecutionManager(store=RunStore(Path(root) / "runs"))
            dashboard.refresh_navigation_badges = Mock()
            with patch("app.app_gui.ui.run_javascript") as javascript:
                for name, value in (
                    ("max_concurrent_runs", "5"), ("preserve_incomplete_artifacts", False),
                    ("restore_project_tabs", False),
                    ("navigation_badges", False),
                ):
                    await dashboard.change_runtime_setting(name, SimpleNamespace(value=value))
                scripts = [call.args[0] for call in javascript.call_args_list]
            loaded = OperatorSettingsStore(dashboard.settings_store.path).settings
            self.assertEqual(dashboard.execution_manager.max_concurrent, 5)
            self.assertFalse(dashboard.execution_manager.preserve_incomplete_artifacts)
            self.assertFalse(loaded.restore_project_tabs)
            self.assertFalse(loaded.navigation_badges)
            self.assertTrue(any('dataset.navigationBadges = "false"' in script for script in scripts))

    async def test_invalid_or_unsaved_preferences_leave_runtime_unchanged(self) -> None:
        with TemporaryDirectory() as root:
            dashboard = DashboardUI.__new__(DashboardUI)
            dashboard.settings_store = OperatorSettingsStore(Path(root) / "settings.json")
            dashboard.execution_manager = ExecutionManager(store=RunStore(Path(root) / "runs"))
            sender = Mock()
            with patch("app.app_gui.ui.notify"):
                await dashboard.change_runtime_setting("max_concurrent_runs", SimpleNamespace(value="0", sender=sender))
                sender.set_value.assert_called_with("3")
                with patch.object(dashboard.settings_store, "update", side_effect=OSError("read-only")):
                    await dashboard.change_runtime_setting("max_concurrent_runs", SimpleNamespace(value="5", sender=sender))
            self.assertEqual(dashboard.execution_manager.max_concurrent, 3)
            self.assertEqual(dashboard.settings_store.settings.max_concurrent_runs, 3)

    async def test_disabled_startup_restoration_does_not_close_tabs_on_page_reload(self) -> None:
        with TemporaryDirectory() as root:
            settings = OperatorSettingsStore(Path(root) / "settings.json")
            settings.update(restore_project_tabs=False)
            workspace = ProjectWorkspace(ProjectStore(Path(root) / "projects"), restore_tabs=False)
            project = workspace.create("Current session")
            manager = ExecutionManager(store=RunStore(Path(root) / "runs"))
            for _ in range(2):
                dashboard = DashboardUI(
                    project_workspace=workspace, execution_manager=manager, settings_store=settings,
                )
                self.assertEqual(dashboard.projects, [project])
            restarted = ProjectWorkspace(workspace.store, restore_tabs=False)
            self.assertEqual(restarted.open_projects, [])

    async def test_empty_workspaces_keep_inspector_collapse_and_expand_controls(self) -> None:
        from nicegui import ui
        from nicegui.client import Client
        from nicegui.page import page

        with TemporaryDirectory() as root, Client(page("/")):
            dashboard = DashboardUI(
                settings_store=OperatorSettingsStore(Path(root) / "settings.json"),
                project_workspace=ProjectWorkspace(ProjectStore(Path(root) / "projects"), restore_tabs=False),
                execution_manager=ExecutionManager(store=RunStore(Path(root) / "runs")),
            )
            with ui.column() as host:
                dashboard.shell = ui.element("div")
                dashboard.inspector = ui.element("aside")
                dashboard.rail = ui.element("aside")
            dashboard.render_rail()
            marks = [e for e in dashboard.rail.descendants() if "brand-mark" in e.classes]
            self.assertEqual(len(marks), 1)
            self.assertEqual(marks[0].tag, "div")
            self.assertEqual(marks[0]._props["aria-label"], "NullBound logo")
            navigation_buttons = lambda: [e for e in dashboard.rail.descendants() if "navigation-toggle" in e.classes]
            self.assertEqual(navigation_buttons()[0]._props["aria-label"], "Collapse navigation")
            dashboard.toggle_navigation_collapsed()
            self.assertIn("navigation-collapsed", dashboard.shell.classes)
            self.assertEqual(navigation_buttons()[0]._props["aria-label"], "Expand navigation")
            self.assertEqual(len(dashboard.nav_buttons), 7)
            dashboard.toggle_navigation_collapsed()
            self.assertNotIn("navigation-collapsed", dashboard.shell.classes)
            for view in ("findings", "assets", "evidence", "scope", "runs"):
                with self.subTest(view=view):
                    dashboard.active_view = view
                    dashboard.render_inspector()
                    toggles = lambda: [e for e in dashboard.inspector.descendants() if "inspector-toggle" in e.classes]
                    self.assertEqual(toggles()[0]._props["aria-label"], "Collapse details")
                    dashboard.toggle_inspector_collapsed()
                    self.assertIn("inspector-collapsed", dashboard.shell.classes)
                    self.assertEqual(toggles()[0]._props["aria-label"], "Expand details")
                    dashboard.toggle_inspector_collapsed()
                    self.assertNotIn("inspector-collapsed", dashboard.shell.classes)
            host.delete()

    async def test_settings_forms_build_with_wired_controls_and_no_density_selector(self) -> None:
        from nicegui import ui
        from nicegui.client import Client
        from nicegui.page import page

        with TemporaryDirectory() as root, Client(page("/")):
            settings = OperatorSettingsStore(Path(root) / "settings.json")
            workspace = ProjectWorkspace(ProjectStore(Path(root) / "projects"), restore_tabs=False)
            dashboard = DashboardUI(
                settings_store=settings, project_workspace=workspace,
                execution_manager=ExecutionManager(store=RunStore(Path(root) / "runs")),
            )
            dashboard.dark_mode = ui.dark_mode(True)
            with ui.column() as host:
                dashboard.render_general_settings()
                dashboard.render_appearance_settings()
            elements = list(host.descendants())
            checks = {element.text: element for element in elements if isinstance(element, ui.checkbox)}
            self.assertEqual(set(checks), {
                "Preserve incomplete run artifacts", "Restore open project tabs on startup",
                "Show navigation badges",
            })
            for checkbox in checks.values():
                self.assertTrue(checkbox._change_handlers)
            selectors = [element for element in elements if isinstance(element, ui.select)]
            self.assertEqual(selectors, [])
            themes = [element for element in elements if isinstance(element, ui.radio)]
            self.assertEqual(len(themes), 1)
            self.assertEqual(themes[0].options, {
                "modern": "Modern", "silverhand": "Silverhand", "classic": "Classic Cyberpunk",
                "retro": "Retro Cyberpunk", "stinky_bright": "Stinky Bright",
            })
            self.assertEqual(themes[0].value, "modern")
            self.assertTrue(themes[0]._change_handlers)
            with patch("app.app_gui.ui.run_javascript") as javascript:
                themes[0].set_value("silverhand")
            self.assertEqual(OperatorSettingsStore(settings.path).settings.theme, "silverhand")
            javascript.assert_called_once_with('document.documentElement.dataset.theme = "silverhand";')
            for theme in ("classic", "retro", "stinky_bright", "modern"):
                with patch("app.app_gui.ui.run_javascript"):
                    themes[0].set_value(theme)
                self.assertEqual(OperatorSettingsStore(settings.path).settings.theme, theme)
                self.assertEqual(dashboard.dark_mode.value, theme != "stinky_bright")
            with patch.object(settings, "update", side_effect=OSError("read-only")), patch("app.app_gui.ui.notify") as notify:
                themes[0].set_value("silverhand")
            self.assertEqual(themes[0].value, "modern")
            notify.assert_called_once()
            host.delete()


class _SafeClient:
    """Minimal stand-in for NiceGUI Client.safe_invoke."""

    def safe_invoke(self, callback) -> None:
        try:
            callback()
        except Exception:
            # NiceGUI reports page callback failures without propagating them
            # into the subprocess event publisher.
            pass


class LiveRunConsoleTests(TestCase):
    def test_live_output_lines_are_batched_into_one_browser_update(self) -> None:
        dashboard = DashboardUI.__new__(DashboardUI)
        dashboard._pending_run_output = []
        dashboard.run_output = SimpleNamespace(id=10)
        dashboard.run_output_content = SimpleNamespace(id=11)

        with patch("app.app_gui.ui.run_javascript") as run_javascript:
            dashboard.push_run_output("first")
            dashboard.push_run_output("second")
            run_javascript.assert_not_called()
            dashboard.flush_run_output()

        run_javascript.assert_called_once()
        script = run_javascript.call_args.args[0]
        self.assertIn("first\\nsecond\\n", script)
        self.assertEqual(dashboard._pending_run_output, [])

    def test_finding_password_copy_uses_the_unmasked_value(self) -> None:
        with (
            patch("app.app_gui.ui.clipboard.write") as clipboard_write,
            patch("app.app_gui.ui.notify"),
        ):
            DashboardUI.copy_finding_password("swordfish")

        clipboard_write.assert_called_once_with("swordfish")

    def test_finding_password_control_is_masked_with_reveal_and_copy(self) -> None:
        source = inspect.getsource(DashboardUI.render_finding_password)

        self.assertIn("password=True", source)
        self.assertIn("password_toggle_button=True", source)
        self.assertIn("copy_finding_password", source)

    def test_evidence_inspector_exposes_finding_lifecycle_control(self) -> None:
        source = inspect.getsource(DashboardUI.render_evidence_inspector)

        self.assertIn("set_finding_state", source)
        self.assertIn("render_finding_password", source)

    def test_page_callback_failure_does_not_detach_live_run_listener(self) -> None:
        dashboard = DashboardUI.__new__(DashboardUI)
        dashboard.active_run_id = "RUN-LIVE"
        dashboard._client = _SafeClient()
        received: list[str] = []

        def apply_event(event) -> None:
            received.append(event.text)
            if event.text == "first line":
                raise RuntimeError("simulated missing UI context")

        dashboard._apply_run_event = apply_event
        with TemporaryDirectory() as root:
            manager = ExecutionManager(store=RunStore(Path(root)))
            manager.subscribe("RUN-LIVE", dashboard.handle_run_event)

            manager._emit(SimpleNamespace(
                run=SimpleNamespace(id="RUN-LIVE"), text="first line",
            ))
            manager._emit(SimpleNamespace(
                run=SimpleNamespace(id="RUN-LIVE"), text="second line",
            ))

        self.assertEqual(received, ["first line", "second line"])

    def test_global_listener_observes_multiple_runs_and_can_unsubscribe(self) -> None:
        received: list[str] = []
        with TemporaryDirectory() as root:
            manager = ExecutionManager(store=RunStore(Path(root)))
            unsubscribe = manager.subscribe_all(lambda event: received.append(event.run.id))

            manager._emit(SimpleNamespace(run=SimpleNamespace(id="RUN-ONE")))
            manager._emit(SimpleNamespace(run=SimpleNamespace(id="RUN-TWO")))
            unsubscribe()
            manager._emit(SimpleNamespace(run=SimpleNamespace(id="RUN-THREE")))

        self.assertEqual(received, ["RUN-ONE", "RUN-TWO"])


class AssetWorkspaceLogicTests(TestCase):
    def test_navigation_badges_use_cached_counts_and_can_be_disabled(self) -> None:
        with TemporaryDirectory() as root:
            dashboard = DashboardUI.__new__(DashboardUI)
            dashboard.settings_store = OperatorSettingsStore(Path(root) / "settings.json")
            dashboard.project_workspace = SimpleNamespace(open_projects=[], active_project_id=None)
            dashboard.execution_manager = SimpleNamespace(
                store=RunStore(Path(root) / "runs"),
                list_runs=Mock(return_value=(SimpleNamespace(project_id=None),)),
            )
            store = Mock()
            store.view_token.return_value = (1, 2, 3, 4)
            store.navigation_counts.return_value = {"assets": 12, "findings": 2, "evidence": 20, "scope": 1}
            dashboard.active_evidence_store = lambda: store
            dashboard.nav_badges = {name: Mock() for name in ("assets", "findings", "evidence", "scope", "runs")}
            dashboard.refresh_navigation_badges()
            dashboard.refresh_navigation_badges()
            store.navigation_counts.assert_called_once()
            dashboard.execution_manager.list_runs.assert_called_once()
            dashboard.nav_badges["assets"].set_text.assert_called_with("12")
            dashboard.nav_badges["runs"].set_text.assert_called_with("01")
            dashboard.settings_store.update(navigation_badges=False)
            dashboard.refresh_navigation_badges()
            self.assertEqual(store.navigation_counts.call_count, 1)

    def test_scope_decision_filter_limits_rows_and_refreshes_in_place(self) -> None:
        dashboard = DashboardUI.__new__(DashboardUI)
        dashboard.scope_records = lambda: (
            {"id": "S-ALLOW", "decision": "ALLOWED"},
            {"id": "S-REVIEW", "decision": "REVIEW REQUIRED"},
        )
        dashboard.scope_decision_filter = "REVIEW REQUIRED"
        dashboard.record_page_indexes = {"scope": 2}
        refreshed = []
        dashboard.refresh_scope_results = lambda: refreshed.append("rows")
        dashboard.render_inspector = lambda: refreshed.append("inspector")

        self.assertEqual(
            tuple(record["id"] for record in dashboard.filtered_scope_records()),
            ("S-REVIEW",),
        )
        dashboard.set_scope_decision_filter("ALLOWED")

        self.assertEqual(dashboard.record_page_indexes["scope"], 0)
        self.assertEqual(refreshed, ["rows", "inspector"])

    def test_topbar_shortcuts_and_fullscreen_control_have_handlers(self) -> None:
        source = inspect.getsource(DashboardUI.render_topbar)

        self.assertIn("requestFullscreen", source)
        self.assertIn("js_handler", source)
        self.assertNotIn("Notifications", source)
        self.assertIn("event.key.toLowerCase() === 'k'", ESCAPE_KEY_BEHAVIOR)

    def test_evidence_artifact_path_is_project_bounded(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            project_path = Path(temporary_directory) / "project"
            artifact = project_path / "runs" / "RUN-1" / "artifacts" / "result.txt"
            artifact.parent.mkdir(parents=True)
            artifact.write_text("evidence", encoding="utf-8")
            project = SimpleNamespace(id="P-1", path=project_path)
            dashboard = DashboardUI.__new__(DashboardUI)
            dashboard.project_workspace = SimpleNamespace(
                active_project_id=project.id, open_projects=[project]
            )
            previews = []
            dashboard._show_artifact_preview = previews.append

            dashboard.open_evidence_artifact("runs/RUN-1/artifacts/result.txt")
            with patch("app.app_gui.ui.notify") as notify:
                dashboard.open_evidence_artifact("../outside.txt")

        self.assertEqual(previews, [artifact.resolve()])
        notify.assert_called_once()

    def test_evidence_inspector_buttons_have_navigation_handlers(self) -> None:
        source = inspect.getsource(DashboardUI.render_evidence_inspector)

        self.assertIn("self.open_asset", source)
        self.assertNotIn("self.select_evidence_asset", source)
        self.assertNotIn("self.open_evidence_artifact", source)

    def test_finding_severity_filter_limits_rows_and_can_show_all(self) -> None:
        dashboard = DashboardUI.__new__(DashboardUI)
        dashboard.finding_records = lambda: (
            {"id": "F-HIGH", "severity": "high", "scope": "ALLOWED"},
            {"id": "F-LOW", "severity": "low", "scope": "ALLOWED"},
        )
        dashboard.record_scope_filters = {"findings": False}
        dashboard.search_query = ""
        dashboard.finding_severity_filter = "high"

        self.assertEqual(
            tuple(record["id"] for record in dashboard.filtered_finding_records()),
            ("F-HIGH",),
        )
        self.assertEqual(len(dashboard.filtered_finding_records("all")), 2)

    def test_finding_severity_action_resets_page_and_refreshes_results(self) -> None:
        dashboard = DashboardUI.__new__(DashboardUI)
        dashboard.record_page_indexes = {"findings": 3}
        refreshed = []
        dashboard.refresh_finding_results = lambda: refreshed.append("rows")
        dashboard.render_inspector = lambda: refreshed.append("inspector")

        dashboard.set_finding_severity_filter("critical")

        self.assertEqual(dashboard.finding_severity_filter, "critical")
        self.assertEqual(dashboard.record_page_indexes["findings"], 0)
        self.assertEqual(refreshed, ["rows", "inspector"])

    def test_finding_lifecycle_action_updates_store_and_invalidates_rows(self) -> None:
        dashboard = DashboardUI.__new__(DashboardUI)
        calls = []
        store = SimpleNamespace(
            set_finding_state=lambda finding_id, state: (
                calls.append((finding_id, state)) or FindingState.FALSE_POSITIVE
            )
        )
        dashboard.active_evidence_store = lambda: store
        dashboard.active_view = "assets"
        dashboard._project_record_cache = {"findings": ((), ())}
        dashboard.render_inspector = lambda: None

        with patch("app.app_gui.ui.notify") as notify:
            dashboard.set_finding_state(
                "F-0001", SimpleNamespace(value="false_positive")
            )

        self.assertEqual(calls, [("F-0001", "false_positive")])
        self.assertNotIn("findings", dashboard._project_record_cache)
        notify.assert_called_once_with(
            "Finding marked false positive", type="positive"
        )

    def test_project_wordlists_are_ffuf_fallback_options(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            project_path = Path(temporary_directory) / "P-0001"
            wordlists_path = project_path / "wordlists" / "web-content"
            wordlists_path.mkdir(parents=True)
            local_list = (wordlists_path / "common.lst").resolve()
            local_list.write_text("admin\n", encoding="utf-8")
            project = SimpleNamespace(
                id="P-0001", path=project_path, wordlists_path=project_path / "wordlists"
            )
            dashboard = DashboardUI.__new__(DashboardUI)
            dashboard.project_workspace = SimpleNamespace(
                open_projects=[project], active_project_id=project.id
            )
            dashboard.ffuf_wordlists = ()
            dashboard.settings_store = OperatorSettingsStore(
                project_path / "operator-settings.json"
            )
            dashboard.module_catalog = SimpleNamespace(
                modules=(SimpleNamespace(id="07", adapter="ffuf"),)
            )
            dashboard.module_config_values = {"07": {"wordlist": ""}}
            dashboard.web_enumeration_wordlist = ""

            dashboard._reset_ffuf_wordlist_defaults()
            options = dashboard.ffuf_wordlist_options()

        self.assertEqual(dashboard.web_enumeration_wordlist, str(local_list))
        self.assertEqual(dashboard.module_config_values["07"]["wordlist"], str(local_list))
        self.assertEqual(options[str(local_list)], "PROJECT / common.lst")

    def test_password_wordlists_use_their_own_configured_project_directory(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            project_path = Path(temporary_directory) / "P-0001"
            settings = OperatorSettingsStore(project_path / "settings.json")
            settings.update(password_wordlist_directory="lists/passwords")
            password_root = project_path / "lists" / "passwords"
            password_root.mkdir(parents=True)
            password_list = (password_root / "top.txt").resolve()
            password_list.write_text("secret\n", encoding="utf-8")
            project = SimpleNamespace(id="P-0001", path=project_path)
            dashboard = DashboardUI.__new__(DashboardUI)
            dashboard.settings_store = settings
            dashboard.project_workspace = SimpleNamespace(
                open_projects=[project], active_project_id=project.id
            )
            dashboard.password_wordlists = ()
            dashboard.module_catalog = SimpleNamespace(
                modules=(SimpleNamespace(id="10", adapter="brutepyweb"),)
            )
            dashboard.module_config_values = {"10": {"password_file": ""}}

            dashboard._reset_password_wordlist_defaults()
            options = dashboard.password_wordlist_options()

        self.assertEqual(
            dashboard.module_config_values["10"]["password_file"], str(password_list)
        )
        self.assertEqual(options[str(password_list)], "PROJECT / top.txt")

    def test_workspace_breadcrumbs_include_the_current_selection(self) -> None:
        dashboard = DashboardUI.__new__(DashboardUI)
        dashboard.module_catalog = SimpleNamespace(
            get=lambda _module_id: SimpleNamespace(description="Web Probe")
        )
        dashboard.selected_module_id = "04"
        dashboard.active_view = "launchpad"
        self.assertEqual(dashboard.workspace_breadcrumb_text(), "/ LAUNCHPAD / WEB PROBE")

        dashboard.selected_module_id = "web-discovery"
        self.assertEqual(dashboard.workspace_breadcrumb_text(), "/ LAUNCHPAD / WEB DISCOVERY")

        dashboard.selected_module_id = "web-enumeration"
        self.assertEqual(dashboard.workspace_breadcrumb_text(), "/ LAUNCHPAD / WEB ENUMERATION")

        dashboard.active_view = "findings"
        dashboard.selected_finding_id = "FN-1"
        dashboard.filtered_finding_records = lambda: ({"id": "FN-1", "title": "SQL injection"},)
        self.assertEqual(dashboard.workspace_breadcrumb_text(), "/ FINDINGS / SQL INJECTION")

        dashboard.active_view = "assets"
        dashboard.selected_asset_id = "AS-1"
        dashboard._visible_asset_records = ({"id": "AS-1", "name": "api.example.com"},)
        self.assertEqual(dashboard.workspace_breadcrumb_text(), "/ ASSETS / API.EXAMPLE.COM")

        dashboard.active_view = "evidence"
        dashboard.selected_evidence_id = None
        dashboard.selected_evidence_anchor_id = "SC-1"
        dashboard.evidence_anchor_records = lambda: ({"id": "SC-1", "label": "example.com"},)
        self.assertEqual(dashboard.workspace_breadcrumb_text(), "/ EVIDENCE / EXAMPLE.COM")

        dashboard.active_view = "scope"
        dashboard.selected_scope_id = "SC-1"
        dashboard.scope_records = lambda: ({"id": "SC-1", "target": "*.example.com"},)
        self.assertEqual(dashboard.workspace_breadcrumb_text(), "/ SCOPE / *.EXAMPLE.COM")

        dashboard.active_view = "runs"
        dashboard.selected_run_id = "RUN-1"
        dashboard.filtered_run_records = lambda: ({
            "id": "RUN-1", "module": "HTTPX",
        },)
        self.assertEqual(dashboard.workspace_breadcrumb_text(), "/ RUNS / HTTPX / RUN-1")

    def test_launchpad_omits_the_decorative_counter_and_filter_template(self) -> None:
        source = inspect.getsource(DashboardUI.render_launchpad)

        self.assertNotIn("VIEW 01", source)
        self.assertNotIn("module-heading", source)
        self.assertNotIn('ui.label("ALL")', source)

    def test_single_tool_cards_use_tool_focused_labels(self) -> None:
        source = inspect.getsource(DashboardUI.render_module_card)

        self.assertIn('/ LAUNCHPAD / {module.bin.upper()}', source)
        self.assertIn('ui.label(module.bin.upper()).classes("module-name")', source)
        self.assertIn('module.summary or module.description', source)
        self.assertIn('ui.label("MANUAL / SCOPE")', source)
        self.assertNotIn("module.target_summary", source)
        self.assertNotIn("module_health", source)

    def test_launchpad_exposes_discovery_and_enumeration_modules(self) -> None:
        source = inspect.getsource(DashboardUI.render_launchpad)

        self.assertIn("render_web_discovery_card", source)
        self.assertIn("render_web_enumeration_card", source)
        self.assertIn("web enumeration multi-step", source)

    def test_asset_page_is_bounded_and_clamps_an_out_of_range_index(self) -> None:
        records = tuple(
            {"id": f"AS-{index:04d}"}
            for index in range(ASSET_PAGE_SIZE * 2 + 3)
        )

        page, index, count, start = DashboardUI._asset_page(records, 1)
        self.assertEqual(len(page), ASSET_PAGE_SIZE)
        self.assertEqual(page[0]["id"], f"AS-{ASSET_PAGE_SIZE:04d}")
        self.assertEqual((index, count, start), (1, 3, ASSET_PAGE_SIZE))

        page, index, count, start = DashboardUI._asset_page(records, 99)
        self.assertEqual(len(page), 3)
        self.assertEqual(page[0]["id"], f"AS-{ASSET_PAGE_SIZE * 2:04d}")
        self.assertEqual((index, count, start), (2, 3, ASSET_PAGE_SIZE * 2))

    def test_generic_record_page_is_bounded(self) -> None:
        records = tuple(
            {"id": f"EV-{index:04d}"}
            for index in range(RECORD_PAGE_SIZE * 2 + 5)
        )

        page, index, count, start = DashboardUI._record_page(records, 2)

        self.assertEqual(len(page), 5)
        self.assertEqual(page[0]["id"], f"EV-{RECORD_PAGE_SIZE * 2:04d}")
        self.assertEqual((index, count, start), (2, 3, RECORD_PAGE_SIZE * 2))

    def test_selecting_asset_updates_rows_without_rebuilding_results(self) -> None:
        class Row:
            def __init__(self) -> None:
                self.changes: list[dict[str, str]] = []

            def classes(self, **change):
                self.changes.append(change)

        dashboard = DashboardUI.__new__(DashboardUI)
        previous = Row()
        selected = Row()
        dashboard.selected_asset_id = "AS-OLD"
        dashboard._row_elements = {
            "assets": {"AS-OLD": previous, "AS-NEW": selected}
        }
        dashboard.inspector_collapsed = False
        dashboard.refresh_asset_results = lambda: self.fail("results were rebuilt")
        rendered: list[str] = []
        dashboard.render_inspector = lambda: rendered.append("inspector")

        dashboard.select_asset_record("AS-NEW")

        self.assertEqual(previous.changes, [{"remove": "selected"}])
        self.assertEqual(selected.changes, [{"add": "selected"}])
        self.assertEqual(rendered, ["inspector"])

    def test_global_asset_search_and_tri_state_scope_filter_are_independent(self) -> None:
        dashboard = DashboardUI.__new__(DashboardUI)
        dashboard.search_query = "portal"
        dashboard.record_scope_filters = {"assets": False}
        dashboard.asset_records = lambda: (
            {"id": "AS-1", "name": "portal.example.com", "scope": "ALLOWED"},
            {"id": "AS-2", "name": "other.example.com", "scope": "REVIEW"},
        )

        self.assertEqual(
            [record["id"] for record in dashboard.filtered_asset_records()], ["AS-1"]
        )
        dashboard.search_query = ""
        dashboard.record_scope_filters["assets"] = True
        self.assertEqual(
            [record["id"] for record in dashboard.filtered_asset_records()], ["AS-1"]
        )
        dashboard.record_scope_filters["assets"] = None
        self.assertEqual(
            [record["id"] for record in dashboard.filtered_asset_records()], ["AS-2"]
        )

    def test_run_scope_requires_every_target_to_be_allowed(self) -> None:
        allowed = ScopeRule(
            id="SC-0001", target=Target(TargetKind.DOMAIN, "example.com"),
            scope_status=ScopeStatus.ALLOWED,
        )
        denied = ScopeRule(
            id="SC-0002", target=Target(TargetKind.DOMAIN, "blocked.example.com"),
            scope_status=ScopeStatus.DENIED,
        )
        run = SimpleNamespace(targets=({"kind": "domain", "value": "example.com"},))
        mixed = SimpleNamespace(targets=(
            {"kind": "domain", "value": "example.com"},
            {"kind": "domain", "value": "unknown.example.net"},
        ))
        blocked = SimpleNamespace(
            targets=({"kind": "domain", "value": "blocked.example.com"},)
        )

        self.assertEqual(DashboardUI._run_scope_label(run, (allowed, denied)), "ALLOWED")
        self.assertEqual(DashboardUI._run_scope_label(mixed, (allowed, denied)), "REVIEW")
        self.assertEqual(DashboardUI._run_scope_label(blocked, (allowed, denied)), "DENIED")

    def test_scope_filter_state_updates_its_label_and_active_results(self) -> None:
        dashboard = DashboardUI.__new__(DashboardUI)
        dashboard.record_scope_filters = {"assets": False}
        labels: list[str] = []
        refreshes: list[str] = []
        dashboard.assets_scope_filter = SimpleNamespace(set_text=labels.append)
        dashboard.refresh_asset_results = lambda: refreshes.append("assets")
        dashboard.render_inspector = lambda: refreshes.append("inspector")

        for state in (True, None, False):
            dashboard.set_record_scope_filter("assets", SimpleNamespace(value=state))

        self.assertEqual(
            labels, ["IN SCOPE ONLY", "OUT OF SCOPE ONLY", "ALL ITEMS"]
        )
        self.assertEqual(refreshes, ["assets", "inspector"] * 3)

    def test_run_records_follow_the_active_project(self) -> None:
        with TemporaryDirectory() as root:
            project = SimpleNamespace(id="P-0001", path=Path(root), name="Active")
            other = SimpleNamespace(id="P-0002")
            unattached = SimpleNamespace(id="RUN-NONE", project_id=None)
            active = SimpleNamespace(id="RUN-ACTIVE", project_id="P-0001")
            inactive = SimpleNamespace(id="RUN-OTHER", project_id="P-0002")
            requested_paths: list[tuple[Path, ...]] = []
            dashboard = DashboardUI.__new__(DashboardUI)
            dashboard.project_workspace = SimpleNamespace(
                active_project_id="P-0001", open_projects=[project, other],
            )
            dashboard.execution_manager = SimpleNamespace(
                list_runs=lambda paths: requested_paths.append(paths)
                or (unattached, active, inactive)
            )
            dashboard._run_scope_label = lambda _run, _rules: "ALLOWED"
            dashboard._run_record = lambda run, scope: {"id": run.id, "scope": scope}

            self.assertEqual(dashboard.run_records(), ({"id": "RUN-ACTIVE", "scope": "ALLOWED"},))
            self.assertEqual(requested_paths, [(Path(root),)])

    def test_supported_assets_convert_to_typed_scope_targets(self) -> None:
        target = DashboardUI._target_for_asset({
            "target_kind": "url", "normalized": "https://portal.example.com/",
            "type": "URL",
        })
        self.assertEqual(target.kind, TargetKind.URL)

        with self.assertRaises(ScopeValidationError):
            DashboardUI._target_for_asset({
                "target_kind": "technology", "normalized": "nginx", "type": "TECHNOLOGY",
            })

    def test_completed_indexing_refreshes_active_data_surface_once(self) -> None:
        for view, host_name, refresh_name in (
            ("assets", "assets_result_host", "refresh_asset_results"),
            ("findings", "findings_result_host", "refresh_finding_results"),
            ("evidence", "evidence_result_host", "refresh_evidence_results"),
        ):
            with self.subTest(view=view):
                dashboard = DashboardUI.__new__(DashboardUI)
                dashboard.project_workspace = SimpleNamespace(active_project_id="P-0001")
                dashboard.active_view = view
                setattr(dashboard, host_name, object())
                dashboard._client = _SafeClient()
                dashboard._last_evidence_refresh = None
                refreshes: list[str] = []
                setattr(dashboard, refresh_name, lambda: refreshes.append(view))
                dashboard.render_inspector = lambda: refreshes.append("inspector")
                event = SimpleNamespace(
                    text=None,
                    run=SimpleNamespace(
                        id="RUN-INDEXED", project_id="P-0001",
                        evidence_state="indexed",
                    ),
                )

                dashboard.handle_workspace_event(event)
                dashboard.handle_workspace_event(event)

                self.assertEqual(refreshes, [view, "inspector"])

    def test_run_state_event_refreshes_only_the_runs_results(self) -> None:
        dashboard = DashboardUI.__new__(DashboardUI)
        dashboard.project_workspace = SimpleNamespace(active_project_id="P-0001")
        dashboard.active_view = "runs"
        dashboard.runs_result_host = object()
        dashboard._client = _SafeClient()
        dashboard._last_evidence_refresh = None
        refreshes: list[str] = []
        dashboard.refresh_run_results = lambda: refreshes.append("runs")
        dashboard.render_inspector = lambda: refreshes.append("inspector")
        dashboard.render_workspace = lambda: refreshes.append("workspace")
        event = SimpleNamespace(
            text=None,
            run=SimpleNamespace(
                id="RUN-COMPLETED", project_id="P-0001", evidence_state="pending",
                state=SimpleNamespace(value="completed"),
            ),
        )

        dashboard.handle_workspace_event(event)

        self.assertEqual(refreshes, ["runs", "inspector"])

    def test_launchpad_card_tracks_running_and_ready_states(self) -> None:
        dashboard = DashboardUI.__new__(DashboardUI)
        dashboard.project_workspace = SimpleNamespace(active_project_id="P-0001")
        dashboard.active_view = "launchpad"
        dashboard._client = _SafeClient()
        dashboard._last_evidence_refresh = None
        dashboard._running_module_runs = {}
        states: list[str] = []
        tones: list[dict[str, str]] = []
        dashboard.module_state_labels = {
            "05": SimpleNamespace(set_text=states.append, classes=lambda **value: tones.append(value))
        }

        for state in ("running", "completed"):
            dashboard.handle_workspace_event(SimpleNamespace(
                text=None,
                run=SimpleNamespace(
                    id="RUN-GAU", module_id="05", project_id="P-0001",
                    evidence_state="pending", state=SimpleNamespace(value=state),
                ),
            ))

        self.assertEqual(states, ["RUNNING", "READY"])
        self.assertEqual(tones[0], {"add": "interactive", "remove": "muted"})
        self.assertEqual(tones[1], {"add": "muted", "remove": "interactive"})


class ConsoleTailTests(TestCase):
    def test_log_tail_is_limited_by_lines(self) -> None:
        with TemporaryDirectory() as root:
            path = Path(root) / "console.log"
            path.write_text(
                "".join(f"line {index}\n" for index in range(20)), encoding="utf-8"
            )

            lines, truncated = DashboardUI._tail_text_lines(
                path, max_lines=5, max_bytes=10_000
            )

        self.assertTrue(truncated)
        self.assertEqual(lines, tuple(f"line {index}" for index in range(15, 20)))

    def test_small_log_tail_is_returned_in_full(self) -> None:
        with TemporaryDirectory() as root:
            path = Path(root) / "console.log"
            path.write_text("first\nsecond\n", encoding="utf-8")

            lines, truncated = DashboardUI._tail_text_lines(
                path, max_lines=5, max_bytes=10_000
            )

        self.assertFalse(truncated)
        self.assertEqual(lines, ("first", "second"))


class LayoutStylesTests(TestCase):
    def test_settings_overflow_stays_inside_scrollable_content_and_navigation(self) -> None:
        stylesheet = (Path(__file__).parents[1] / "app" / "styles.css").read_text(encoding="utf-8")
        layout = re.search(r"\.settings-layout\s*\{([^}]+)\}", stylesheet).group(1)
        self.assertIn("grid-template-rows: minmax(0, 1fr)", layout)
        self.assertIn("align-self: stretch", layout)
        self.assertIn("overflow: hidden", layout)
        for selector in ("settings-content", "settings-nav"):
            block = re.search(r"\." + selector + r"\s*\{([^}]+)\}", stylesheet).group(1)
            self.assertIn("min-height: 0", block)
            self.assertIn("overflow: auto", block)
        self.assertIn(".settings-nav, .settings-content { scrollbar-color: var(--interactive) var(--line); scrollbar-width: thin; }", stylesheet)

    @staticmethod
    def theme_tokens(theme):
        stylesheet = (Path(__file__).parents[1] / "app" / "styles.css").read_text(encoding="utf-8")
        tokens = {}
        selectors = [":root"]
        if theme not in {"classic", "retro"}:
            selectors.append(':root:where(:not([data-theme="classic"]):not([data-theme="retro"]))')
        if theme in {"silverhand", "stinky_bright"}:
            selectors.append(f':root[data-theme="{theme}"]')
        for selector in selectors:
            block = re.search(re.escape(selector) + r"\s*\{([^}]+)\}", stylesheet)
            tokens.update(re.findall(r"(--[\w-]+):\s*([^;]+);", block.group(1)))
        return tokens

    def test_soft_theme_text_contrast_on_plain_and_tinted_cards(self) -> None:
        def rgb(value):
            return tuple(int(value[index:index + 2], 16) / 255 for index in (1, 3, 5))

        def luminance(color):
            linear = tuple(value / 12.92 if value <= .04045 else ((value + .055) / 1.055) ** 2.4 for value in color)
            return sum(value * weight for value, weight in zip(linear, (.2126, .7152, .0722)))

        for theme in ("modern", "silverhand", "stinky_bright"):
            tokens = self.theme_tokens(theme)
            surface, accent = rgb(tokens["--surface"]), rgb(tokens["--structure"])
            task_surface = tuple(.94 * base + .06 * tint for base, tint in zip(surface, accent))
            for role in ("--text", "--muted", "--faint", "--structure", "--interactive"):
                for background in (surface, task_surface):
                    with self.subTest(theme=theme, role=role, background=background):
                        levels = sorted((luminance(rgb(tokens[role])), luminance(background)))
                        contrast = (levels[1] + .05) / (levels[0] + .05)
                        self.assertGreaterEqual(contrast, 5)

    def test_modern_has_neutral_surfaces_and_its_own_sans_serif_font(self) -> None:
        modern = self.theme_tokens("modern")
        self.assertEqual(modern["--void"], "#181a1b")
        self.assertEqual(modern["--surface"], "#242729")
        self.assertEqual(modern["--interactive"], "#63c7d4")
        self.assertIn("system-ui", modern["--ui-font"])
        self.assertIn("sans-serif", modern["--ui-font"])
        for theme in ("silverhand", "classic"):
            self.assertEqual(self.theme_tokens(theme)["--ui-font"], "var(--mono)")

    def test_retro_clones_classic_and_alone_has_scanlines(self) -> None:
        self.assertEqual(self.theme_tokens("retro"), self.theme_tokens("classic"))
        stylesheet = (Path(__file__).parents[1] / "app" / "styles.css").read_text(encoding="utf-8")
        selectors = re.findall(r"([^{}]+)\{[^{}]*repeating-linear-gradient[^{}]*\}", stylesheet)
        self.assertEqual([selector.strip() for selector in selectors], [':root[data-theme="retro"] body::after'])
        self.assertNotIn("data-crt-overlay", stylesheet)

    def test_larger_ui_type_keeps_code_surfaces_monospace(self) -> None:
        stylesheet = (Path(__file__).parents[1] / "app" / "styles.css").read_text(encoding="utf-8")
        self.assertEqual(self.theme_tokens("modern")["--font-scale"], "1.15")
        self.assertIn("font-size: max(10px, calc(9px * var(--font-scale)))", stylesheet)
        body = re.search(r"\nbody\s*\{([^}]+)\}", stylesheet).group(1)
        self.assertIn("font-family: var(--ui-font)", body)
        for selector in ("console-log", "artifact-preview-content", "command-preview", "workflow-command-text"):
            block = re.search(r"\." + selector + r"\s*\{([^}]+)\}", stylesheet).group(1)
            self.assertIn("font-family: var(--mono)", block)

    def test_compact_layout_leaves_room_for_larger_module_labels(self) -> None:
        stylesheet = (Path(__file__).parents[1] / "app" / "styles.css").read_text(encoding="utf-8")
        compact = stylesheet.split("@media (max-width: 1180px) {", 1)[1].split("/* Narrow layout:", 1)[0]
        self.assertIn("grid-template-columns: repeat(2, minmax(0, 1fr))", compact)
        self.assertIn(".brand-mark { width: 28px; height: 28px; flex-basis: 28px; }", compact)

    def test_shared_inspector_is_resizable_and_bounded(self) -> None:
        stylesheet = (Path(__file__).parents[1] / "app" / "styles.css").read_text(encoding="utf-8")
        self.assertIn("--inspector-default: 350px", stylesheet)
        self.assertIn("--inspector-default: 340px", stylesheet)
        shell = re.search(r"\.app-shell\s*\{([^}]+)\}", stylesheet).group(1)
        self.assertIn("min(var(--inspector-width, var(--inspector-default))", shell)
        self.assertIn(".app-shell:not(.inspector-collapsed):not(.nyi-mode) .inspector-resize-handle", stylesheet)
        self.assertNotIn(".app-shell.evidence-mode { grid-template-columns:", stylesheet)
        self.assertIn("cursor: col-resize", stylesheet)
        self.assertIn(".app-shell .inspector-resize-handle, .navigation-toggle { display: none !important; }", stylesheet)
        self.assertIn("container: launchpad-workspace / inline-size", stylesheet)
        self.assertIn(".app-shell.launchpad-mode .module-grid { grid-template-columns: repeat(auto-fill, minmax(min(100%, 240px), 1fr)); }", stylesheet)

    def test_soft_theme_card_cuts_keep_a_uniform_two_pixel_frame(self) -> None:
        stylesheet = (Path(__file__).parents[1] / "app" / "styles.css").read_text(encoding="utf-8")
        inner = re.search(r"\.module-card::before\s*\{([^}]+)\}", stylesheet).group(1)
        self.assertIn("inset: var(--card-frame-width)", inner)
        self.assertEqual(inner.count("var(--card-inner-cut)"), 4)
        for theme in ("modern", "silverhand"):
            tokens = self.theme_tokens(theme)
            self.assertEqual(tokens["--card-frame-width"], "2px")
            self.assertEqual(tokens["--card-inner-cut"], "calc(11px - var(--card-frame-width) * .585786)")
            thickness = (2 * 2 + (11 - 2 * .585786) - 11) / (2 ** .5)
            self.assertAlmostEqual(thickness, 2, places=5)

    def test_classic_palette_and_card_geometry_remain_unchanged(self) -> None:
        tokens = self.theme_tokens("classic")
        for name, value in {
            "--void": "#040609", "--surface": "#040609",
            "--structure": "#ff234f", "--interactive": "#22cfff",
            "--card-frame-width": "3px", "--card-inner-cut": "9px",
        }.items():
            self.assertEqual(tokens[name], value)

    def test_multi_step_modules_are_visually_separated_from_single_tools(self) -> None:
        stylesheet = (Path(__file__).parents[1] / "app" / "styles.css").read_text(encoding="utf-8")
        separator = re.search(
            r"^\.module-separator\s*\{(?P<body>.*?)\n\}", stylesheet,
            re.DOTALL | re.MULTILINE,
        )

        self.assertIsNotNone(separator)
        self.assertIn("border-top: 1px solid var(--structure)", separator.group("body"))

    def test_workspace_scrollbar_is_overflow_driven_and_theme_matched(self) -> None:
        stylesheet = (Path(__file__).parents[1] / "app" / "styles.css").read_text(encoding="utf-8")
        workspace = re.search(
            r"^\.workspace\s*\{(?P<body>.*?)\n\}", stylesheet,
            re.DOTALL | re.MULTILINE,
        )

        self.assertIsNotNone(workspace)
        self.assertIn("overflow: auto", workspace.group("body"))
        self.assertNotIn("overflow-y: scroll", workspace.group("body"))
        self.assertIn("scrollbar-color: var(--interactive) var(--line)", workspace.group("body"))
        self.assertIn(
            ".workspace::-webkit-scrollbar-thumb { border-radius: 0; background: var(--interactive); }",
            stylesheet,
        )

    def test_right_inspector_scrolls_inside_a_viewport_bounded_shell(self) -> None:
        stylesheet = (Path(__file__).parents[1] / "app" / "styles.css").read_text(encoding="utf-8")
        shell = re.search(
            r"^\.app-shell\s*\{(?P<body>.*?)\n\}", stylesheet, re.DOTALL | re.MULTILINE
        )
        inspector = re.search(
            r"^\.inspector\s*\{(?P<body>.*?)\n\}", stylesheet,
            re.DOTALL | re.MULTILINE,
        )

        self.assertIsNotNone(shell)
        self.assertIn("height: 100dvh", shell.group("body"))
        self.assertIn("overflow: hidden", shell.group("body"))
        self.assertIn("grid-template-rows: 86px minmax(0, 1fr) 158px", shell.group("body"))
        self.assertIsNotNone(inspector)
        self.assertIn("min-height: 0", inspector.group("body"))
        self.assertIn("overflow: auto", inspector.group("body"))

    def test_artifact_viewer_uses_full_height_scroll_surface_and_wrap_mode(self) -> None:
        stylesheet = (Path(__file__).parents[1] / "app" / "styles.css").read_text(encoding="utf-8")
        modal = re.search(
            r"^\.project-modal\.artifact-modal\s*\{(?P<body>.*?)\n\}",
            stylesheet, re.DOTALL | re.MULTILINE,
        )
        preview = re.search(
            r"^\.artifact-preview\s*\{(?P<body>.*?)\n\}",
            stylesheet, re.DOTALL | re.MULTILINE,
        )
        wrapped = re.search(
            r"^\.artifact-preview\.wrap-text \.artifact-preview-content\s*\{"
            r"(?P<body>.*?)\n\}",
            stylesheet, re.DOTALL | re.MULTILINE,
        )

        self.assertIsNotNone(modal)
        self.assertIn("grid-template-rows: 70px 38px minmax(0, 1fr)", modal.group("body"))
        self.assertIsNotNone(preview)
        self.assertIn("min-height: 0", preview.group("body"))
        self.assertIn("height: 100%", preview.group("body"))
        self.assertIn("max-height: 100%", preview.group("body"))
        self.assertIn("overflow: auto !important", preview.group("body"))
        self.assertIsNotNone(wrapped)
        self.assertIn("white-space: pre-wrap", wrapped.group("body"))


if __name__ == "__main__":
    import unittest
    unittest.main()
