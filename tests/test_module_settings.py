"""Settings edit the same profiles that Launchpad and workflows execute."""

from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase
from unittest.mock import patch

from nicegui import ui
from nicegui.client import Client
from nicegui.page import page

from app_gui import DashboardUI
from nullbound_execution import ExecutionManager, RunRequest, RunStore
from nullbound_modules import (
    WEB_DISCOVERY_PROFILES, WEB_ENUMERATION_CHAINS, WebDiscoveryModule,
    WebEnumerationModule, builtin_stage_profiles, register_stage_profiles,
)
from nullbound_projects import ProjectStore
from nullbound_scope import ExecutionContext, Target, TargetSelection
from recon_modules import ModuleCatalog, load_default_catalog
from settings.app_settings import OperatorSettingsStore


class ModuleSettingsTests(IsolatedAsyncioTestCase):
    def dashboard(self, root):
        root = Path(root)
        return DashboardUI(
            module_catalog=ModuleCatalog(load_default_catalog().modules, root / "modules.json"),
            settings_store=OperatorSettingsStore(root / "settings.json"),
            project_store=ProjectStore(root / "projects"),
            execution_manager=ExecutionManager(store=RunStore(root / "runs")),
        )

    async def test_editor_matches_tools_and_saves_profiles_without_changing_adapter_metadata(self):
        with TemporaryDirectory() as root, Client(page("/")), ui.column() as host:
            dashboard = self.dashboard(root)
            dashboard.settings_module_id = "04"
            dashboard.render_module_settings()
            labels = [element.text for element in host.descendants() if isinstance(element, ui.label)]
            for module in dashboard.module_catalog:
                self.assertIn(module.bin.upper(), labels)
            self.assertIn("MULTI-STEP MODULES", labels)
            self.assertNotIn("OUTPUT FORMAT", labels)
            self.assertNotIn("EYEBROW", labels)
            add = next(element for element in host.descendants() if isinstance(element, ui.button) and element.text == "ADD MODULE")
            self.assertFalse(add.enabled)
            original = dashboard.module_catalog.get("04")
            drafts = dashboard.settings_profile_drafts["04"]
            drafts[0]["arguments"] = '-u {target} -title -H "X-Test: saved profile"'
            dashboard.module_summary.set_value("Saved description")
            dashboard.selected_profiles["04"] = original.profiles[1].name
            with patch.object(dashboard, "render_settings_content"), patch.object(dashboard, "render_workspace"), patch("app_gui.ui.notify"):
                dashboard.save_settings_module()
            saved = ModuleCatalog.load(Path(root) / "modules.json").get("04")
            self.assertEqual(saved.summary, "Saved description")
            self.assertEqual(saved.profiles[0].arguments[-2:], ("-H", "X-Test: saved profile"))
            self.assertEqual(saved.adapter, original.adapter)
            self.assertEqual(saved.config_fields, original.config_fields)
            self.assertEqual(saved.description, original.description)
            self.assertEqual(dashboard.selected_profiles["04"], original.profiles[1].name)
            self.assertIn("X-Test: saved profile", dashboard.execution_manager.preview_command(
                RunRequest(saved, saved.profiles[0], ExecutionContext(
                    TargetSelection.direct((Target.parse("https://example.com"),)),
                )), "httpx",
            ).arguments)

    async def test_failed_or_invalid_saves_preserve_catalog_and_unsaved_edits(self):
        with TemporaryDirectory() as root, Client(page("/")), ui.column():
            dashboard = self.dashboard(root)
            dashboard.settings_module_id = "04"
            dashboard.render_module_settings()
            original = dashboard.module_catalog.get("04")
            dashboard.module_summary.set_value("Unsaved description")
            with patch.object(dashboard.module_catalog, "save", side_effect=OSError("read-only")), patch("app_gui.ui.notify") as notify:
                dashboard.save_settings_module()
                self.assertIn("read-only", notify.call_args.args[0])
            self.assertEqual(dashboard.module_catalog.get("04"), original)
            dashboard.render_module_settings()
            self.assertEqual(dashboard.module_summary.value, "Unsaved description")
            dashboard.settings_profile_drafts["04"][0]["arguments"] = '-u {target} "unclosed'
            with patch("app_gui.ui.notify") as notify:
                dashboard.save_settings_module()
                self.assertIn("quotation", notify.call_args.args[0].lower())
            self.assertEqual(dashboard.module_catalog.get("04"), original)

    async def test_every_launcher_and_workflow_settings_page_builds(self):
        with TemporaryDirectory() as root, Client(page("/")), ui.column() as host:
            dashboard = self.dashboard(root)
            for module_id in (*[module.id for module in dashboard.module_catalog], "web-discovery", "web-enumeration"):
                host.clear()
                dashboard.settings_module_id = module_id
                dashboard.settings_profile_index = 0
                dashboard.render_module_settings()
                labels = [element.text for element in host.descendants() if isinstance(element, ui.label)]
                self.assertIn("ATTACK LAUNCHERS", labels)
                if module_id.isdecimal():
                    self.assertEqual(dashboard.module_path.value, dashboard.module_catalog.get(module_id).path)
                else:
                    links = [element for element in host.descendants() if isinstance(element, ui.button) and " / " in element.text]
                    self.assertTrue(links)

    async def test_required_workflow_profile_cannot_be_renamed_by_saving(self):
        with TemporaryDirectory() as root, Client(page("/")), ui.column():
            dashboard = self.dashboard(root)
            dashboard.settings_module_id = "01"
            dashboard.render_module_settings()
            original = dashboard.module_catalog.get("01")
            dashboard.settings_profile_drafts["01"][0]["name"] = "No longer the workflow profile"
            with patch("app_gui.ui.notify") as notify:
                dashboard.save_settings_module()
                self.assertIn("cannot be removed or renamed", notify.call_args.args[0])
            self.assertEqual(dashboard.module_catalog.get("01"), original)

    async def test_clone_profiles_and_protect_workflow_references(self):
        with TemporaryDirectory() as root:
            dashboard = self.dashboard(root)
            dashboard.settings_module_id = "01"
            module = dashboard.module_catalog.get("01")
            drafts = dashboard._profile_drafts("01", module)
            with patch.object(dashboard, "render_settings_content"), patch("app_gui.ui.notify"):
                dashboard.add_settings_profile()
                self.assertEqual(drafts[-1]["arguments"], drafts[0]["arguments"])
                self.assertEqual(drafts[-1]["output_format"], drafts[0]["output_format"])
                dashboard.delete_settings_profile(0)
                self.assertEqual(drafts[0]["name"], module.default_profile.name)
                dashboard.delete_settings_profile(len(drafts) - 1)
                self.assertEqual(len(drafts), len(module.profiles))
            with patch.object(dashboard, "render_settings_content"):
                dashboard.edit_workflow_profile("01", WEB_DISCOVERY_PROFILES[1].subfinder_profile)
            self.assertEqual(module.profiles[dashboard.settings_profile_index].name, WEB_DISCOVERY_PROFILES[1].subfinder_profile)

    async def test_workflow_profile_edits_survive_registration_reload_and_reach_stages(self):
        with TemporaryDirectory() as root:
            dashboard = self.dashboard(root)
            catalog = dashboard.module_catalog
            for owner, profile in builtin_stage_profiles():
                module = catalog.get(owner)
                catalog.replace_module(owner, profiles=tuple(
                    replace(item, arguments=(*item.arguments, "--test-saved-option"))
                    if item.name == profile.name else item for item in module.profiles
                ))
            catalog.save()
            catalog = ModuleCatalog.load(catalog.source_path)
            before = catalog.modules
            register_stage_profiles(catalog)
            self.assertEqual(catalog.modules, before)
            enumeration = WebEnumerationModule.__new__(WebEnumerationModule)
            enumeration.module_catalog = catalog
            common = dict(project_id="P-1", project_name="Test", scope_enforced=False, timeout_seconds=None, proxy=None)
            for chain in WEB_ENUMERATION_CHAINS:
                for stage in chain.stages:
                    request = enumeration._request(
                        stage, (Target.parse("https://example.com"),), include_subdomains=False,
                        wordlist="", recursion_depth=2, **common,
                    )
                    self.assertIn("--test-saved-option", request.profile.arguments)
            discovery = WebDiscoveryModule.__new__(WebDiscoveryModule)
            discovery.module_catalog = catalog
            request = discovery._request(WEB_DISCOVERY_PROFILES[0], "04", (Target.parse("example.com"),), **common)
            self.assertIn("--test-saved-option", request.profile.arguments)
