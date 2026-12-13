"""Tests for portable NullBound project storage."""

from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from nullbound_projects import (
    PROJECT_KIND,
    PROJECT_SCHEMA_VERSION,
    ProjectStore,
    ProjectValidationError,
    ProjectWorkspace,
    default_projects_root,
)


class ProjectStoreTests(unittest.TestCase):
    def test_tab_restoration_can_be_disabled_without_deleting_projects(self) -> None:
        workspace = ProjectWorkspace(self.store)
        project = workspace.create("Saved")
        fresh = ProjectWorkspace(self.store, restore_tabs=False)
        self.assertEqual(fresh.open_projects, [])
        self.assertIsNone(fresh.active_project_id)
        self.assertTrue((project.path / "project.json").is_file())
        fresh.open(project.path)
        self.assertEqual(ProjectWorkspace(self.store).open_projects, [project])

    def setUp(self) -> None:
        self.temporary_directory = TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.temporary_root = Path(self.temporary_directory.name)
        self.store = ProjectStore(self.temporary_root / "portable" / "projects")

    def test_default_root_is_below_user_home(self) -> None:
        fake_home = self.temporary_root / "users" / "operator"
        self.assertEqual(
            default_projects_root(fake_home),
            fake_home / ".nullbound" / "projects",
        )

    def test_create_project_writes_portable_versioned_layout(self) -> None:
        project = self.store.create_project("Nightfall / ACME")

        self.assertEqual(project.id, "P-0001")
        self.assertEqual(project.name, "Nightfall / ACME")
        self.assertTrue(project.runs_path.is_dir())
        self.assertTrue(project.wordlists_path.is_dir())
        self.assertTrue(project.web_wordlists_path.is_dir())
        self.assertTrue(project.password_wordlists_path.is_dir())
        self.assertTrue(project.database_path.is_file())
        payload = json.loads(project.manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(payload["kind"], PROJECT_KIND)
        self.assertEqual(payload["schema_version"], PROJECT_SCHEMA_VERSION)
        self.assertNotIn("path", payload)

    def test_projects_can_be_opened_by_id_or_managed_path(self) -> None:
        first = self.store.create_project("First")
        second = self.store.create_project("Second")

        self.assertEqual(self.store.open_project(first.id), first)
        self.assertEqual(self.store.open_project(second.path), second)
        self.assertEqual(self.store.list_projects(), (first, second))

    def test_project_can_be_opened_outside_default_store(self) -> None:
        external_store = ProjectStore(self.temporary_root / "engagements")
        external = external_store.create_project("External")
        renamed_directory = external.path.with_name("client-alpha")
        external.path.rename(renamed_directory)

        opened = self.store.open_project(renamed_directory)

        self.assertEqual(opened.id, external.id)
        self.assertEqual(opened.path, renamed_directory.resolve())

    def test_unsupported_schema_is_rejected(self) -> None:
        project = self.store.create_project("Schema test")
        payload = json.loads(project.manifest_path.read_text(encoding="utf-8"))
        payload["schema_version"] = 999
        project.manifest_path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(ProjectValidationError, "unsupported project schema"):
            self.store.open_project(project.id)

    def test_missing_runs_directory_is_restored_when_opened(self) -> None:
        project = self.store.create_project("Incomplete")
        project.runs_path.rmdir()

        reopened = self.store.open_project(project.id)

        self.assertTrue(reopened.runs_path.is_dir())

    def test_missing_wordlists_directory_is_restored_when_opened(self) -> None:
        project = self.store.create_project("Incomplete wordlists")
        project.web_wordlists_path.rmdir()
        project.password_wordlists_path.rmdir()
        project.wordlists_path.rmdir()

        reopened = self.store.open_project(project.id)

        self.assertTrue(reopened.wordlists_path.is_dir())
        self.assertTrue(reopened.web_wordlists_path.is_dir())
        self.assertTrue(reopened.password_wordlists_path.is_dir())

    def test_invalid_names_are_rejected_before_creating_a_directory(self) -> None:
        for invalid_name in ("", "   ", "bad\nname"):
            with self.subTest(invalid_name=invalid_name):
                with self.assertRaises(ProjectValidationError):
                    self.store.create_project(invalid_name)
        self.assertEqual(self.store.list_projects(), ())

    def test_workspace_opens_selects_and_closes_projects(self) -> None:
        first = self.store.create_project("First")
        second = self.store.create_project("Second")
        workspace = ProjectWorkspace(self.store)

        self.assertEqual(workspace.open_projects, [])
        workspace.open(first.id)
        workspace.open(second.id)
        workspace.select(first.id)
        workspace.close(first.id)
        self.assertEqual(workspace.active_project_id, second.id)
        self.assertEqual(workspace.open_projects, [second])

    def test_workspace_reopens_a_closed_project(self) -> None:
        project = self.store.create_project("Reopen")
        workspace = ProjectWorkspace(self.store)
        workspace.open(project.id)
        workspace.close(project.id)

        reopened = workspace.open(project.id)

        self.assertEqual(reopened, project)
        self.assertEqual(workspace.open_projects, [project])
        self.assertEqual(workspace.active_project_id, project.id)

    def test_workspace_can_create_in_an_arbitrary_parent_directory(self) -> None:
        workspace = ProjectWorkspace(self.store)
        alternate_parent = self.temporary_root / "client supplied location"

        project = workspace.create("Portable", alternate_parent)

        self.assertEqual(project.path.parent, alternate_parent.resolve())
        self.assertEqual(workspace.open_projects, [project])

    def test_workspace_restores_open_projects_and_active_tab_after_restart(self) -> None:
        first = self.store.create_project("First")
        external_store = ProjectStore(self.temporary_root / "external")
        external_store.create_project("Placeholder")
        second = external_store.create_project("Second")
        workspace = ProjectWorkspace(self.store)
        workspace.open(first.path)
        workspace.open(second.path)
        workspace.select(first.id)

        restored = ProjectWorkspace(self.store)

        self.assertEqual(
            [project.path for project in restored.open_projects],
            [first.path, second.path],
        )
        self.assertEqual(restored.active_project_id, first.id)
        session = json.loads(
            (self.store.root.parent / "workspace.json").read_text(encoding="utf-8")
        )
        self.assertEqual(session["open_projects"], [str(first.path), str(second.path)])

    def test_explicitly_closed_project_is_not_restored_after_restart(self) -> None:
        first = self.store.create_project("First")
        second = self.store.create_project("Second")
        workspace = ProjectWorkspace(self.store)
        workspace.open(first.path)
        workspace.open(second.path)

        workspace.close(first.id)
        restored = ProjectWorkspace(self.store)
        self.assertEqual(restored.open_projects, [second])

        restored.close(second.id)
        empty_restart = ProjectWorkspace(self.store)
        self.assertEqual(empty_restart.open_projects, [])
        self.assertIsNone(empty_restart.active_project_id)

    def test_invalid_workspace_session_does_not_block_startup(self) -> None:
        session_path = self.store.root.parent / "workspace.json"
        session_path.parent.mkdir(parents=True)
        session_path.write_text("not json", encoding="utf-8")

        workspace = ProjectWorkspace(self.store)

        self.assertEqual(workspace.open_projects, [])
        self.assertIsNone(workspace.active_project_id)


if __name__ == "__main__":
    unittest.main()
