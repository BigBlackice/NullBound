"""Persistent operator setting regressions."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from settings.app_settings import OperatorSettings, OperatorSettingsStore


class OperatorSettingsTests(unittest.TestCase):
    def test_execution_and_display_preferences_persist(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            store = OperatorSettingsStore(path)
            changes = dict(
                max_concurrent_runs=5, preserve_incomplete_artifacts=False,
                restore_project_tabs=False, navigation_badges=False,
            )
            store.update(**changes)
            loaded = OperatorSettingsStore(path).settings
            for name, value in changes.items():
                self.assertEqual(getattr(loaded, name), value)

    def test_invalid_execution_and_display_preferences_are_rejected(self) -> None:
        for value in (0, -1, True, 2.5, "3"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                OperatorSettings.from_mapping({"schema_version": 1, "max_concurrent_runs": value})
        for name in ("navigation_badges", "restore_project_tabs", "preserve_incomplete_artifacts"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                OperatorSettings.from_mapping({"schema_version": 1, name: "false"})

    def test_missing_settings_file_uses_shipped_defaults(self) -> None:
        defaults_file = Path(__file__).resolve().parents[1] / "settings" / "settings.json"
        with TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            store = OperatorSettingsStore(path)
            self.assertEqual(
                store.settings.to_mapping(),
                json.loads(defaults_file.read_text(encoding="utf-8")),
            )
            self.assertFalse(path.exists())

    def test_theme_defaults_to_modern_for_existing_settings(self) -> None:
        settings = OperatorSettings.from_mapping({"schema_version": 1})
        self.assertEqual(settings.theme, "modern")

    def test_legacy_overlay_setting_is_ignored(self) -> None:
        settings = OperatorSettings.from_mapping({
            "schema_version": 1, "theme": "classic", "crt_overlay": True,
        })
        self.assertEqual(settings.theme, "classic")
        self.assertNotIn("crt_overlay", settings.to_mapping())

    def test_theme_selection_persists(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            store = OperatorSettingsStore(path)
            for theme in ("silverhand", "classic", "retro", "stinky_bright", "modern"):
                with self.subTest(theme=theme):
                    store.update(theme=theme)
                    self.assertEqual(OperatorSettingsStore(path).settings.theme, theme)

    def test_unknown_saved_theme_preserves_other_settings(self) -> None:
        settings = OperatorSettings.from_mapping({
            "schema_version": 1, "theme": "removed-theme", "proxy_port": 9000,
        })
        self.assertEqual(settings.theme, "modern")
        self.assertEqual(settings.proxy_port, 9000)

    def test_proxy_and_separate_wordlist_directories_persist(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            store = OperatorSettingsStore(path)
            store.update(
                proxy_enabled=True, proxy_protocol="socks5", proxy_port=1080,
                web_wordlist_directory="lists/web",
                password_wordlist_directory="lists/passwords",
            )
            loaded = OperatorSettingsStore(path).settings

        self.assertTrue(loaded.proxy_enabled)
        self.assertEqual(loaded.proxy_protocol, "socks5")
        self.assertEqual(loaded.web_wordlist_directory, "lists/web")
        self.assertEqual(loaded.password_wordlist_directory, "lists/passwords")

    def test_wordlist_directories_cannot_escape_a_project(self) -> None:
        with self.assertRaisesRegex(ValueError, "project-relative"):
            OperatorSettings.from_mapping({
                "schema_version": 1, "web_wordlist_directory": "../outside",
            })


if __name__ == "__main__":
    unittest.main()
