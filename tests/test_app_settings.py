"""Persistent operator setting regressions."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from settings.app_settings import OperatorSettings, OperatorSettingsStore


class OperatorSettingsTests(unittest.TestCase):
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

    def test_theme_selection_persists(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            store = OperatorSettingsStore(path)
            for theme in ("silverhand", "classic", "modern"):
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
