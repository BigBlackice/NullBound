"""Tests for validated NullBound startup configuration."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from nicegui import app, ui

from app_config import AppConfig, DEFAULT_HOST, DEFAULT_PORT
import nullbound
from nullbound import run


class AppConfigTests(unittest.TestCase):
    def test_launcher_skips_pip_when_environment_is_ready(self) -> None:
        with (
            patch("sys.argv", ["nullbound.py", "--native", "--port", "9090"]),
            patch("sys.prefix", str(nullbound.VENV)),
            patch("nullbound.requirements_ready", return_value=True),
            patch("nullbound.subprocess.run") as subprocess_run,
            patch("nullbound.run") as app_run,
        ):
            nullbound.launch()

        subprocess_run.assert_not_called()
        app_run.assert_called_once_with(config=AppConfig(port=9090, native=True))

    def test_launcher_installs_requirements_in_local_environment(self) -> None:
        with (
            patch("sys.argv", ["nullbound.py"]),
            patch("sys.prefix", str(nullbound.VENV)),
            patch("nullbound.requirements_ready", return_value=False),
            patch("nullbound.find_spec", return_value=object()),
            patch("nullbound.subprocess.run") as subprocess_run,
            patch("nullbound.run") as app_run,
            patch("builtins.print"),
        ):
            nullbound.launch()

        subprocess_run.assert_called_once_with(
            [nullbound.sys.executable, "-m", "pip", "install", "-r", str(nullbound.REQUIREMENTS)],
            check=True,
        )
        app_run.assert_called_once_with(config=AppConfig())

    def test_defaults_are_loopback_only(self) -> None:
        config = AppConfig.from_args([])

        self.assertEqual(config.host, DEFAULT_HOST)
        self.assertEqual(config.port, DEFAULT_PORT)
        self.assertFalse(config.native)
        self.assertTrue(config.is_loopback)
        self.assertIsNone(config.remote_access_warning)

    def test_native_flag_opens_a_window_on_the_requested_port(self) -> None:
        with (
            patch("nullbound_execution.ExecutionManager"),
            patch("operator_settings.OperatorSettingsStore"),
            patch.object(app, "on_startup"),
            patch.dict(app.native.settings, clear=True),
            patch.dict(app.native.window_args, clear=True),
            patch.object(ui, "run") as ui_run,
            patch("builtins.print"),
        ):
            run(["--native", "--port", "9090"])
            native_options = ui_run.call_args.kwargs
            run([])
            browser_options = ui_run.call_args.kwargs

        self.assertTrue(native_options["native"])
        self.assertIsNotNone(native_options["window_size"])
        self.assertEqual(native_options["port"], 9090)
        self.assertFalse(browser_options["native"])
        self.assertIsNone(browser_options["window_size"])

    def test_explicit_lan_binding_is_allowed_with_warning(self) -> None:
        config = AppConfig.from_args(["--host", "0.0.0.0", "--port", "9090"])

        self.assertEqual(config.host, "0.0.0.0")
        self.assertEqual(config.port, 9090)
        self.assertFalse(config.is_loopback)
        self.assertIn("host filesystem browser", config.remote_access_warning or "")

    def test_ipv6_and_localhost_are_recognized_as_loopback(self) -> None:
        self.assertTrue(AppConfig(host="::1").is_loopback)
        self.assertTrue(AppConfig(host="localhost").is_loopback)

    def test_invalid_direct_values_are_rejected(self) -> None:
        for config in (
            {"host": ""},
            {"host": "https://localhost"},
            {"port": 0},
            {"port": 65536},
        ):
            with self.subTest(config=config):
                with self.assertRaises(ValueError):
                    AppConfig(**config)


if __name__ == "__main__":
    unittest.main()
