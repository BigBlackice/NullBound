"""Tests for validated NullBound startup configuration."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from nicegui import app, ui

from app_config import AppConfig, DEFAULT_HOST, DEFAULT_PORT
from nullbound import launch, run


class AppConfigTests(unittest.TestCase):
    def test_missing_dependencies_exit_with_an_import_error(self) -> None:
        launcher = Path(__file__).resolve().parents[1] / "nullbound.py"
        result = subprocess.run(
            [sys.executable, "-E", "-S", "-c",
             f"import runpy; runpy.run_path({str(launcher)!r})['run']([])"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ModuleNotFoundError", result.stderr)

    def test_launcher_forwards_arguments_to_project_environment(self) -> None:
        with (
            patch("nullbound.Path.is_file", return_value=True),
            patch("sys.prefix", str(Path(__file__).parent)),
            patch("sys.executable", str(Path(__file__).parent / "python")),
            patch("sys.argv", ["nullbound.py", "--native", "--host", "0.0.0.0", "--port", "9090"]),
            patch("nullbound.os.execv", side_effect=SystemExit) as execute,
            patch("nullbound.subprocess.Popen") as popen,
        ):
            popen.return_value.__enter__.return_value.wait.return_value = 7
            with self.assertRaises(SystemExit):
                launch()

        command = popen.call_args.args[0] if sys.platform == "win32" else execute.call_args.args[1]
        self.assertIn(".venv", command[0])
        self.assertEqual(command[2:], ["--native", "--host", "0.0.0.0", "--port", "9090"])

    @unittest.skipUnless(sys.platform == "win32", "Windows venv launcher")
    def test_launcher_waits_for_child_cleanup_after_ctrl_c(self) -> None:
        with (
            patch("nullbound.Path.is_file", return_value=True),
            patch("sys.prefix", str(Path(__file__).parent)),
            patch("sys.executable", str(Path(__file__).parent / "python")),
            patch("nullbound.subprocess.Popen") as popen,
        ):
            process = popen.return_value.__enter__.return_value
            process.wait.side_effect = [KeyboardInterrupt(), 0]
            with self.assertRaises(SystemExit) as stopped:
                launch()
        self.assertEqual(stopped.exception.code, 0)
        self.assertEqual(process.wait.call_count, 2)
        process.kill.assert_not_called()

    def test_launcher_uses_current_python_when_no_project_environment_exists(self) -> None:
        with (
            patch("nullbound.Path.is_file", return_value=False),
            patch("nullbound.run") as start,
        ):
            launch()
        start.assert_called_once_with()

    def test_defaults_are_loopback_only(self) -> None:
        config = AppConfig.from_args([])

        self.assertEqual(config.host, DEFAULT_HOST)
        self.assertEqual(config.port, DEFAULT_PORT)
        self.assertFalse(config.native)
        self.assertTrue(config.is_loopback)
        self.assertIsNone(config.remote_access_warning)

    def test_native_flag_opens_a_window_on_the_requested_port(self) -> None:
        with (
            patch("nullbound_execution.ExecutionManager") as manager,
            patch("settings.app_settings.OperatorSettingsStore"),
            patch("nullbound_projects.ProjectStore"),
            patch("nullbound_projects.ProjectWorkspace"),
            patch("app_tool_setup.check_startup_tools") as tool_check,
            patch.object(app, "on_startup") as on_startup,
            patch.object(app, "on_shutdown") as on_shutdown,
            patch.dict(app.native.settings, clear=True),
            patch.dict(app.native.window_args, clear=True),
            patch.object(ui, "run") as ui_run,
            patch("builtins.print") as print_message,
        ):
            run(["--native", "--port", "9090"])
            tool_check.assert_called_once_with()
            on_shutdown.assert_called_once_with(manager.return_value.shutdown)
            native_options = ui_run.call_args.kwargs
            on_startup.assert_not_called()
            run(["--host", "::", "--port", "9091"])
            browser_options = ui_run.call_args.kwargs
            on_startup.assert_called_once()
            on_startup.call_args.args[0]()
            print_message.assert_called_with(
                "NullBound listening on [::]:9091\nBrowser URL: http://[::1]:9091", flush=True,
            )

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

    def test_host_and_port_survive_successful_or_failed_tool_installation(self) -> None:
        for system in ("Linux", "Windows"):
            for exit_code in (0, 1):
                with (
                    self.subTest(system=system, installer_exit=exit_code),
                    patch("nullbound_execution.ExecutionManager"),
                    patch("settings.app_settings.OperatorSettingsStore"),
                    patch("nullbound_projects.ProjectStore"),
                    patch("nullbound_projects.ProjectWorkspace"),
                    patch("app_tool_setup.add_local_tools_to_path"),
                    patch("app_tool_setup.missing_tools", new_callable=AsyncMock) as missing,
                    patch("app_tool_setup.platform.system", return_value=system),
                    patch("app_tool_setup.sys.stdin", SimpleNamespace(isatty=lambda: True)),
                    patch("app_tool_setup.shutil.which", return_value="installer-shell"),
                    patch("app_tool_setup.subprocess.run") as installer,
                    patch("builtins.input", return_value="y"),
                    patch("builtins.print") as output,
                    patch.object(app, "on_startup") as on_startup,
                    patch.object(app, "on_shutdown"),
                    patch.object(ui, "run") as ui_run,
                    patch("sys.argv", ["nullbound.py", "--host", "0.0.0.0", "--port", "9092"]),
                ):
                    missing.side_effect = [("gau",), () if exit_code == 0 else ("gau",)]
                    installer.side_effect = (
                        [SimpleNamespace(returncode=0, stdout="[SOURCE] gau\n")]
                        if system == "Linux" else []
                    ) + [SimpleNamespace(returncode=exit_code)]
                    run()
                    self.assertEqual(ui_run.call_args.kwargs["host"], "0.0.0.0")
                    self.assertEqual(ui_run.call_args.kwargs["port"], 9092)
                    self.assertFalse(ui_run.call_args.kwargs["reload"])
                    self.assertEqual(missing.await_count, 2)
                    on_startup.call_args.args[0]()
                    output.assert_called_with(
                        "NullBound listening on 0.0.0.0:9092\nBrowser URL: http://127.0.0.1:9092",
                        flush=True,
                    )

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
