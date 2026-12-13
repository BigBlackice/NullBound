"""Opt-in setup checks; tests never download tools or invoke real package installs."""

import asyncio
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

import app_tool_setup as setup
from nullbound_execution import AdapterRegistry, ExecutionError, HttpxAdapter, NucleiAdapter
from recon_modules import load_default_catalog
from nullbound_execution import RunRequest
from nullbound_scope import ExecutionContext, TargetSelection


class StartupToolTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(patch.stopall)
        patch.object(setup, "add_local_tools_to_path").start()
        self.missing = patch.object(setup, "missing_tools", new_callable=AsyncMock).start()
        self.missing.return_value = ("gau", "httpx")
        patch.object(setup.sys, "stdin", SimpleNamespace(isatty=lambda: True)).start()
        patch.object(setup.platform, "system", return_value="Linux").start()
        patch.object(setup.shutil, "which", return_value="/bin/bash").start()
        self.run = patch.object(setup.subprocess, "run").start()
        self.run.return_value = SimpleNamespace(returncode=0, stdout="[SOURCE] gau\n")
        self.answer = patch("builtins.input", return_value="n").start()
        self.output = patch("builtins.print").start()

    def output_text(self):
        return " ".join(str(call.args[0]) for call in self.output.call_args_list).lower()

    def test_present_tools_need_no_prompt_or_package_lookup(self):
        self.missing.return_value = ()
        setup.check_startup_tools()
        self.answer.assert_not_called()
        self.run.assert_not_called()

    def test_declining_runs_only_read_only_package_check(self):
        setup.check_startup_tools()
        self.assertEqual(self.run.call_count, 1)
        self.assertIn("--check", self.run.call_args.args[0])
        self.assertIn("launching normally", self.output_text())

    def test_accepting_installs_only_missing_tools_and_rechecks(self):
        self.answer.return_value = "y"
        self.missing.side_effect = [("gau",), ()]
        setup.check_startup_tools()
        self.assertEqual(self.run.call_count, 2)
        command = self.run.call_args_list[1].args[0]
        self.assertEqual(command[-2:], ["--install", "gau"])
        self.assertEqual(self.missing.await_count, 2)

    def test_windows_uses_existing_powershell_installer(self):
        setup.platform.system.return_value = "Windows"
        setup.shutil.which.return_value = "powershell.exe"
        self.answer.return_value = "yes"
        setup.check_startup_tools()
        self.assertEqual(self.run.call_count, 1)
        command = self.run.call_args.args[0]
        self.assertEqual(command[0], "powershell.exe")
        self.assertTrue(any(item.endswith("setup-tools.ps1") for item in command))
        self.assertEqual(command[-2:], ["-OnlyTools", "gau,httpx"])

    def test_noninteractive_launch_warns_without_prompting_or_installing(self):
        with patch.object(setup.sys, "stdin", SimpleNamespace(isatty=lambda: False)):
            setup.check_startup_tools()
        self.answer.assert_not_called()
        self.run.assert_not_called()
        self.assertIn("gau, httpx", self.output_text())

    def test_no_package_plan_warns_and_launches_without_install(self):
        self.run.return_value.returncode = 1
        setup.check_startup_tools()
        self.answer.assert_not_called()
        self.assertIn("launching normally", self.output_text())

    def test_failed_install_and_failed_lookup_do_not_abort_startup(self):
        self.answer.return_value = "y"
        self.run.side_effect = [SimpleNamespace(returncode=0, stdout="plan\n"), OSError("unavailable")]
        setup.check_startup_tools()
        self.assertIn("launching normally", self.output_text())
        self.run.side_effect = subprocess.TimeoutExpired("bash", 60)
        setup.check_startup_tools()
        self.assertIn("launching normally", self.output_text())

    def test_eof_defaults_to_no(self):
        self.answer.side_effect = EOFError
        setup.check_startup_tools()
        self.assertEqual(self.run.call_count, 1)

    def test_unmanaged_or_missing_bundled_tools_are_not_downloaded(self):
        self.missing.return_value = ("brutepyweb", "custom")
        setup.check_startup_tools()
        self.answer.assert_not_called()
        self.run.assert_not_called()


class ExecutableDetectionTests(unittest.TestCase):
    def test_installed_nuclei_engine_banner_does_not_trigger_install_prompt(self):
        class FixtureNucleiAdapter(NucleiAdapter):
            def resolve_executable(self, request):
                return sys.executable

            def version_arguments(self):
                return ("-c", "import sys; print('[INF] Nuclei Engine Version: v3.11.1', file=sys.stderr)")

        module = load_default_catalog().get("08")
        self.assertEqual(module.adapter, "nuclei")
        with (
            patch.object(setup, "AdapterRegistry", return_value=AdapterRegistry((FixtureNucleiAdapter(),))),
            patch.object(setup, "load_default_catalog", return_value=SimpleNamespace(modules=(module,))),
            patch.object(setup, "add_local_tools_to_path"),
            patch("builtins.input") as prompt,
            patch("builtins.print") as output,
        ):
            setup.check_startup_tools()
        prompt.assert_not_called()
        output.assert_called_with("All NullBound tools are available.", flush=True)

    def test_startup_checks_each_adapter_without_scan_targets(self):
        ready = SimpleNamespace(resolve_executable=Mock(return_value="tool"), identify=AsyncMock(return_value="1.0"), version_required=True)
        wrong = SimpleNamespace(resolve_executable=Mock(return_value="other"), identify=AsyncMock(return_value=None), version_required=True)
        absent = SimpleNamespace(resolve_executable=Mock(side_effect=ExecutionError("missing")))
        modules = [SimpleNamespace(bin=name, adapter=name, default_profile=None) for name in ("ready", "wrong", "absent")]
        registry = SimpleNamespace(get=lambda key: {"ready": ready, "wrong": wrong, "absent": absent}[key])
        with patch.object(setup, "AdapterRegistry", return_value=registry), patch.object(setup, "load_default_catalog", return_value=SimpleNamespace(modules=modules)):
            self.assertEqual(asyncio.run(setup.missing_tools()), ("wrong", "absent"))
        self.assertEqual(ready.identify.call_args.args[0].context.selection.targets, ())

    def test_local_bin_is_appended_without_replacing_system_path(self):
        with TemporaryDirectory() as root:
            bin_path = Path(root) / ".nullbound-tools" / "bin"
            bin_path.mkdir(parents=True)
            with patch.object(setup, "PROJECT_ROOT", Path(root)), patch.dict(os.environ, {"PATH": "system-tools"}):
                setup.add_local_tools_to_path()
                setup.add_local_tools_to_path()
                self.assertEqual(os.environ["PATH"].split(os.pathsep), ["system-tools", str(bin_path)])

    def httpx_request(self):
        module = load_default_catalog().get("04")
        return RunRequest(module, module.default_profile, ExecutionContext(TargetSelection.direct(())))

    def test_kali_httpx_toolkit_is_recognized(self):
        with patch("nullbound_execution.adapters._which_outside_local_tools", return_value="/usr/bin/httpx-toolkit"):
            self.assertEqual(HttpxAdapter().resolve_executable(self.httpx_request()), "/usr/bin/httpx-toolkit")

    def test_valid_system_httpx_wins_but_python_httpx_does_not_shadow_local_binary(self):
        with TemporaryDirectory() as root:
            local = Path(root) / "bin" / ("httpx.exe" if os.name == "nt" else "httpx")
            local.parent.mkdir()
            local.touch()
            system = Path(root) / "system-httpx"
            system.touch()
            with patch("nullbound_execution.adapters.LOCAL_TOOLS_ROOT", Path(root)), patch("nullbound_execution.adapters._which_outside_local_tools", side_effect=lambda name: str(system) if name == "httpx" else None):
                for valid, expected in ((True, str(system)), (False, str(local))):
                    with patch.object(HttpxAdapter, "_is_httpx", return_value=valid):
                        self.assertEqual(HttpxAdapter().resolve_executable(self.httpx_request()), expected)


class LinuxInstallerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "project with spaces"
        scripts = self.root / "scripts"
        scripts.mkdir(parents=True)
        self.script = scripts / "setup-tools.sh"
        self.release = self.root / "os-release"
        self.release.write_text("ID=debian\n", encoding="utf-8")
        self.script.write_text(
            (setup.PROJECT_ROOT / "scripts" / "setup-tools.sh").read_text(encoding="utf-8").replace(
                "/etc/os-release", shlex.quote(self.release.as_posix()),
            ), encoding="utf-8", newline="\n",
        )
        self.bin = self.root / "fake-bin"
        self.bin.mkdir()
        self.log = self.root / "actions.log"
        self.env = {**os.environ, "TEST_LOG": self.log.as_posix(), "TEST_BIN": self.bin.as_posix(), "TEST_PACKAGES": "ffuf"}
        self.env["TEST_LOCAL_BIN"] = (self.root / ".nullbound-tools/bin").as_posix()
        self.bash = shutil.which("bash")
        if os.name == "nt":
            self.bash = str(Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git/bin/bash.exe")
        if not self.bash or not Path(self.bash).is_file():
            self.skipTest("Bash is unavailable")
        self.fixture("uname", "printf 'Linux\\n'\n")
        self.fixture("sudo", 'exec "$@"\n')
        for name in setup.INSTALLABLE_TOOLS | {"httpx-toolkit"}:
            self.fixture(name, f'[[ -x "$TEST_LOCAL_BIN/{name}" ]] && exec "$TEST_LOCAL_BIN/{name}" "$@"\nexit 1\n')
        self.fixture("sqlmap", '[[ -f "$TEST_LOCAL_BIN/../packages/sqlmap/sqlmap.py" ]] || exit 1\nprintf "1.0\\n"\n')
        self.fixture("apt-cache", '''
if [[ " $TEST_PACKAGES " == *" $2 "* ]]; then
    printf '  Candidate: 1.0\\n'
else
    printf '  Candidate: (none)\\n'
fi
''')
        self.fixture("apt-get", '''
printf 'apt %s\\n' "$*" >> "$TEST_LOG"
[[ ${TEST_FAIL_PACKAGE:-0} == 1 ]] && exit 1
name=${@: -1}
printf '#!/bin/sh\\necho "%s version 1.0"\\n' "$name" > "$TEST_BIN/$name"
chmod +x "$TEST_BIN/$name"
''')
        self.fixture("go", '''
printf 'go %s\\n' "$*" >> "$TEST_LOG"
name=${@: -1}; name=${name%@*}; name=${name##*/}
printf '#!/bin/sh\\necho "%s v2.0"\\n' "$name" > "$GOBIN/$name"
chmod +x "$GOBIN/$name"
''')
        self.fixture("dnf", '''
if [[ "$*" == *--cacheonly* ]]; then
    name=${@: -1}
    [[ " $TEST_PACKAGES " == *" $name "* ]] || exit 1
    printf '%s.x86_64 1.0 repo\\n' "$name"
else
    printf 'dnf %s\\n' "$*" >> "$TEST_LOG"
    exec "$TEST_BIN/apt-get" "$@"
fi
''')
        self.fixture("pacman", '''
if [[ $1 == -Si ]]; then
    name=${@: -1}
    [[ " $TEST_PACKAGES " == *" $name "* ]]
else
    printf 'pacman %s\\n' "$*" >> "$TEST_LOG"
    exec "$TEST_BIN/apt-get" "$@"
fi
''')
        self.fixture("git", '''
printf 'git %s\\n' "$*" >> "$TEST_LOG"
destination=${@: -1}
mkdir -p "$destination"
printf '# fixture\\n' > "$destination/sqlmap.py"
''')

    def fixture(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/bash\n" + body, encoding="utf-8", newline="\n")
        path.chmod(0o755)

    def invoke(self, *args):
        if os.name == "nt":
            command = [self.bash, "--noprofile", "--norc", "-c",
                       'export PATH="$(cygpath -u "$1"):$PATH"; shift; exec bash "$@"',
                       "test", str(self.bin), self.script.as_posix(), *args]
        else:
            self.env["PATH"] = str(self.bin) + os.pathsep + os.environ.get("PATH", "")
            command = [self.bash, str(self.script), *args]
        return subprocess.run(command, env=self.env, text=True, capture_output=True, timeout=20)

    def test_package_plan_is_read_only(self):
        result = self.invoke("--check", "ffuf", "gau")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("[PACKAGE] ffuf", result.stdout)
        self.assertIn("[SOURCE] gau", result.stdout)
        self.assertFalse(self.log.exists())
        self.assertFalse((self.root / ".nullbound-tools").exists())

    def test_nuclei_engine_banner_is_ready_without_installing(self):
        self.fixture("nuclei", '''
printf '[INF] Nuclei Engine Version: v3.11.1\\n' >&2
printf '[INF] Nuclei Config Directory: /home/user/.config/nuclei\\n' >&2
''')
        result = self.invoke("--check", "nuclei")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("[READY] nuclei", result.stdout)
        self.assertFalse(self.log.exists())

    def test_nuclei_templates_banner_is_not_accepted_as_engine(self):
        self.fixture("nuclei", "printf 'Public nuclei-templates version: v10.3.2\\n'\n")
        result = self.invoke("--check", "nuclei")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("[READY] nuclei", result.stdout)
        self.assertIn("[SOURCE] nuclei", result.stdout)

    def test_package_install_then_gau_upstream_fallback(self):
        result = self.invoke("--install", "ffuf", "gau")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        actions = self.log.read_text()
        self.assertIn("apt install -y -- ffuf", actions)
        self.assertIn("go install github.com/lc/gau/v2/cmd/gau@latest", actions)
        self.assertTrue((self.root / ".nullbound-tools/bin/gau").is_file())
        self.assertNotIn("upgrade", actions)

    def test_package_failure_does_not_stop_remaining_tools(self):
        self.env.update(TEST_PACKAGES="nmap", TEST_FAIL_PACKAGE="1")
        result = self.invoke("--install", "nmap", "gau")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("[READY] gau", result.stdout)

    def test_rhel_and_arch_use_their_own_package_managers(self):
        for distro, expected in (("rhel", "dnf install -y -- ffuf"), ("arch", "pacman -S --needed --noconfirm -- ffuf")):
            with self.subTest(distro=distro):
                self.release.write_text(f"ID={distro}\n", encoding="utf-8")
                self.fixture("ffuf", "exit 1\n")
                result = self.invoke("--install", "ffuf")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(expected, self.log.read_text())

    def test_sqlmap_git_fallback_does_not_overwrite_existing_checkout(self):
        self.env["TEST_PACKAGES"] = ""
        result = self.invoke("--install", "sqlmap")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git", self.log.read_text())
        script = self.root / ".nullbound-tools/packages/sqlmap/sqlmap.py"
        script.unlink()
        result = self.invoke("--install", "sqlmap")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.log.read_text().count("git clone"), 1)

    def test_no_package_or_source_candidate_only_warns(self):
        self.env["TEST_PACKAGES"] = ""
        result = self.invoke("--check", "nmap")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("install manually", result.stdout)
        self.assertFalse(self.log.exists())

    def test_unknown_tool_is_not_passed_to_a_package_manager(self):
        result = self.invoke("--install", "--malicious-option")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.log.exists())


if __name__ == "__main__":
    unittest.main()
