"""Exercise the restored PowerShell helper with a fake Mullvad CLI only."""

import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest


POWERSHELL = shutil.which("pwsh") or shutil.which("powershell")
SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "dnsx-mullvad-dns.ps1"
# dnsx v1.3.1 libs/dnsx/dnsx.go: DefaultResolvers (not the archived Amass pool).
DNSX_RESOLVERS = [
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
]
ENABLE = ["dns", "set", "custom", *DNSX_RESOLVERS]
RESTORE = ["dns", "set", "default", "--block-ads"]
GET = ["dns", "get"]


@unittest.skipUnless(POWERSHELL, "PowerShell is unavailable for the DNS helper regression")
class MullvadDnsTests(unittest.TestCase):
    def run_helper(self, action, command="success", failure="", missing_cli=False):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake = root / "fake-mullvad.ps1"
            fake.write_text(r'''
ConvertTo-Json -InputObject @($args) -Compress | Add-Content -LiteralPath $env:NULLBOUND_TEST_DNS_LOG
$global:LASTEXITCODE = 0
if ($args[0] -eq 'dns' -and $args[1] -eq 'set') {
    if (($args[2] -eq 'custom' -and $env:NULLBOUND_TEST_DNS_FAIL -eq 'enable') -or
        ($args[2] -eq 'default' -and $env:NULLBOUND_TEST_DNS_FAIL -eq 'restore')) {
        $global:LASTEXITCODE = 9
    }
}
''', encoding="utf-8")
            harness = root / "harness.ps1"
            harness.write_text(r'''
$ErrorActionPreference = 'Stop'
function Get-Command {
    param([string] $Name, [string] $ErrorAction)
    if ($Name -notin @('mullvad', 'mullvad.exe')) { throw 'Unexpected command lookup' }
    if ($env:NULLBOUND_TEST_DNS_MISSING -eq '1') { return }
    [pscustomobject]@{ Source = $env:NULLBOUND_TEST_DNS_FAKE }
}
# Windows PowerShell can reset ProgramFiles at startup. Never probe a real fallback.
function Test-Path {
    param([string] $LiteralPath, [string] $PathType)
    return $false
}
if ($env:NULLBOUND_TEST_DNS_ACTION -eq 'Run' -and $env:NULLBOUND_TEST_DNS_COMMAND -ne 'missing') {
    & $env:NULLBOUND_TEST_DNS_SCRIPT Run {
        '["COMMAND"]' | Add-Content -LiteralPath $env:NULLBOUND_TEST_DNS_LOG
        switch ($env:NULLBOUND_TEST_DNS_COMMAND) {
            'throw' { throw 'fixture command failed' }
            'nonzero' { $global:LASTEXITCODE = 7 }
        }
    }
} else {
    & $env:NULLBOUND_TEST_DNS_SCRIPT $env:NULLBOUND_TEST_DNS_ACTION
}
exit $LASTEXITCODE
''', encoding="utf-8")
            log = root / "calls.jsonl"
            environment = {
                **os.environ,
                "NULLBOUND_TEST_DNS_SCRIPT": str(SCRIPT), "NULLBOUND_TEST_DNS_FAKE": str(fake),
                "NULLBOUND_TEST_DNS_LOG": str(log), "NULLBOUND_TEST_DNS_FAIL": failure,
                "NULLBOUND_TEST_DNS_ACTION": action, "NULLBOUND_TEST_DNS_COMMAND": command,
                "NULLBOUND_TEST_DNS_MISSING": "1" if missing_cli else "0",
            }
            result = subprocess.run(
                [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(harness)],
                env=environment, capture_output=True, text=True, timeout=20,
            )
            calls = [json.loads(line) for line in log.read_text(encoding="utf-8-sig").splitlines()] if log.exists() else []
            return result, calls

    def test_enable_uses_only_the_verified_dnsx_resolvers(self):
        result, calls = self.run_helper("Enable")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [ENABLE, GET])

    def test_restore_keeps_the_original_default_and_ad_blocking_policy(self):
        result, calls = self.run_helper("Restore")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [RESTORE, GET])

    def test_run_restores_after_success_or_nonzero_command_exit(self):
        for command, exit_code in (("success", 0), ("nonzero", 7)):
            with self.subTest(command=command):
                result, calls = self.run_helper("Run", command)
                self.assertEqual(result.returncode, exit_code, result.stderr)
                self.assertEqual(calls, [ENABLE, GET, ["COMMAND"], RESTORE, GET])

    def test_run_restores_after_a_command_exception(self):
        result, calls = self.run_helper("Run", "throw")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("fixture command failed", result.stderr)
        self.assertEqual(calls, [ENABLE, GET, ["COMMAND"], RESTORE, GET])

    def test_failed_enable_does_not_run_the_command_and_still_restores(self):
        result, calls = self.run_helper("Run", failure="enable")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Mullvad CLI exited with code 9", result.stderr)
        self.assertEqual(calls, [ENABLE, RESTORE, GET])

    def test_restore_failure_is_reported_as_failure(self):
        result, calls = self.run_helper("Run", failure="restore")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Automatic Mullvad DNS restoration failed", result.stdout + result.stderr)
        self.assertEqual(calls, [ENABLE, GET, ["COMMAND"], RESTORE])

    def test_missing_command_does_not_change_dns(self):
        result, calls = self.run_helper("Run", "missing")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Run requires a script block", result.stderr)
        self.assertEqual(calls, [])

    def test_missing_cli_fails_before_invoking_anything(self):
        result, calls = self.run_helper("Enable", missing_cli=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Mullvad CLI was not found", result.stderr)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
