"""Optional terminal-only tool setup; missing scanners never block the UI."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

from nullbound_execution import AdapterRegistry, ExecutionError, RunRequest
from nullbound_scope import ExecutionContext, TargetSelection
from recon_modules import load_default_catalog


PROJECT_ROOT = Path(__file__).resolve().parent
INSTALLABLE_TOOLS = frozenset({
    "subfinder", "dnsx", "nmap", "httpx", "gau", "tlsx", "ffuf", "nuclei", "sqlmap",
})


def add_local_tools_to_path() -> None:
    """Child installers cannot update our environment; append local fallbacks here."""
    entries = os.environ.get("PATH", "").split(os.pathsep)
    for folder in ("bin", "nmap"):
        path = str(PROJECT_ROOT / ".nullbound-tools" / folder)
        if Path(path).is_dir() and path not in entries:
            entries.append(path)
    os.environ["PATH"] = os.pathsep.join(entries)


async def missing_tools() -> tuple[str, ...]:
    registry = AdapterRegistry()

    async def check(module) -> str | None:
        try:
            adapter = registry.get(module.adapter)
            request = RunRequest(module, module.default_profile, ExecutionContext(
                selection=TargetSelection.direct(()),
            ))
            executable = adapter.resolve_executable(request)
            version = await adapter.identify(request, executable)
            if adapter.version_required and not version:
                return module.bin
        except (ExecutionError, OSError):
            return module.bin
        return None

    results = await asyncio.gather(*(check(module) for module in load_default_catalog().modules))
    return tuple(dict.fromkeys(name for name in results if name is not None))


def check_startup_tools() -> None:
    """Offer setup only in a terminal, and keep all optional failures non-fatal."""
    try:
        _check_startup_tools()
    except (OSError, ValueError, ExecutionError, subprocess.SubprocessError) as error:
        print(f"WARNING: Tool check/setup failed: {error}. Launching normally.", flush=True)


def _check_startup_tools() -> None:
    add_local_tools_to_path()
    print("Checking NullBound tools...", flush=True)
    missing = asyncio.run(missing_tools())
    if not missing:
        print("All NullBound tools are available.", flush=True)
        return
    print(f"WARNING: Missing or incompatible tools: {', '.join(missing)}", flush=True)
    installable = tuple(name for name in missing if name in INSTALLABLE_TOOLS)
    unsupported = tuple(name for name in missing if name not in INSTALLABLE_TOOLS)
    if unsupported:
        print(f"No automatic installer for: {', '.join(unsupported)}. Install/configure manually.")
    if not installable:
        return
    if sys.stdin is None or not sys.stdin.isatty():
        print("Non-interactive startup: skipping installation; launching normally.", flush=True)
        return

    system = platform.system()
    if system == "Windows":
        shell = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
        if not shell:
            print("WARNING: PowerShell is unavailable; launching normally.")
            return
        command = [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                   str(PROJECT_ROOT / "scripts" / "setup-tools.ps1"),
                   "-OnlyTools", ",".join(installable)]
        print("Setup uses upstream downloads in .nullbound-tools; Nmap may ask for administrator approval.")
    elif system == "Linux":
        shell = shutil.which("bash")
        if not shell:
            print("WARNING: Bash is unavailable; launching normally.")
            return
        script = str(PROJECT_ROOT / "scripts" / "setup-tools.sh")
        print("Checking configured package repositories and upstream fallbacks...", flush=True)
        plan = subprocess.run(
            [shell, script, "--check", *installable], text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, check=False,
        )
        print(plan.stdout, end="" if plan.stdout.endswith("\n") else "\n", flush=True)
        if plan.returncode:
            print("WARNING: Could not prepare tool setup; launching normally.")
            return
        command = [shell, script, "--install", *installable]
        print("Package installs may use sudo. Git/Go fallbacks stay in .nullbound-tools.")
    else:
        print(f"WARNING: Automatic setup is not supported on {system}; launching normally.")
        return

    try:
        accepted = input("Install missing tools and required build dependencies? [y/N] ").strip().casefold()
    except (EOFError, KeyboardInterrupt):
        accepted = "n"
    if accepted not in {"y", "yes"}:
        print("Skipping installation; launching normally.", flush=True)
        return
    try:
        result = subprocess.run(command, cwd=PROJECT_ROOT, check=False)
    except KeyboardInterrupt:
        print("\nWARNING: Tool installation interrupted; launching normally.", flush=True)
        return
    if result.returncode:
        print("WARNING: Some tool installations failed; launching normally.", flush=True)
    add_local_tools_to_path()
    remaining = asyncio.run(missing_tools())
    if remaining:
        print(f"WARNING: Still unavailable: {', '.join(remaining)}. Launching normally.", flush=True)
    else:
        print("All NullBound tools are available.", flush=True)
