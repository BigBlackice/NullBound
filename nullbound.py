"""Set up NullBound's local Python environment and launch the app."""

from functools import partial
from importlib.metadata import PackageNotFoundError, distribution
from importlib.util import find_spec
import os
from pathlib import Path
import subprocess
import sys

from app_config import AppConfig


ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"
REQUIREMENTS = ROOT / "requirements.txt"


def requirements_ready() -> bool:
    """Check installed requirements locally, including explicitly requested extras."""
    try:
        from packaging.requirements import Requirement
    except ImportError:
        return False

    def installed(requirement: Requirement):
        package = distribution(requirement.name)
        if not requirement.specifier.contains(package.version, prereleases=True):
            raise PackageNotFoundError(requirement.name)
        return package

    try:
        for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
            spec = line.partition("#")[0].strip()
            if not spec:
                continue
            requirement = Requirement(spec)
            if requirement.marker and not requirement.marker.evaluate():
                continue
            package = installed(requirement)
            for entry in package.requires or ():
                dependency = Requirement(entry)
                if any(
                    dependency.marker is None or dependency.marker.evaluate({"extra": extra})
                    for extra in ("", *requirement.extras)
                ):
                    installed(dependency)
    except PackageNotFoundError:
        return False
    return True


def launch() -> None:
    if sys.version_info < (3, 11) or sys.version_info.major != 3:
        raise SystemExit("NullBound requires Python 3.11 or newer within Python 3.")
    config = AppConfig.from_args(sys.argv[1:])

    if Path(sys.prefix).resolve() != VENV.resolve():
        python = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        if Path(sys.executable).absolute() == python:
            raise SystemExit("The local .venv is invalid. Move it aside and launch again.")
        if not python.is_file():
            print("Creating NullBound's .venv...", flush=True)
            try:
                subprocess.run([sys.executable, "-m", "venv", str(VENV)], check=True)
            except subprocess.CalledProcessError:
                raise SystemExit(
                    "Could not create .venv. On Kali/Debian, install the matching "
                    "python3-venv package and try again."
                ) from None
        command = [str(python), str(Path(__file__).resolve()), *sys.argv[1:]]
        try:
            if os.name == "nt":
                raise SystemExit(subprocess.call(command))
            os.execv(command[0], command)
        except OSError as error:
            raise SystemExit(f"Could not run {python}. Move .venv aside and retry: {error}") from None

    if not requirements_ready():
        print("Installing NullBound's Python requirements...", flush=True)
        try:
            if find_spec("pip") is None:
                subprocess.run([sys.executable, "-m", "ensurepip"], check=True)
            subprocess.run(
                [sys.executable, "-m", "pip", "install", "-r", str(REQUIREMENTS)],
                check=True,
            )
        except subprocess.CalledProcessError:
            raise SystemExit(
                "Could not install NullBound's Python requirements. "
                "On Kali/Debian, make sure python3-venv is installed."
            ) from None
    run(config=config)


def run(argv: list[str] | None = None, *, config: AppConfig | None = None) -> None:
    """Validate startup configuration before exposing the NiceGUI application."""
    config = config or AppConfig.from_args(argv)
    from nicegui import app, ui

    from dashboard_ui import build_ui
    from nullbound_evidence import ProjectRunIngestor
    from nullbound_execution import ExecutionManager
    from operator_settings import OperatorSettingsStore
    from recon_modules import FAVICON_SVG

    if config.remote_access_warning:
        print(f"WARNING: {config.remote_access_warning}", file=sys.stderr)

    execution_manager = ExecutionManager(post_run_processor=ProjectRunIngestor())
    settings_store = OperatorSettingsStore()
    execution_manager.recover_incomplete()
    print("Jacking in...", flush=True)
    app.on_startup(lambda: print("NullBound ready!", flush=True))

    if config.native:
        app.native.settings["ALLOW_DOWNLOADS"] = True
        app.native.window_args["text_select"] = True

    ui.run(
        root=partial(
            build_ui,
            app_config=config,
            execution_manager=execution_manager,
            settings_store=settings_store,
        ),
        title="NULL//BOUND",
        favicon=FAVICON_SVG,
        dark=True,
        host=config.host,
        port=config.port,
        native=config.native,
        window_size=(1280, 800) if config.native else None,
        reload=False,
        show=False,
        show_welcome_message=False,
    )


if __name__ == "__main__":
    launch()
