"""Launch the NullBound application."""

from functools import partial
from importlib import import_module
import os
from pathlib import Path
import subprocess
import sys

from app.app_config import AppConfig


def launch() -> None:
    environment = Path(__file__).resolve().parent / ".venv"
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if python.is_file() and Path(sys.prefix).resolve() != environment.resolve():
        if Path(sys.executable).absolute() == python:
            raise RuntimeError(f"The project virtual environment is invalid: {environment}")
        command = [str(python), str(Path(__file__).resolve()), *sys.argv[1:]]
        if os.name == "nt":
            with subprocess.Popen(command) as process:
                try:
                    returncode = process.wait()
                except KeyboardInterrupt:
                    # The console interrupt also reaches the child; let cleanup finish.
                    returncode = process.wait()
            raise SystemExit(returncode)
        os.execv(command[0], command)
    run()


def run(argv: list[str] | None = None) -> None:
    """Validate startup configuration before exposing the NiceGUI application."""
    if sys.version_info < (3, 11) or sys.version_info.major != 3:
        raise SystemExit("NullBound requires Python 3.11 or newer within Python 3.")
    config = AppConfig.from_args(argv)

    # The bundled tool uses these libraries in a separate process.
    for module in ("requests", "bs4", "socks"):
        import_module(module)

    from nicegui import app, ui

    from app.app_gui import build_ui
    from app.app_tool_setup import check_startup_tools
    from evidence import ProjectRunIngestor
    from execution import ExecutionManager
    from projects import ProjectStore, ProjectWorkspace
    from app.assets import FAVICON_SVG
    from settings.app_settings import OperatorSettingsStore

    if config.remote_access_warning:
        print(f"WARNING: {config.remote_access_warning}", file=sys.stderr)

    check_startup_tools()

    settings_store = OperatorSettingsStore()
    execution_manager = ExecutionManager(
        post_run_processor=ProjectRunIngestor(),
        max_concurrent=settings_store.settings.max_concurrent_runs,
        preserve_incomplete_artifacts=settings_store.settings.preserve_incomplete_artifacts,
    )
    app.on_shutdown(execution_manager.shutdown)
    execution_manager.recover_incomplete()
    project_workspace = ProjectWorkspace(
        ProjectStore(), restore_tabs=settings_store.settings.restore_project_tabs,
    )
    print("Jacking in...", flush=True)

    if config.native:
        app.native.settings["ALLOW_DOWNLOADS"] = True
        app.native.window_args["text_select"] = True
    else:
        host = config.host.strip("[]")
        if host == "0.0.0.0":
            host = "127.0.0.1"
        elif host == "::":
            host = "::1"
        if ":" in host:
            host = f"[{host}]"
        url = f"http://{host}:{config.port}"
        bind_host = config.host.strip("[]")
        if ":" in bind_host:
            bind_host = f"[{bind_host}]"
        app.on_startup(lambda: print(
            f"NullBound listening on {bind_host}:{config.port}\nBrowser URL: {url}",
            flush=True,
        ))

    ui.run(
        root=partial(
            build_ui,
            app_config=config,
            execution_manager=execution_manager,
            settings_store=settings_store,
            project_workspace=project_workspace,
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
    try:
        launch()
    except KeyboardInterrupt:
        print("\nKeyboard Interupt: Exiting...", flush=True)
