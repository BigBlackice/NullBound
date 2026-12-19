# NULL//BOUND

Local-first GUI for web security tools, assets, findings and evidence. Linux/Kali-first.

## Run

Python 3.11+; tested on 3.11.

```bash
git clone https://github.com/BigBlackice/NullBound.git
cd NullBound
python3 -m pip install -r requirements.txt
python3 ./nullbound.py
```

Open the printed URL (default `http://127.0.0.1:8080`). Venv optional: the launcher reuses `.venv` if present, otherwise current Python. Install requirements into that environment; the launcher doesn't create venvs or install dependencies.

Options: `--host ADDRESS`, `--port PORT`, `--native` (pywebview), `--help`. For LAN access, bind `0.0.0.0` and connect using the server's IP.

## Tools

Brutepyweb is bundled. External: Subfinder, dnsx, Nmap, ProjectDiscovery httpx (`httpx-toolkit` on Kali), gau, ffuf, tlsx, Nuclei and sqlmap. Startup offers optional installation; missing tools don't block the GUI.

Mullvad/dnsx: [host-side DNS helper](scripts/dnsx-mullvad-dns.ps1), including usage and restore behavior.

## Use

- **Launchpad:** targets, profile, Additional Arguments, command preview, Launch. **Runs/console:** output, cancellation and artifacts.
- **Projects:** optional for single tools; required for Discovery/Enumeration. Unattached runs expire on application exit; create a project to attach completed runs.
- **Scope:** exact targets, wildcards, regex and saved target sets. Advisory unless enforcement is enabled.
- **Discovery:** Subfinder -> dnsx -> httpx. **Enumeration:** HTTP/TLS, archive/deep or recursive directory discovery. Fixed stage order; editable profiles.
- **Assets:** sort (Interesting first), filter, select across pages and hand off compatible selections to Nmap/FFUF. Enriched requires relations and populated visible columns.
- **Evidence:** scope roots, observations, related assets and IP/port provenance. Links open Assets and scroll to the selected row.
- **Findings:** severity and lifecycle: candidate, validated, false positive, accepted risk.
- **Settings:** executables/profiles, proxy, wordlists, concurrency, retention and themes. Rails collapse; the right rail resizes by dragging.

Themes: Modern, Silverhand, Classic Cyberpunk, Retro Cyberpunk (CRT), Stinky Bright (light).

Offline suffix list: `example.co.uk` is Domain; `api.example.co.uk` is Host.

## Code

Stack: NiceGUI, SQLite/WAL, asyncio, requests/SOCKS, BeautifulSoup, tldextract.

| Location | Responsibility |
|---|---|
| `nullbound.py`, `app_config.py` | Startup, CLI options |
| `app_gui.py`, `styles.css` | GUI, layout, themes |
| `settings/`, `recon_modules/definitions.json` | Settings, tools, profiles |
| `nullbound_projects/`, `nullbound_scope/` | Projects, tabs, targets, scope |
| `nullbound_execution/` | Adapters, queues, processes, proxies, logs/manifests |
| `nullbound_modules/` | Discovery/enumeration chains, asset handoffs |
| `nullbound_evidence/` | Parsing, normalization, correlation, findings, migrations, caches |
| `app_tool_setup.py`, `scripts/` | Setup, DNS helper, benchmark |
| `tests/` | unittest regressions |

Ctrl+C stops queued/active runs and finishes artifact processing before exit.

## Storage

Defaults: `~/.nullbound/projects/`, `~/.nullbound/settings.json`, `~/.nullbound/workspace.json`.

```text
project/
  project.json, scope.json, project.db
  wordlists/web-content/, wordlists/passwords/
  runs/<run-id>/
    run.json, console.log, stdout.log, stderr.log, artifacts/
```

Manifests record commands, targets, versions, state and artifact hashes. Assets use SQL pages, cached summaries and lazy details. Closing tabs preserves data. Stop NullBound and copy the whole project folder to back up. One process per project.

No web authentication; use trusted networks. Logs/evidence may contain plaintext credentials. Proxy support varies by tool.

## Checks

```bash
python3 -m unittest discover -s tests -q
python3 scripts/benchmark_project_views.py --assets 20000
```

Tests run locally; no GitHub Actions.

[Roadmap](todo.md) | [Tool licenses](THIRD_PARTY.md) | [MIT](LICENSE)
