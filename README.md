# NULL//BOUND

NullBound is a local workspace for running web security tools and organizing their output into assets, findings, and evidence.

## Quick start

Requires Python 3.11 or newer. Use the same setup commands on all platforms.
On Kali, activate a Python virtual environment first.

```bash
git clone https://github.com/BigBlackice/NullBound.git
cd NullBound
python3 -m pip install -r requirements.txt
python3 ./nullbound.py
```

Use `python` in place of `python3` if that is your Python 3 command.
Install requirements in the same environment you use to launch NullBound.
The launcher uses that environment directly and exits with an error if
dependencies are missing.

Open the URL printed in your terminal.

For a desktop window, install [pywebview](https://pywebview.flowrl.com/guide/installation.html) in the same environment and launch with `python3 ./nullbound.py --native`.

## Tools

Brutepyweb is bundled. Install the external tools you need and make them available on `PATH`: Subfinder, dnsx, Nmap, httpx, gau, ffuf, tlsx, Nuclei, and sqlmap. See [Third-party tools](THIRD_PARTY.md) for upstream sources.

Windows users can install missing tools with PowerShell:

```powershell
.\scripts\setup-tools.ps1
```

## Using NullBound

- Choose a tool in **Launchpad**, enter a target, and review the command before running it. Follow the live output and find logs and artifacts in **Runs**.
- Open a project to save runs, scope, assets, findings, and evidence. Runs without a project are temporary.
- Use **Web Discovery** to populate project assets and **Web Enumeration** to inspect assets under a selected scope rule.
- Add exact targets, wildcards, or regex rules in **Scope**. Scope is advisory by default. Enable enforcement to block explicitly denied targets.
- Configure proxies, wordlist folders, and the color palette in **Settings**.

Projects are stored under `~/.nullbound/projects/` by default. To back up a project, close NullBound and copy the whole project directory. Credential findings can contain plaintext passwords in saved logs and evidence. Keep the app on localhost or a trusted network because it has no authentication.

## License and roadmap

[MIT License](LICENSE) · [Roadmap](todo.md)
