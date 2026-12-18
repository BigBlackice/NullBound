# NULL//BOUND

NullBound is a local workspace for running web security tools and organizing their output into assets, findings, and evidence.

## Quick start

Requires Python 3.11 or newer. Use the same setup commands on all platforms.

```bash
git clone https://github.com/BigBlackice/NullBound.git
cd NullBound
python3 -m pip install -r requirements.txt
python3 ./nullbound.py
```

The launcher automatically uses the project's `.venv` when present. Otherwise,
it uses your current Python environment. Install requirements into that
environment manually. Missing dependencies cause an error.

Open the URL printed in your terminal.

For a desktop window, install [pywebview](https://pywebview.flowrl.com/guide/installation.html) in the same environment and launch with `python3 ./nullbound.py --native`.

## Launch options

- `--host ADDRESS`: bind address; defaults to `127.0.0.1`. Use `0.0.0.0` to listen on all IPv4 interfaces.
- `--port PORT`: listening port; defaults to `8080` (valid range: 1–65535).
- `--native`: open a desktop window instead of browser mode; requires pywebview.
- `-h`, `--help`: show command-line help and exit.

Options can be combined:

```bash
python3 ./nullbound.py --host 0.0.0.0 --port 8081
```

Non-localhost access exposes an unauthenticated interface with filesystem access and tool execution. Use only on a trusted network.
Startup prints the listening address separately from the browser URL. With `--host 0.0.0.0`, the browser URL uses localhost; connect from another computer using the server's LAN IP instead.

## Tools

Brutepyweb is bundled. External tools are Subfinder, dnsx, Nmap, ProjectDiscovery httpx (`httpx-toolkit` on Kali), gau, ffuf, tlsx, Nuclei, and sqlmap. See [Third-party tools](THIRD_PARTY.md) for upstream sources.

At launch, NullBound checks tools and offers a terminal `[y/N]` install prompt. Linux setup tries apt/dnf/pacman packages first, then upstream Go/Git installs in `.nullbound-tools`; Windows uses `scripts/setup-tools.ps1`. Package installs may require sudo or administrator approval. Declining, installation failures, or non-interactive launches do not prevent startup. Existing tools on `PATH` take priority over local fallbacks.

If Mullvad blocks dnsx's public resolvers, run [dnsx-mullvad-dns.ps1](scripts/dnsx-mullvad-dns.ps1) on the host running Mullvad. Enable it before using dnsx in the VM, then restore afterward:

```powershell
.\scripts\dnsx-mullvad-dns.ps1 Enable
.\scripts\dnsx-mullvad-dns.ps1 Restore
```

The helper uses the [official Mullvad CLI](https://mullvad.net/en/help/how-use-mullvad-cli) and the eight [dnsx 1.3.1 default resolvers](https://github.com/projectdiscovery/dnsx/blob/v1.3.1/libs/dnsx/dnsx.go) from Cloudflare, Google, Quad9, and OpenDNS. It replaces the host's custom DNS list and overrides Mullvad content blockers while enabled. Restore selects Mullvad default DNS with ad blocking, as the original helper did. NullBound never runs it automatically.

## Using NullBound

- Choose a tool in **Launchpad**, enter a target, and review the command before running it. Follow the live output and find logs and artifacts in **Runs**.
- Open a project to save runs, scope, assets, findings, and evidence. Runs without a project are temporary.
- Use **Web Discovery** to populate project assets and **Web Enumeration** to inspect assets under a selected scope rule.
- Add exact targets, wildcards, or regex rules in **Scope**. Scope is advisory by default. Enable enforcement to block explicitly denied targets.
- Configure proxies, wordlist folders, and the color palette in **Settings**.

In **Assets**, use **Actions** or right-click a row to send targets to Nmap or FFUF, or mark them **Interesting** for follow-up. Nmap accepts network targets; URL assets use their hostname. FFUF accepts HTTP/S URL assets and asks you to review multiple URLs before creating one run per URL. Review the profile and arguments in Launchpad first.

The funnel button filters for **Enriched** (at least one relation, populated ports, and the other table values) and **Interesting** assets. Both filters work alongside search and scope. The table's header checkbox selects all matching assets across pages. Interesting labels are saved in the project; removing the label does not remove evidence.

Relations counts distinct directly linked assets. Related IPs, URLs, and hosts are kept in the inspector. IP details and Ports use recorded DNS links and successful probe/scan results, with ports shown as `443/tcp` or `53/udp`. Nmap ports populate the scanned IP and explicitly supplied hostname; they are not assigned to other domains sharing that IP.

Types show **Domain** for registered-domain names such as `example.com` or `example.co.uk`, and **Host** for subdomains such as `api.example.co.uk`. Assets and Evidence use the same naming, based on a bundled public-suffix snapshot with no runtime downloads.

Assets loads one database page at a time and fetches related identifiers when you open details. Network summaries are saved in the project database and rebuilt when their source data changes. The first load after an upgrade or import may take longer. Evidence reuses root summaries during searches and updates expanded branches without rebuilding the list.

Drag the left edge of the right-hand panel to resize it in any workspace. Single-tool launchers accept quoted **Additional arguments**, appended after generated options; targets, output files, and proxy routing remain managed by NullBound. Double-click the edge to reset its width.

Settings also controls concurrent runs, startup tab restoration and navigation counts. Partial tool artifacts are kept by default; disabling retention discards them from new failed or cancelled runs, but keeps logs and run metadata.

Projects are stored under `~/.nullbound/projects/` by default. To back up a project, close NullBound and copy the whole project directory. Credential findings can contain plaintext passwords in saved logs and evidence. Keep the app on localhost or a trusted network because it has no authentication.

Appearance offers Modern, Silverhand, Classic Cyberpunk, Retro Cyberpunk with CRT scanlines, and the light Stinky Bright theme.

## Retention and cleanup

Runs without a project last until you exit NullBound. Closing the browser tab keeps them; restarting the app does not restore them.

To save them, create a project before exiting. Finish or cancel active runs first, then choose **ADD TO PROJECT** to move all session runs into it, **DELETE PERMANENTLY** to discard them, or **CANCEL** to leave them as they are. Opening an existing project does not attach them.

Closing a project tab leaves its data on disk. Projects have no automatic cleanup. The partial-artifact retention setting described above never removes completed results, logs, or run metadata.

To delete a project, close NullBound, back up what you need, and delete the whole project folder. Deleting individual database files or artifacts can break evidence links. Crashes can leave `nullbound-runs-*` folders in your system's temporary directory; check for output you want to keep, then remove them after stopping all NullBound processes.

## License and roadmap

[MIT License](LICENSE) · [Roadmap](todo.md)
