# Third-party software

Brutepyweb is the only tool included in NullBound releases. At startup, NullBound
checks external tools and offers an optional terminal install prompt. Linux setup
uses `scripts/setup-tools.sh`: configured apt/dnf/pacman packages first, then
upstream Go installs or a sqlmap Git checkout. Windows setup uses
`scripts/setup-tools.ps1`. Operators can instead manage all tools independently
on `PATH`. No installation occurs without explicit consent from the launcher;
the shell script also supports a read-only `--check` mode.
Keep locally installed tools, including the ignored `.nullbound-tools`
directory, out of NullBound release archives, containers, and VM images.

| Component | Upstream | NullBound treatment |
| --- | --- | --- |
| Subfinder | <https://github.com/projectdiscovery/subfinder> | Downloaded from upstream or built with Go |
| dnsx | <https://github.com/projectdiscovery/dnsx> | Downloaded from upstream or built with Go |
| httpx | <https://github.com/projectdiscovery/httpx> | Downloaded from upstream or built with Go |
| gau | <https://github.com/lc/gau> | Downloaded from upstream or built with Go |
| ffuf | <https://github.com/ffuf/ffuf> | Downloaded from upstream or built with Go |
| tlsx | <https://github.com/projectdiscovery/tlsx> | Downloaded from upstream or built with Go |
| Nuclei | <https://github.com/projectdiscovery/nuclei> | Downloaded from upstream or built with Go; templates have their own provenance |
| sqlmap | <https://github.com/sqlmapproject/sqlmap> | Cloned into the local tool directory |
| Nmap | <https://nmap.org/> | Installed from the operating system or official installer; never bundled |
| Npcap | <https://npcap.com/> | Optional Windows prerequisite installed separately under its own terms |

Python application dependencies are installed from `requirements.txt` into the
operator's environment and remain governed by their upstream licenses. SecLists
wordlists are discovered from an existing system installation or supplied by the
operator; NullBound does not copy SecLists into the repository.

Domain/host display names use [tldextract](https://github.com/john-kurkowski/tldextract)
(BSD-3-Clause) and its bundled Public Suffix List snapshot. Runtime suffix-list
downloads and disk caching are disabled.
