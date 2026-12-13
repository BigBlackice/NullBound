# Third-party software

Brutepyweb is the only tool included in NullBound releases. Linux and Kali users
install external tools independently and make their executables available on
`PATH`. Windows users can use `scripts/setup-tools.ps1` to install missing tools.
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
