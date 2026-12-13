#!/usr/bin/env bash
# Explicit opt-in setup. Never upgrade the system or change package repositories.
set -u
set -o pipefail

if [[ $(uname -s) != Linux ]]; then
    printf 'WARNING: This installer supports Linux only.\n' >&2
    exit 1
fi

project_root=$(cd -- "${BASH_SOURCE[0]%/*}/.." && pwd -P) || exit 1
tools_root="$project_root/.nullbound-tools"
bin_path="$tools_root/bin"
export PATH="$PATH:$bin_path"
mode=${1:---check}
if [[ $# -gt 0 ]]; then shift; fi
if [[ $mode != --check && $mode != --install ]]; then
    printf 'Usage: bash scripts/setup-tools.sh [--check|--install] [tool ...]\n' >&2
    exit 2
fi
tools=("$@")
if [[ ${#tools[@]} -eq 0 ]]; then
    tools=(subfinder dnsx nmap httpx gau tlsx ffuf nuclei sqlmap)
fi

# Use the distribution's manager, not whichever unrelated manager is also present.
ID= ID_LIKE=
if [[ -r /etc/os-release ]]; then . /etc/os-release; fi
manager=
case " $ID $ID_LIKE " in
    *' debian '*|*' ubuntu '*|*' kali '*) manager=apt-get ;;
    *' fedora '*|*' rhel '*|*' centos '*) manager=dnf ;;
    *' arch '*|*' manjaro '*) manager=pacman ;;
esac
if [[ -n $manager ]] && ! command -v "$manager" >/dev/null 2>&1; then manager=; fi
if [[ -z $manager ]]; then
    for candidate in apt-get dnf pacman; do
        if command -v "$candidate" >/dev/null 2>&1; then manager=$candidate; break; fi
    done
fi

package_exists() {
    local package=$1 output
    case $manager in
        apt-get)
            output=$(apt-cache policy "$package" 2>/dev/null) || return 1
            [[ $output =~ Candidate:[[:space:]]+([^[:space:]]+) ]] || return 1
            [[ ${BASH_REMATCH[1]} != '(none)' ]]
            ;;
        dnf)
            output=$(dnf -q --cacheonly list --available "$package" 2>/dev/null) || return 1
            [[ $output == *"$package."* ]]
            ;;
        pacman) pacman -Si -- "$package" >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

install_package() {
    local package=$1
    local privilege=()
    if [[ $EUID -ne 0 ]]; then
        if ! command -v sudo >/dev/null 2>&1; then
            printf 'WARNING: sudo is unavailable; cannot install %s.\n' "$package" >&2
            return 1
        fi
        privilege=(sudo)
    fi
    case $manager in
        apt-get) "${privilege[@]}" apt-get install -y -- "$package" ;;
        dnf) "${privilege[@]}" dnf install -y -- "$package" ;;
        pacman) "${privilege[@]}" pacman -S --needed --noconfirm -- "$package" ;;
        *) return 1 ;;
    esac
}

tool_available() {
    local tool=$1 binary=$1 output
    local flags=(-version) pattern='version'
    case $tool in
        httpx)
            if command -v httpx-toolkit >/dev/null 2>&1; then binary=httpx-toolkit; fi
            pattern='current( httpx)? version'
            ;;
        gau) flags=(--version); pattern='gau|v[0-9]+\.' ;;
        ffuf) flags=(-V); pattern='ffuf' ;;
        nmap) flags=(--version); pattern='nmap version' ;;
        nuclei) flags=(-version -no-color); pattern='nuclei[[:space:]]+(engine[[:space:]]+)?version:?[[:space:]]+v?[0-9]' ;;
        sqlmap)
            flags=(--version); pattern='[0-9]+\.[0-9]+'
            if ! command -v sqlmap >/dev/null 2>&1; then
                [[ -f $tools_root/packages/sqlmap/sqlmap.py ]]
                return
            fi
            ;;
    esac
    command -v "$binary" >/dev/null 2>&1 || return 1
    if output=$(timeout 5 "$binary" "${flags[@]}" 2>&1); then
        if [[ ${output,,} =~ $pattern ]]; then return 0; fi
    fi
    if [[ $tool == httpx && -x $bin_path/httpx ]]; then
        output=$(timeout 5 "$bin_path/httpx" "${flags[@]}" 2>&1) || return 1
        [[ ${output,,} =~ $pattern ]]
        return
    fi
    return 1
}

ensure_build_tool() {
    local binary=$1 package=$2
    command -v "$binary" >/dev/null 2>&1 && return 0
    package_exists "$package" && install_package "$package" || return 1
    command -v "$binary" >/dev/null 2>&1
}

install_source() {
    local tool=$1 module=$2 go_package=golang
    if [[ $tool == sqlmap ]]; then
        ensure_build_tool git git || return 1
        # Do not overwrite or reset an existing checkout, even if it is incomplete.
        if [[ -e $tools_root/packages/sqlmap ]]; then
            printf 'WARNING: Existing sqlmap checkout left untouched; repair/update it manually.\n' >&2
            return 1
        fi
        mkdir -p -- "$tools_root/packages" || return 1
        git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git "$tools_root/packages/sqlmap"
        return
    fi
    case $manager in
        apt-get) go_package=golang-go ;;
        pacman) go_package=go ;;
    esac
    ensure_build_tool go "$go_package" || return 1
    mkdir -p -- "$bin_path" || return 1
    GOBIN="$bin_path" GOTOOLCHAIN=auto go install "$module@latest"
}

failed=0
actionable=0
missing=0
for tool in "${tools[@]}"; do
    package=$tool
    module=
    case $tool in
        subfinder) module=github.com/projectdiscovery/subfinder/v2/cmd/subfinder ;;
        dnsx) module=github.com/projectdiscovery/dnsx/cmd/dnsx ;;
        httpx) package=httpx-toolkit; module=github.com/projectdiscovery/httpx/cmd/httpx ;;
        gau) module=github.com/lc/gau/v2/cmd/gau ;;
        tlsx) module=github.com/projectdiscovery/tlsx/cmd/tlsx ;;
        ffuf) module=github.com/ffuf/ffuf/v2 ;;
        nuclei) module=github.com/projectdiscovery/nuclei/v3/cmd/nuclei ;;
        sqlmap|nmap) ;;
        *) printf 'WARNING: No installer for %s.\n' "$tool" >&2; failed=1; continue ;;
    esac

    if tool_available "$tool"; then
        printf '[READY] %s\n' "$tool"
        continue
    fi
    missing=1
    available=false
    if package_exists "$package"; then available=true; fi
    if [[ $available == true ]]; then
        actionable=1
        printf '[PACKAGE] %s: %s install %s\n' "$tool" "$manager" "$package"
    elif [[ -n $module || $tool == sqlmap ]]; then
        actionable=1
        printf '[SOURCE] %s: no package candidate in local metadata; GitHub %s (git/Go prerequisites as needed)\n' "$tool" "${module:-sqlmapproject/sqlmap}"
    else
        printf '[MISSING] %s: no package candidate or automatic source fallback; install manually.\n' "$tool"
    fi
    [[ $mode == --check ]] && continue

    if [[ $available == true ]]; then
        install_package "$package" || printf 'WARNING: Package installation failed for %s.\n' "$tool" >&2
    fi
    if ! tool_available "$tool" && [[ -n $module || $tool == sqlmap ]]; then
        install_source "$tool" "$module" || printf 'WARNING: Upstream installation failed for %s.\n' "$tool" >&2
    fi
    if tool_available "$tool"; then
        printf '[READY] %s\n' "$tool"
    else
        printf '[MISSING] %s; continuing with remaining tools.\n' "$tool" >&2
        failed=1
    fi
done
if [[ $mode == --check && $missing == 1 && $actionable == 0 ]]; then exit 1; fi
exit "$failed"
