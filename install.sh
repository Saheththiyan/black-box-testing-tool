#!/usr/bin/env bash
# Installs, updates or removes KTScan for the current user. Safe to run again.
# Works from a copy of the repository, or on its own: curl -fsSL <address of this file> | bash
set -euo pipefail

SOURCE_URL="https://github.com/Saheththiyan/ktscan/archive/refs/heads/main.tar.gz"
SHARE="${XDG_DATA_HOME:-$HOME/.local/share}"
CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}"
DATA_DIR="$SHARE/ktscan"
ENTRY="$SHARE/applications/ktscan.desktop"
COMMAND=/usr/local/bin/ktscan
OLD=black-box-testing-tool  # the name before KTScan
LIBRARIES=(python3-venv libglib2.0-0 libfontconfig1 libwayland-cursor0 libegl1 libgl1 libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-keysyms1 libxcb-shape0 libdbus-1-3 fonts-dejavu-core xvfb)
# Optional, for the Tools page. KTScan does not run dirb, but its small package has the wordlist that ffuf uses.
TOOLS=(nmap rustscan wafw00f sslscan nuclei wpscan ffuf dirb wordlists)
SUDO=sudo; [[ $EUID -eq 0 ]] && SUDO=""

ask() {
    [[ "${ASSUME_YES:-}" == 1 ]] && return 0
    local reply=""
    # From the terminal, because standard input is this script when it is piped into bash.
    read -r -p "$1 [y/N] " reply </dev/tty || return 1
    [[ "$reply" == [yY]* ]]
}

uninstall() {
    ask "Remove KTScan's program files, command and menu entry?" || exit 0
    rm -rf -- "$DATA_DIR/venv" "$DATA_DIR/app" "$DATA_DIR/nuclei" "$DATA_DIR/wpscan"
    rm -f -- "$ENTRY"
    [[ -L "$COMMAND" ]] && $SUDO rm -f -- "$COMMAND"
    echo "Removed. System packages were left installed."
    # Never covered by --yes: deleting scan results cannot be undone.
    if [[ -e "$DATA_DIR/scans.sqlite3" ]]; then
        ASSUME_YES=0 ask "Also delete all saved scans in $DATA_DIR? This cannot be undone." \
            && rm -rf -- "$DATA_DIR" || echo "Saved scans kept in $DATA_DIR."
    fi
}

carry_over() {
    if [[ -d "$SHARE/$OLD" && ! -e "$DATA_DIR" ]]; then
        if pgrep -u "$EUID" -f -- "-m blackbox" >/dev/null; then
            echo "Close Black Box Testing Tool first, then run this again."
            exit 1
        fi
        mv -- "$SHARE/$OLD" "$DATA_DIR"
        rm -rf -- "$DATA_DIR/venv"  # it only works in the folder it was made in
        echo "Your saved scans moved to $DATA_DIR."
    fi
    if [[ -f "$CONFIG/$OLD/$OLD.conf" && ! -e "$CONFIG/ktscan" ]]; then
        mv -- "$CONFIG/$OLD" "$CONFIG/ktscan"
        mv -- "$CONFIG/ktscan/$OLD.conf" "$CONFIG/ktscan/ktscan.conf"
    fi
    rm -f -- "$SHARE/applications/$OLD.desktop"
}

download() {
    rm -rf -- "$APP_DIR.new"
    mkdir -p "$APP_DIR.new"
    curl -fsSL "$SOURCE_URL" | tar -xz --strip-components=1 -C "$APP_DIR.new"
    rm -rf -- "$APP_DIR"
    mv -- "$APP_DIR.new" "$APP_DIR"
}

install_tools() {
    local tool
    for tool in "${TOOLS[@]}"; do
        $SUDO apt-get install -y "$tool" \
            || echo "NOTE: $tool could not be installed here. KTScan works without it, and its Tools page says so."
    done
    if command -v nuclei >/dev/null; then
        echo "Downloading the templates of nuclei from its GitHub…"
        mkdir -p -m 700 "$DATA_DIR/nuclei"
        # In a home of its own, so that your settings and templates for nuclei are neither used nor changed.
        env -u XDG_CONFIG_HOME -u XDG_CACHE_HOME -u XDG_DATA_HOME HOME="$DATA_DIR/nuclei" \
            nuclei -update-templates -no-color </dev/null \
            || echo "NOTE: the templates could not be downloaded. Press Download templates on the Tools page later."
    fi
    echo "For more wordlists you can install SecLists, which takes about 1.9 GB: sudo apt install seclists"
}

main() {
    local action=install argument here="" with_tools=0
    for argument in "$@"; do
        case "$argument" in
            --yes) ASSUME_YES=1 ;;
            --tools) with_tools=1 ;;
            --uninstall) action=uninstall ;;
            *) echo "Usage: install.sh [--yes] [--tools] [--uninstall]"; exit 2 ;;
        esac
    done
    [[ "$action" == uninstall ]] && { uninstall; exit 0; }

    command -v apt-get >/dev/null || { echo "This installer needs Kali Linux, or another system with apt."; exit 1; }
    if [[ -e "$COMMAND" && "$(readlink "$COMMAND")" != */run.sh ]]; then
        echo "$COMMAND already exists and is not from this installer. Remove or rename it first."
        exit 1
    fi
    [[ -n "${BASH_SOURCE[0]:-}" ]] && here="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
    APP_DIR="$DATA_DIR/app"
    [[ -n "$here" && -f "$here/ktscan/__main__.py" ]] && APP_DIR="$here"

    echo "This will:"
    echo "  1. install with apt: ${LIBRARIES[*]}"
    echo "     and Chromium, which takes the screenshots, unless you have it or Google Chrome"
    echo "  2. put KTScan and its Python environment in $DATA_DIR"
    echo "  3. add the ktscan command and an applications menu entry"
    ask "Continue?" || exit 0
    # --yes answers only the question above.
    if [[ $with_tools == 0 && "${ASSUME_YES:-}" != 1 ]] \
        && ask "Also install the optional extra tools, about 500 MB (${TOOLS[*]})?"; then
        with_tools=1
    fi

    $SUDO apt-get update
    $SUDO apt-get install -y "${LIBRARIES[@]}"
    # Ubuntu names the package differently. The app works without a browser, so failing here must not stop the install.
    if ! command -v chromium >/dev/null && ! command -v google-chrome >/dev/null; then
        $SUDO apt-get install -y chromium || $SUDO apt-get install -y chromium-browser \
            || echo "Chromium could not be installed, so scans will have no screenshots."
    fi

    carry_over
    mkdir -p -m 700 "$DATA_DIR"
    # A copy that this script downloaded earlier is updated only when the script itself is downloaded again.
    [[ -z "$here" || "$APP_DIR" != "$here" ]] && download
    python3 -m venv "$DATA_DIR/venv"
    "$DATA_DIR/venv/bin/pip" install --quiet --upgrade -r "$APP_DIR/requirements.txt"
    $SUDO ln -sfn -- "$APP_DIR/run.sh" "$COMMAND"

    mkdir -p "$(dirname "$ENTRY")"
    cat > "$ENTRY" <<ENTRY_END
[Desktop Entry]
Type=Application
Name=KTScan
Comment=Black-box web testing
Exec="$APP_DIR/run.sh"
Icon=security-high
Terminal=false
Categories=Security;Network;
ENTRY_END
    [[ $with_tools == 1 ]] && install_tools

    echo
    echo "Done. Type ktscan in a terminal, or start KTScan from the applications menu."
}

# Bash reads all of the script before this line runs, so a download that breaks off does nothing.
main "$@"
exit
