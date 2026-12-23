#!/usr/bin/env bash
# Installs or removes Black Box Testing Tool for the current user. Safe to run again.
set -euo pipefail

APP_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/black-box-testing-tool"
ENTRY="${XDG_DATA_HOME:-$HOME/.local/share}/applications/black-box-testing-tool.desktop"
LIBRARIES=(python3-venv libglib2.0-0 libfontconfig1 libwayland-cursor0 libegl1 libgl1 libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-keysyms1 libxcb-shape0 libdbus-1-3 fonts-dejavu-core)

ask() {
    [[ "${ASSUME_YES:-}" == 1 ]] && return 0
    read -r -p "$1 [y/N] " reply
    [[ "$reply" == [yY]* ]]
}

uninstall() {
    ask "Remove Black Box Testing Tool's Python environment and menu entry?" || exit 0
    rm -rf -- "$DATA_DIR/venv"
    rm -f -- "$ENTRY"
    echo "Removed. System packages were left installed."
    # Never covered by --yes: deleting scan results cannot be undone.
    if [[ -e "$DATA_DIR/scans.sqlite3" ]]; then
        ASSUME_YES=0 ask "Also delete all saved scans in $DATA_DIR? This cannot be undone." \
            && rm -rf -- "$DATA_DIR" || echo "Saved scans kept in $DATA_DIR."
    fi
}

ACTION=install
for argument in "$@"; do
    case "$argument" in
        --yes) ASSUME_YES=1 ;;
        --uninstall) ACTION=uninstall ;;
        *) echo "Usage: ./install.sh [--yes] [--uninstall]"; exit 2 ;;
    esac
done
[[ "$ACTION" == uninstall ]] && { uninstall; exit 0; }

command -v apt-get >/dev/null || { echo "This installer needs Kali Linux, or another system with apt."; exit 1; }
SUDO=sudo; [[ $EUID -eq 0 ]] && SUDO=""

echo "This will:"
echo "  1. install with apt: ${LIBRARIES[*]}"
echo "     and Chromium, which takes the screenshots, unless you have it or Google Chrome"
echo "  2. create a Python environment in $DATA_DIR/venv"
echo "  3. add Black Box Testing Tool to your applications menu"
ask "Continue?" || exit 0

$SUDO apt-get update
$SUDO apt-get install -y "${LIBRARIES[@]}"
# Ubuntu names the package differently. The app works without a browser, so failing here must not stop the install.
if ! command -v chromium >/dev/null && ! command -v google-chrome >/dev/null; then
    $SUDO apt-get install -y chromium || $SUDO apt-get install -y chromium-browser \
        || echo "Chromium could not be installed, so scans will have no screenshots."
fi

mkdir -p -m 700 "$DATA_DIR"
python3 -m venv "$DATA_DIR/venv"
"$DATA_DIR/venv/bin/pip" install --quiet --upgrade -r "$APP_DIR/requirements.txt"

mkdir -p "$(dirname "$ENTRY")"
cat > "$ENTRY" <<ENTRY_END
[Desktop Entry]
Type=Application
Name=Black Box Testing Tool
Comment=Black-box web testing
Exec="$APP_DIR/run.sh"
Icon=security-high
Terminal=false
Categories=Security;Network;
ENTRY_END

echo
echo "Done. Start it with ./run.sh or from the applications menu."
