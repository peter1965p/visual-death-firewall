#!/bin/sh
# Installiert Programm und Root-Teil. Schaltet NICHTS scharf – das macht der Knopf im Programm.
#   sudo sh install.sh            sudo sh install.sh --entfernen
set -eu
[ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] || { echo "Bitte mit: sudo sh install.sh" >&2; exit 1; }
cd "$(dirname "$0")"
HEIM=$(getent passwd "$SUDO_USER" | cut -d: -f6)
ZIEL="$HEIM/Programme/visual-death-firewall"
LIB=/usr/local/lib/vd-firewall
if [ "${1:-}" = "--entfernen" ]; then
    [ -f "$LIB/helfer.py" ] && python3 -I "$LIB/helfer.py" aus
    rm -rf "$LIB" "$ZIEL" /etc/systemd/system/vd-firewall.service /usr/share/polkit-1/actions/eu.visualdeath.firewall.policy "$HEIM/.local/share/applications/visual-death-firewall.desktop"
    systemctl daemon-reload
    echo "Entfernt. Einstellungen bleiben in /etc/vd-firewall."; exit 0
fi
command -v nft >/dev/null || { echo "nftables fehlt: sudo pacman -S nftables" >&2; exit 1; }
python3 -c 'import PyQt6' 2>/dev/null || { echo "PyQt6 fehlt: sudo pacman -S python-pyqt6" >&2; exit 1; }
install -d -m 755 "$LIB"
install -m 755 vdfw/helfer.py "$LIB/helfer.py"
install -m 644 vdfw/regeln.py "$LIB/regeln.py"
install -m 644 vd-firewall.service /etc/systemd/system/vd-firewall.service
install -m 644 eu.visualdeath.firewall.policy /usr/share/polkit-1/actions/
systemctl daemon-reload
sudo -u "$SUDO_USER" sh -c 'mkdir -p "$1" "$2/.local/share/applications" && cp -r vdfw install.sh vd-firewall.service eu.visualdeath.firewall.policy README.md "$1/" &&
  printf "[Desktop Entry]\nType=Application\nName=Visual Death Firewall\nExec=env PYTHONPATH=%s /usr/bin/python3 -m vdfw\nIcon=security-high\nCategories=System;Security;\n" "$1" > "$2/.local/share/applications/visual-death-firewall.desktop"' _ "$ZIEL" "$HEIM"
echo "Installiert. Start über das Menü „Visual Death Firewall“. Scharf ist noch nichts."
