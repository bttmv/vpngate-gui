#!/usr/bin/env bash
# بناء حزمة .deb  —  الاستخدام: bash packaging/build_deb.sh [VERSION]
set -euo pipefail
VERSION="${1:-1.0.0}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKG="$ROOT/build/vpngate-gui_${VERSION}_all"

rm -rf "$ROOT/build"
mkdir -p "$PKG/DEBIAN" "$PKG/usr/bin" "$PKG/usr/share/vpngate-gui" "$PKG/usr/share/applications"

install -m 644 "$ROOT/vpngate_gui.py" "$PKG/usr/share/vpngate-gui/vpngate_gui.py"

cat > "$PKG/usr/bin/vpngate-gui" << 'LAUNCH'
#!/bin/sh
exec python3 /usr/share/vpngate-gui/vpngate_gui.py "$@"
LAUNCH
chmod 755 "$PKG/usr/bin/vpngate-gui"

cat > "$PKG/usr/share/applications/vpngate-gui.desktop" << 'DESK'
[Desktop Entry]
Type=Application
Name=VPN Gate GUI
Name[ar]=كسر الحجب (VPN Gate)
Comment=Connect to free VPN Gate servers (TCP 443)
Exec=vpngate-gui
Icon=network-vpn
Terminal=false
Categories=Network;
DESK

cat > "$PKG/DEBIAN/control" << CTRL
Package: vpngate-gui
Version: ${VERSION}
Section: net
Priority: optional
Architecture: all
Depends: python3, python3-pyqt5, openvpn
Recommends: network-manager-openvpn, policykit-1 | pkexec
Maintainer: vpngate-gui <noreply@example.com>
Description: Graphical VPN Gate client
 Fetches the public VPN Gate server list and connects through
 NetworkManager or OpenVPN, preferring TCP 443 servers.
CTRL

dpkg-deb --build --root-owner-group "$PKG"
mv "$ROOT/build/vpngate-gui_${VERSION}_all.deb" "$ROOT/vpngate-gui_${VERSION}_all.deb"
echo "OK -> vpngate-gui_${VERSION}_all.deb"
