#!/usr/bin/env bash
# tangent's Debian package, from a built tangent and a built sensor:
#
#   ./deb.sh /path/to/tangent [target/release/tangent-sensor]   # build/tangent_<version>_<arch>.deb
#
# It installs what `tangent up` otherwise has root put in place: the sensor
# where only root may write it, the two units systemd starts it by, and the
# unit of each user's own systemd that runs the watch. It enables nothing:
# `tangent up` has root open the sensor's socket for the one user who asks,
# and that user's systemd start the watch.
set -euo pipefail
cd "$(dirname "$0")"
TANGENT=${1:?the tangent binary to package}
SENSOR=${2:-target/release/tangent-sensor}
[ -x "$TANGENT" ] || { echo "$0: no tangent at $TANGENT" >&2; exit 1; }
[ -x "$SENSOR" ] || { echo "$0: no sensor at $SENSOR: cargo build --release" >&2; exit 1; }

# the version is tangent's, from the workspace
VERSION=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' ../../../Cargo.toml)
ARCH=$(dpkg --print-architecture)
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT

install -D -m 0755 "$TANGENT" "$ROOT/usr/bin/tangent"
install -D -m 0755 "$SENSOR" "$ROOT/usr/libexec/tangent/tangent-sensor"
install -D -m 0644 systemd/tangent-sensor@.socket "$ROOT/usr/lib/systemd/system/tangent-sensor@.socket"
install -D -m 0644 systemd/tangent-sensor@.service "$ROOT/usr/lib/systemd/system/tangent-sensor@.service"
install -D -m 0644 systemd/tangent.service "$ROOT/usr/lib/systemd/user/tangent.service"
install -D -m 0644 ../../../LICENSE "$ROOT/usr/share/doc/tangent/copyright"

mkdir -p "$ROOT/DEBIAN"
cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: tangent
Version: $VERSION
Architecture: $ARCH
Maintainer: Ethan Blackburn <noreply@github.com>
Section: admin
Priority: optional
Depends: libc6, libelf1t64 | libelf1, zlib1g, systemd
Homepage: https://github.com/EthanBlackburn/tangent
Description: Have an LLM watch this machine for break-ins
 Tangent reads what every program on this machine runs, opens and connects
 to, from a sensor in the kernel (eBPF), and has a model on the machine
 judge it: poisoned packages, trojanised editor extensions and hijacked AI
 agents. Nothing leaves the machine. Start it with: tangent up
CONTROL
# systemd learns of the units; nothing is started
cat > "$ROOT/DEBIAN/postinst" <<'POST'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
POST
# what `tangent up` had root open is closed with the package
cat > "$ROOT/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  systemctl stop 'tangent-sensor@*.socket' 'tangent-sensor@*.service' 2>/dev/null || true
  for link in /etc/systemd/system/sockets.target.wants/tangent-sensor@*.socket; do
    [ -L "$link" ] && systemctl disable "$(basename "$link")" 2>/dev/null || true
  done
fi
PRERM
cat > "$ROOT/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
POSTRM
chmod 0755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"

mkdir -p build
OUT="build/tangent_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$ROOT" "$OUT" >/dev/null
echo "$OUT"
