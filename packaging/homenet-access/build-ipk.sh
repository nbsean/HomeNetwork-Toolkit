#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../.."
arch=${1:?OpenWrt architecture}
out=${2:?output directory}
case "$arch" in
  aarch64_cortex-a53|aarch64_cortex-a53_neon-vfpv4|aarch64_generic) cpu=arm64;;
  x86_64) cpu=amd64;;
  *) exit 2;;
esac
v=$(cat VERSION)
# Local builds must not impersonate the published interface of the same
# VERSION. scripts/release-build.sh explicitly selects revision 1.
rel=${PKG_RELEASE:-0}
case $rel in *[!0-9]*) exit 2;; esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
d=$work/data
c=$work/control
mkdir -p "$d/usr/bin" "$d/etc/init.d" "$d/usr/share/doc/homenet-access" "$c" "$out"
sed '/^# @paths$/r packaging/homenet-access/paths.sh' packaging/homenet-access/boot.init > "$work/boot.src"
sed '/^# shellcheck shell=sh$/d' "$work/boot.src" > "$d/etc/init.d/homenet-access"
chmod 755 "$d/etc/init.d/homenet-access"
cat >"$c/prerm" <<'EOF'
#!/bin/sh
if [ "$1" = upgrade ] || [ "$PKG_UPGRADE" = 1 ]; then exit 0; fi
if [ -e "$IPKG_INSTROOT/etc/homenet/ts-exit-boot" ] || [ -e "$IPKG_INSTROOT/etc/homenet/ts-exit-pending" ]; then
  echo 'Stop advertising the HomeNet Tailscale exit before removal.' >&2
  exit 1
fi
[ -n "$IPKG_INSTROOT" ] || /etc/init.d/homenet-access disable
EOF
chmod 755 "$c/prerm"
cat >"$c/postinst" <<'EOF'
#!/bin/sh
if [ -z "$IPKG_INSTROOT" ] && [ -f /etc/homenet/ts-exit-boot ]; then
  /etc/init.d/homenet-access enable || exit 1
  [ "$(/etc/init.d/homenet-access guard_state)" = armed ] || exit 1
  /etc/init.d/homenet-access start observe || exit 1
  /etc/init.d/homenet-access confirm_observer || exit 1
fi
exit 0
EOF
chmod 755 "$c/postinst"
CGO_ENABLED=0 GOOS=linux GOARCH="$cpu" go build -gcflags=all=-l -trimpath -buildvcs=false -ldflags="-s -w" -o "$d/usr/bin/homenet-access" ./cmd/homenet-access
install -m 644 LICENSE THIRD_PARTY_NOTICES.md "$d/usr/share/doc/homenet-access/"
cat >"$c/control" <<EOF
Package: homenet-access
Version: $v-$rel
Architecture: $arch
Depends: tailscale
Section: net
Maintainer: HomeNetwork Toolkit
License: GPL-3.0-or-later
Description: Optional Tailscale exit node controls for HomeNet
Installed-Size: $(du -sb "$d" | cut -f1)
EOF
pack() { tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "$@"; }
for part in control data; do pack "$work/$part.tar.gz" -C "$work/$part" .; done
echo 2.0 >"$work/debian-binary"
ipk="$out/homenet-access_${v}-${rel}_$arch.ipk"
pack "$ipk" -C "$work" ./debian-binary ./control.tar.gz ./data.tar.gz
sha256sum "$ipk"
