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
rel=${PKG_RELEASE:-1}
case $rel in *[!0-9]*) exit 2;; esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
d=$work/data
c=$work/control
mkdir -p "$d/usr/bin" "$d/etc/init.d" "$d/usr/libexec" "$d/usr/share/doc/homenet-access" "$c" "$out"
CGO_ENABLED=0 GOOS=linux GOARCH="$cpu" go build -gcflags=all=-l -trimpath -buildvcs=false -ldflags="-s -w" -o "$d/usr/bin/homenet-access" ./cmd/homenet-access
install -m 755 packaging/homenet-access/watch "$d/usr/libexec/homenet-access-watch"
install -m 755 packaging/homenet-access/init "$d/etc/init.d/homenet-access"
install -m 644 LICENSE THIRD_PARTY_NOTICES.md "$d/usr/share/doc/homenet-access/"
cat >"$c/control" <<EOF
Package: homenet-access
Version: $v-$rel
Architecture: $arch
Depends: wireguard-tools, ip-full
Section: net
Maintainer: HomeNetwork Toolkit
License: GPL-3.0-or-later
Description: Optional HomeNet dedicated interface control for OpenClash TUN
Installed-Size: $(du -sb "$d" | cut -f1)
EOF
cat >"$c/postinst" <<'EOF'
#!/bin/sh
[ -z "$IPKG_INSTROOT" ] || exit 0
if [ -s /etc/homenet/access.json ] || [ -s /etc/homenet/access.json.pending ]; then
    /etc/init.d/homenet-access enable || exit $?
    /etc/init.d/homenet-access restart || exit $?
fi
exit 0
EOF
cat >"$c/prerm" <<'EOF'
#!/bin/sh
[ -z "$IPKG_INSTROOT" ] || exit 0
[ "$1" = upgrade ] && exit 0
if /etc/init.d/homenet-access running >/dev/null 2>&1; then
    /etc/init.d/homenet-access stop || exit $?
fi
if { [ -f /etc/homenet/access.json ] || [ -s /etc/homenet/access.json.pending ]; } && ! /usr/bin/homenet-access purge; then
    /etc/init.d/homenet-access start
    exit 1
fi
/etc/init.d/homenet-access disable
exit 0
EOF
chmod 755 "$c/postinst" "$c/prerm"
pack() { tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "$@"; }
for part in control data; do pack "$work/$part.tar.gz" -C "$work/$part" .; done
echo 2.0 >"$work/debian-binary"
ipk="$out/homenet-access_${v}-${rel}_$arch.ipk"
pack "$ipk" -C "$work" ./debian-binary ./control.tar.gz ./data.tar.gz
sha256sum "$ipk"
