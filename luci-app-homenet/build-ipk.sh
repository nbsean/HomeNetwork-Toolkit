#!/bin/sh
# Build a standalone OpenWrt .ipk for luci-app-homenet without the SDK.
#
# The staged payload below is the single source of truth and is asserted
# against the package Makefile by tests/test_luci_app_homenet.py. The output is
# a gzip-compressed tar containing debian-binary, control.tar.gz and
# data.tar.gz, which is the layout opkg accepts on all supported releases.
#
# Usage: sh build-ipk.sh [OUTPUT_DIR]

set -eu

PKG_NAME=luci-app-homenet
PKG_VERSION=1.0.0
PKG_RELEASE=13
PKG_ARCH=all

# "<mode> <destination path> [<symlink target>]"; www/ paths come from htdocs/,
# the rest from root/. `symlink` entries install a link to the Go backend. Keep
# identical to the Makefile install rules.
MANIFEST="
symlink usr/libexec/rpcd/homenet /usr/bin/homenet
0644 usr/share/rpcd/acl.d/luci-app-homenet.json
0644 usr/share/luci/menu.d/luci-app-homenet.json
0644 www/luci-static/resources/view/homenet/overview.js
0644 www/luci-static/resources/view/homenet/audit.js
0644 www/luci-static/resources/view/homenet/console.js
0644 www/luci-static/resources/homenet/hn-core.js
0644 www/luci-static/resources/homenet/hn-qr.js
0644 www/luci-static/resources/homenet/hn-common.js
0644 www/luci-static/resources/homenet/hn-app.js
0644 www/luci-static/resources/homenet/hn.css
0644 www/luci-static/resources/homenet/hn-orchestrate.js
0644 www/luci-static/resources/homenet/hn-inbound.js
0644 www/luci-static/resources/homenet/hn-nezha.js
0644 usr/lib/lua/luci/controller/homenet.lua
0644 usr/lib/lua/luci/view/homenet/overview.htm
0644 usr/lib/lua/luci/view/homenet/audit.htm
0644 usr/lib/lua/luci/view/homenet/console.htm
"

die() {
	printf '[build-ipk] ERROR: %s\n' "$1" >&2
	exit 1
}

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || die "cannot resolve package directory"

out_dir=${1:-"$script_dir/dist"}
case "$out_dir" in
	/*) ;;
	*) out_dir="$script_dir/$out_dir" ;;
esac

command -v tar >/dev/null 2>&1 || die "tar is required"
command -v gzip >/dev/null 2>&1 || die "gzip is required"

[ -f "$script_dir/Makefile" ] || die "package Makefile not found"

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/homenet-ipk.XXXXXX") || die "mktemp failed"
trap 'rm -rf "$work_dir"' EXIT HUP INT TERM

data_dir="$work_dir/data"
ctrl_dir="$work_dir/control"
mkdir -p "$data_dir" "$ctrl_dir" || die "cannot create staging directories"

printf '%s\n' "$MANIFEST" | while IFS=' ' read -r mode rel target; do
	[ -n "$mode" ] || continue
	dst="$data_dir/$rel"
	if [ "$mode" = "symlink" ]; then
		mkdir -p "$(dirname -- "$dst")" || die "cannot create $rel"
		ln -s "$target" "$dst" || die "cannot symlink $rel"
		continue
	fi
	case "$rel" in
		www/*) src="$script_dir/htdocs/${rel#www/}" ;;
		*) src="$script_dir/root/$rel" ;;
	esac
	[ -f "$src" ] || die "missing payload: $rel"
	mkdir -p "$(dirname -- "$dst")" || die "cannot create $rel"
	cp "$src" "$dst" || die "cannot copy $rel"
	chmod "$mode" "$dst" || die "cannot chmod $rel"
done

staged=$(cd "$data_dir" && find . \( -type f -o -type l \) | sed 's#^\./##' | LC_ALL=C sort)
expected=$(printf '%s\n' "$MANIFEST" | awk 'NF { print $2 }' | LC_ALL=C sort)
[ "$staged" = "$expected" ] || die "staged payload differs from manifest"

installed_size=$(du -sk "$data_dir" | awk '{ print $1 }')

cat > "$ctrl_dir/control" <<EOF
Package: $PKG_NAME
Version: $PKG_VERSION-$PKG_RELEASE
Depends: luci-base, rpcd, homenet
Source: luci-app-homenet
License: GPL-3.0-or-later
Section: luci
Priority: optional
Maintainer: HomeNetwork Toolkit
Architecture: $PKG_ARCH
Installed-Size: $installed_size
Description: LuCI views and console for HomeNetwork Toolkit
EOF

# postinst/postrm: keep identical to the Makefile defines (see the comment
# there); both clear the LuCI 1 index/module caches outside IPKG_INSTROOT.
cat > "$ctrl_dir/postinst" <<'EOF'
#!/bin/sh
if [ -z "${IPKG_INSTROOT}" ]; then
	rm -f /tmp/luci-indexcache*
	rm -rf /tmp/luci-modulecache/*
fi
[ -n "${IPKG_INSTROOT}" ] || /etc/init.d/rpcd reload
exit 0
EOF
chmod 0755 "$ctrl_dir/postinst"

cat > "$ctrl_dir/postrm" <<'EOF'
#!/bin/sh
if [ -z "${IPKG_INSTROOT}" ]; then
	rm -f /tmp/luci-indexcache*
	rm -rf /tmp/luci-modulecache/*
fi
exit 0
EOF
chmod 0755 "$ctrl_dir/postrm"

printf '2.0\n' > "$work_dir/debian-binary"

( cd "$ctrl_dir" && tar -czf "$work_dir/control.tar.gz" ./control ./postinst ./postrm ) || die "control.tar.gz failed"
( cd "$data_dir" && tar -czf "$work_dir/data.tar.gz" ./usr ./www ) || die "data.tar.gz failed"

mkdir -p "$out_dir" || die "cannot create output directory"
ipk="$out_dir/${PKG_NAME}_${PKG_VERSION}-${PKG_RELEASE}_${PKG_ARCH}.ipk"
( cd "$work_dir" && tar -czf "$ipk" ./debian-binary ./control.tar.gz ./data.tar.gz ) || die "outer ipk failed"

printf '[build-ipk] wrote %s\n' "$ipk"
if command -v sha256sum >/dev/null 2>&1; then
	sha256sum "$ipk"
fi
