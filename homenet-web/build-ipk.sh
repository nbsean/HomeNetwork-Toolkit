#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build a standalone OpenWrt .ipk for homenet-web without the SDK.
#
# The staged payload below is the single source of truth and is asserted
# against the package Makefile by homenet-web/tests/test_homenet_web_pkg.py. The output is
# a gzip-compressed tar containing debian-binary, control.tar.gz and
# data.tar.gz, which is the layout opkg accepts on all supported releases.
#
# The SPA sources in www/ hold only the real /ubus transport (the test mock
# lives in homenet-web/tests/ and is never staged); the build refuses a
# payload that mentions a mock transport. v1.5.0: www/ *.js and *.css are
# stripped of comments and blank text at staging time (strip-www.awk, the
# same helper the SDK Makefile runs); the git sources stay readable.
#
# Usage: sh build-ipk.sh [OUTPUT_DIR]

set -eu

PKG_NAME=homenet-web
PKG_VERSION=4.1.0
PKG_RELEASE=1
PKG_ARCH=all

# "<mode> <destination path> <source path under the package dir>"; keep
# identical to the Makefile install rules.
MANIFEST="
0600 etc/config/homenet_web root/etc/config/homenet_web
0755 etc/init.d/homenet-web root/etc/init.d/homenet-web
0644 etc/hotplug.d/iface/90-homenet-web root/etc/hotplug.d/iface/90-homenet-web
0644 usr/share/rpcd/acl.d/homenet-web.json root/usr/share/rpcd/acl.d/homenet-web.json
0644 usr/share/doc/homenet-web/NOTICE.md assets/NOTICE.md
0644 usr/share/homenet/www/index.html www/index.html
0644 usr/share/homenet/www/app.css www/app.css
0644 usr/share/homenet/www/app.js www/app.js
0644 usr/share/homenet/www/page-overview.js www/page-overview.js
0644 usr/share/homenet/www/page-routes.js www/page-routes.js
0644 usr/share/homenet/www/page-inbound.js www/page-inbound.js
0644 usr/share/homenet/www/page-vps.js www/page-vps.js
0644 usr/share/homenet/www/page-maintenance.js www/page-maintenance.js
0644 usr/share/homenet/www/api.js www/api.js
0644 usr/share/homenet/www/qr.js www/qr.js
0644 usr/share/homenet/www/lang.js www/lang.js
0644 usr/share/homenet/www/lang-en.js www/lang-en.js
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

# Reproducible archives: GNU tar (--sort, --mtime, --numeric-owner), one
# timestamp for every entry (SOURCE_DATE_EPOCH, else the last commit time),
# uid/gid 0, fixed directory modes and gzip without name or time.
tar --version 2>/dev/null | grep -q GNU || die "GNU tar is required (--sort=name, --mtime, --numeric-owner)"
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
	SOURCE_DATE_EPOCH=$(git -C "$script_dir" log -1 --format=%ct 2>/dev/null) || SOURCE_DATE_EPOCH=
	if [ -z "$SOURCE_DATE_EPOCH" ]; then
		SOURCE_DATE_EPOCH=1767225600
		printf '[build-ipk] WARNING: no SOURCE_DATE_EPOCH and no git commit; using fixed %s\n' "$SOURCE_DATE_EPOCH" >&2
	fi
fi
case "$SOURCE_DATE_EPOCH" in
	''|*[!0-9]*) die "SOURCE_DATE_EPOCH must be a non-negative integer" ;;
esac
umask 022

# pack <output.tar.gz> <directory> <member>...
pack() {
	p_out=$1 p_dir=$2
	shift 2
	( cd "$p_dir" && LC_ALL=C tar --format=gnu --sort=name --mtime="@$SOURCE_DATE_EPOCH" \
		--owner=0 --group=0 --numeric-owner -cf "$p_out.tar" "$@" ) || return 1
	gzip -n -9 -c "$p_out.tar" > "$p_out" || return 1
	rm -f "$p_out.tar"
}

[ -f "$script_dir/Makefile" ] || die "package Makefile not found"

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/homenet-web-ipk.XXXXXX") || die "mktemp failed"
trap 'rm -rf "$work_dir"' EXIT HUP INT TERM

data_dir="$work_dir/data"
ctrl_dir="$work_dir/control"
mkdir -p "$data_dir" "$ctrl_dir" || die "cannot create staging directories"

printf '%s\n' "$MANIFEST" | while IFS=' ' read -r mode rel srcrel; do
	[ -n "$mode" ] || continue
	src="$script_dir/$srcrel"
	dst="$data_dir/$rel"
	[ -f "$src" ] || die "missing payload: $srcrel"
	mkdir -p "$(dirname -- "$dst")" || die "cannot create $rel"
	case "$srcrel" in
	www/*.js) awk -v mode=js -v rel="$srcrel" -f "$script_dir/strip-www.awk" "$src" > "$dst" || die "strip guard rejected $srcrel (git source left untouched)" ;;
	www/*.css) awk -v mode=css -v rel="$srcrel" -f "$script_dir/strip-www.awk" "$src" > "$dst" || die "strip guard rejected $srcrel (git source left untouched)" ;;
	*) cp "$src" "$dst" || die "cannot copy $rel" ;;
	esac
	chmod "$mode" "$dst" || die "cannot chmod $rel"
done

staged=$(cd "$data_dir" && find . -type f | sed 's#^\./##' | LC_ALL=C sort)
expected=$(printf '%s\n' "$MANIFEST" | awk 'NF { print $2 }' | LC_ALL=C sort)
[ "$staged" = "$expected" ] || die "staged payload differs from manifest"

# Release guard: the shipped SPA never carries the test mock transport.
if grep -l -i -E 'createMockTransport|mock=1|hn-mock' "$data_dir/usr/share/homenet/www/"* >/dev/null 2>&1; then
	die "mock transport found in the shipped www/ payload"
fi

# D2 (v1.5.0; 280 KiB since v2.0.0): the cap applies to the shipped (stripped) www/ bytes.
www_bytes=$(cat "$data_dir/usr/share/homenet/www/"* | wc -c | tr -d ' ')
[ "$www_bytes" -le 327680 ] || die "shipped www/ is $www_bytes B (cap 327680)"
printf '[build-ipk] shipped www/ %s B (cap 327680)\n' "$www_bytes"

# v2.4.0: Installed-Size is the uncompressed byte size of data.tar.gz, as OpenWrt's
# scripts/ipkg-build writes it (was the directory's disk usage in KiB, filesystem dependent)
pack "$work_dir/data.tar.gz" "$data_dir" ./etc ./usr || die "data.tar.gz failed"
installed_size=$(gzip -dc "$work_dir/data.tar.gz" | wc -c | tr -d ' ')

cat > "$ctrl_dir/control" <<EOF
Package: $PKG_NAME
Version: $PKG_VERSION-$PKG_RELEASE
Depends: uhttpd, uhttpd-mod-ubus, rpcd, homenet (>= 4.0.0)
Source: homenet-web
License: GPL-3.0-or-later
Section: net
Priority: optional
Maintainer: HomeNetwork Toolkit
Architecture: $PKG_ARCH
Installed-Size: $installed_size
Description: HomeNetwork Toolkit standalone web console (LAN only)
EOF

printf '/etc/config/homenet_web\n' > "$ctrl_dir/conffiles"

# postinst/prerm: keep identical to the Makefile defines.
cat > "$ctrl_dir/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/rpcd reload || exit $?
/etc/init.d/homenet-web enable || exit $?
if /etc/init.d/homenet-web status >/dev/null; then
	/etc/init.d/homenet-web restart
else
	/etc/init.d/homenet-web start
fi
EOF
chmod 0755 "$ctrl_dir/postinst"

cat > "$ctrl_dir/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
if /etc/init.d/homenet-web status >/dev/null; then
	/etc/init.d/homenet-web stop || exit $?
fi
/etc/init.d/homenet-web disable
EOF
chmod 0755 "$ctrl_dir/prerm"

printf '2.0\n' > "$work_dir/debian-binary"

pack "$work_dir/control.tar.gz" "$ctrl_dir" ./conffiles ./control ./postinst ./prerm || die "control.tar.gz failed"

mkdir -p "$out_dir" || die "cannot create output directory"
ipk="$out_dir/${PKG_NAME}_${PKG_VERSION}-${PKG_RELEASE}_${PKG_ARCH}.ipk"
pack "$work_dir/outer.tar.gz" "$work_dir" ./debian-binary ./control.tar.gz ./data.tar.gz || die "outer ipk failed"
mv -f "$work_dir/outer.tar.gz" "$ipk" || die "cannot write $ipk"

printf '[build-ipk] wrote %s\n' "$ipk"
if command -v sha256sum >/dev/null 2>&1; then
	sha256sum "$ipk"
fi
