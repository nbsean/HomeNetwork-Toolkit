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
PKG_RELEASE=14
PKG_ARCH=all

# "<mode> <destination path> [<symlink target>]"; www/ paths come from htdocs/,
# the rest from root/. `symlink` entries install a link to the Go backend. Keep
# identical to the Makefile install rules. The www/ *.js and *.css payload is
# conservatively stripped at build time (see STRIP_AWK); git sources stay as is.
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

# Build-time conservative strip of the staged www/ *.js and *.css (POSIX awk,
# no other dependency; the htdocs/ sources in git are never rewritten).
#   js : drop whole-line // comments, leading/trailing blanks and empty lines;
#        every other line keeps its own line break (no ASI change), inline
#        // and /* */ comments are kept.
#   css: drop /* */ comments that occupy whole lines, except the attribution
#        block that opens on line 1 (kept verbatim); drop leading/trailing
#        blanks and empty lines; no token rewriting, no rule merging.
# Guards fail the build (never skip) on input the line rules could corrupt:
# a backtick (template literal) outside a // comment line, a trailing
# backslash (line continuation), a carriage return, a /* or */ that does not
# open/close a comment occupying whole lines (comment/string interleaving),
# a nested /* or an unterminated comment.
STRIP_AWK='
function fail(msg) {
	printf "[build-ipk] ERROR: strip guard (%s) %s:%d: %s\n", mode, rel, FNR, msg | "cat 1>&2"
	bad = 1
	exit 2
}
function opener(s,    rest, c) {
	rest = substr(s, 3)
	if (index(rest, "/*")) fail("nested /*")
	c = index(rest, "*/")
	if (c == 0) return 1
	if (c != length(rest) - 1) fail("*/ not at end of line (comment shares a line with code)")
	return 0
}
{
	line = $0
	if (index(line, "\r")) fail("carriage return")
	t = line
	sub(/^[ \t]+/, "", t)
	sub(/[ \t]+$/, "", t)
	if (inblk) {
		if (index(t, "/*")) fail("nested /*")
		c = index(t, "*/")
		if (c) {
			if (c != length(t) - 1) fail("*/ not at end of line (comment shares a line with code)")
			inblk = 0
		}
		if (hdr) print line
		else if (mode == "js" && t != "") print t
		if (!inblk) hdr = 0
		next
	}
	if (mode == "js") {
		if (substr(t, 1, 2) == "//") next
		if (index(t, "`")) fail("backtick outside a // comment line (template literal)")
	}
	if (t ~ /\\$/) fail("trailing backslash (line continuation)")
	if (substr(t, 1, 2) == "/*") {
		inblk = opener(t)
		if (mode == "css") {
			if (FNR == 1) {
				print line
				if (inblk) hdr = 1
			}
			next
		}
		print t
		next
	}
	if (index(t, "/*") || index(t, "*/")) fail("/* or */ inside a code line (may interleave with a string)")
	if (t != "") print t
}
END {
	if (bad) exit 2
	if (inblk) fail("unterminated /* comment")
}
'

# strip_payload <mode> <rel> <src> <dst>
strip_payload() {
	awk -v mode="$1" -v rel="$2" "$STRIP_AWK" "$3" > "$4" || die "strip guard rejected $2 (git source left untouched)"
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
	case "$rel" in
		www/*.js) strip_payload js "$rel" "$src" "$dst" ;;
		www/*.css) strip_payload css "$rel" "$src" "$dst" ;;
		*) cp "$src" "$dst" || die "cannot copy $rel" ;;
	esac
	chmod "$mode" "$dst" || die "cannot chmod $rel"
done

staged=$(cd "$data_dir" && find . \( -type f -o -type l \) | sed 's#^\./##' | LC_ALL=C sort)
expected=$(printf '%s\n' "$MANIFEST" | awk 'NF { print $2 }' | LC_ALL=C sort)
[ "$staged" = "$expected" ] || die "staged payload differs from manifest"
# The nezha-dash attribution must survive the strip in the first two lines.
css_head=$(head -n 2 "$data_dir/www/luci-static/resources/homenet/hn.css")
case "$css_head" in
	*nezha-dash*) ;;
	*) die "hn.css lost the nezha-dash attribution in lines 1-2" ;;
esac
case "$css_head" in
	*@hamster1963*) ;;
	*) die "hn.css lost the @hamster1963 attribution in lines 1-2" ;;
esac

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

pack "$work_dir/control.tar.gz" "$ctrl_dir" ./control ./postinst ./postrm || die "control.tar.gz failed"
pack "$work_dir/data.tar.gz" "$data_dir" ./usr ./www || die "data.tar.gz failed"

mkdir -p "$out_dir" || die "cannot create output directory"
ipk="$out_dir/${PKG_NAME}_${PKG_VERSION}-${PKG_RELEASE}_${PKG_ARCH}.ipk"
pack "$work_dir/outer.tar.gz" "$work_dir" ./debian-binary ./control.tar.gz ./data.tar.gz || die "outer ipk failed"
mv -f "$work_dir/outer.tar.gz" "$ipk" || die "cannot write $ipk"

printf '[build-ipk] wrote %s\n' "$ipk"
if command -v sha256sum >/dev/null 2>&1; then
	sha256sum "$ipk"
fi
