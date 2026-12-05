#!/bin/sh
# Build the per-arch homenet .ipk without the SDK (blueprint §1.3).
#
# The MANIFEST below is the single source of truth for the payload; the
# package Makefile install rules must list exactly the same destinations
# (asserted by scripts/g3-final-gates.sh). Every non-binary entry is copied
# byte for byte from the repository file named in the third column; the gate
# re-checks each installed file's sha256 against that repository original.
# Output layout is the gzip-compressed tar (debian-binary, control.tar.gz,
# data.tar.gz) also used by luci-app-homenet/build-ipk.sh.
#
# Usage: sh packaging/homenet/build-ipk.sh <PKGARCH> <BINARY> [OUTPUT_DIR]
#        sh packaging/homenet/build-ipk.sh --manifest
#   PKGARCH e.g. aarch64_cortex-a53 (default arm64), aarch64_cortex-a53_neon-vfpv4, x86_64, aarch64_generic.

set -eu

PKG_NAME=homenet
PKG_VERSION=1.0.0
PKG_RELEASE=33
PKG_DEPENDS="bash"

# "<mode> <destination path> <repo source | @BINARY@>"
# The three exec-legacy scripts sit exactly where internal/surface/cli_main.go
# looks for them: filepath.Join(platform.ShareDir(), rel) with ShareDir()
# defaulting to /usr/share/homenet (ruling C2.9); they run under /bin/bash,
# hence Depends: bash. vps/deploy-node.sh (T-C V2-5) is only ever
# pushed to a VPS through Nezha fs.write; the router never runs it.
# vps/acme-renew.sh (v1.3 B3c) is shipped beside it for the operator to copy
# to the VPS; the router never runs or pushes it. The two
# usr/share/doc/homenet/ entries ship the GPL text and the notices of the Go
# standard library and go-yaml statically linked into the binary.
MANIFEST="
0755 usr/bin/homenet @BINARY@
0755 usr/share/homenet/backup/backup-manager.sh backup/backup-manager.sh
0755 usr/share/homenet/security/security-audit.sh security/security-audit.sh
0755 usr/share/homenet/network/net-diag.sh network/net-diag.sh
0644 usr/share/homenet/openclash/OpenClash-v3.1.2-Final.example.yaml openclash/OpenClash-v3.1.2-Final.example.yaml
0644 usr/share/homenet/openclash/gist-self-host.example.yaml openclash/gist-self-host.example.yaml
0644 usr/share/homenet/openclash/high_risk_custom.example.yaml openclash/high_risk_custom.example.yaml
0644 usr/share/homenet/openclash/landing_nodes.example.yaml openclash/landing_nodes.example.yaml
0644 usr/share/homenet/openclash/secrets.example.yaml openclash/secrets.example.yaml
0644 usr/share/homenet/openclash/domestic-sensitive-direct.list openclash/domestic-sensitive-direct.list
0644 usr/share/homenet/openclash/HomeNet-v4.skeleton.yaml openclash/HomeNet-v4.skeleton.yaml
0755 usr/share/homenet/vps/deploy-node.sh vps/deploy-node.sh
0755 usr/share/homenet/vps/acme-renew.sh vps/acme-renew.sh
0644 lib/upgrade/keep.d/homenet packaging/homenet/keep.d/homenet
0644 usr/share/doc/homenet/LICENSE LICENSE
0644 usr/share/doc/homenet/THIRD_PARTY_NOTICES.md THIRD_PARTY_NOTICES.md
"

die() {
	printf '[homenet-ipk] ERROR: %s\n' "$1" >&2
	exit 1
}

if [ "${1:-}" = "--manifest" ]; then
	printf '%s\n' "$MANIFEST" | awk 'NF'
	exit 0
fi
if [ "${1:-}" = "--depends" ]; then
	printf '%s\n' "$PKG_DEPENDS"
	exit 0
fi

[ $# -ge 2 ] || die "usage: build-ipk.sh <PKGARCH> <BINARY> [OUTPUT_DIR]"
pkg_arch=$1
binary=$2
case "$pkg_arch" in
	*[!A-Za-z0-9_-]*|"") die "invalid PKGARCH: $pkg_arch" ;;
esac
[ -f "$binary" ] || die "binary not found: $binary"

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || die "cannot resolve package directory"
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd) || die "cannot resolve repository root"
out_dir=${3:-"$script_dir/dist"}
case "$out_dir" in
	/*) ;;
	*) out_dir="$PWD/$out_dir" ;;
esac

command -v tar >/dev/null 2>&1 || die "tar is required"
command -v gzip >/dev/null 2>&1 || die "gzip is required"

# Reproducible archives: GNU tar (--sort, --mtime, --numeric-owner), one
# timestamp for every entry (SOURCE_DATE_EPOCH, else the last commit time),
# uid/gid 0, fixed directory modes and gzip without name or time.
tar --version 2>/dev/null | grep -q GNU || die "GNU tar is required (--sort=name, --mtime, --numeric-owner)"
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
	SOURCE_DATE_EPOCH=$(git -C "$repo_root" log -1 --format=%ct 2>/dev/null) || SOURCE_DATE_EPOCH=
	if [ -z "$SOURCE_DATE_EPOCH" ]; then
		SOURCE_DATE_EPOCH=1767225600
		printf '[homenet-ipk] WARNING: no SOURCE_DATE_EPOCH and no git commit; using fixed %s\n' "$SOURCE_DATE_EPOCH" >&2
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

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/homenet-ipk.XXXXXX") || die "mktemp failed"
trap 'rm -rf "$work_dir"' EXIT HUP INT TERM

data_dir="$work_dir/data"
ctrl_dir="$work_dir/control"
mkdir -p "$data_dir" "$ctrl_dir" || die "cannot create staging directories"

printf '%s\n' "$MANIFEST" | while IFS=' ' read -r mode rel src; do
	[ -n "$mode" ] || continue
	if [ "$src" = "@BINARY@" ]; then
		src_path=$binary
	else
		src_path="$repo_root/$src"
	fi
	[ -f "$src_path" ] || die "missing payload source: $src"
	dst="$data_dir/$rel"
	mkdir -p "$(dirname -- "$dst")" || die "cannot create $rel"
	cp "$src_path" "$dst" || die "cannot copy $rel"
	chmod "$mode" "$dst" || die "cannot chmod $rel"
done

staged=$(cd "$data_dir" && find . \( -type f -o -type l \) | sed 's#^\./##' | LC_ALL=C sort)
expected=$(printf '%s\n' "$MANIFEST" | awk 'NF { print $2 }' | LC_ALL=C sort)
[ "$staged" = "$expected" ] || die "staged payload differs from manifest"

installed_size=$(du -sk "$data_dir" | awk '{ print $1 }')

cat > "$ctrl_dir/control" <<EOF
Package: $PKG_NAME
Version: $PKG_VERSION-$PKG_RELEASE
Depends: $PKG_DEPENDS
Source: package/homenet
SourceName: homenet
License: GPL-3.0-or-later
Section: utils
Maintainer: HomeNetwork Toolkit
Architecture: $pkg_arch
Installed-Size: $installed_size
Description: HomeNetwork Toolkit Go single binary (rpcd backend + CLI) and share files
EOF

printf '2.0\n' > "$work_dir/debian-binary"

pack "$work_dir/control.tar.gz" "$ctrl_dir" ./control || die "control.tar.gz failed"
pack "$work_dir/data.tar.gz" "$data_dir" ./usr ./lib || die "data.tar.gz failed"

mkdir -p "$out_dir" || die "cannot create output directory"
ipk="$out_dir/${PKG_NAME}_${PKG_VERSION}-${PKG_RELEASE}_${pkg_arch}.ipk"
pack "$work_dir/outer.tar.gz" "$work_dir" ./debian-binary ./control.tar.gz ./data.tar.gz || die "outer ipk failed"
mv -f "$work_dir/outer.tar.gz" "$ipk" || die "cannot write $ipk"

printf '[homenet-ipk] wrote %s\n' "$ipk"
