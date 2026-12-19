#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Reproducible release build. Run inside golang:1.26.11-bookworm (pinned by
# digest in .github/workflows/release.yml), offline, with a pre-filled module
# cache at $GOMODCACHE:
#   sh scripts/release-build.sh <source tree> <out dir> <SOURCE_DATE_EPOCH>
# The source tree must be a `git archive` of the tagged commit (no .git, no
# untracked files); SOURCE_DATE_EPOCH is that commit's committer time. Outputs
# the router IPKs (homenet and homenet-access x4, Web and LuCI), the
# standalone homenet-serve binaries, LICENSE, THIRD_PARTY_NOTICES.md and
# sha256sums, plus build evidence (*.txt, not release assets).
set -eu
src=$1; out=$2
export SOURCE_DATE_EPOCH=$3 CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=readonly TZ=UTC LC_ALL=C
mkdir -p "$out"
cd "$src"
go mod verify > "$out/mod-verify.txt" 2>&1
b=$(mktemp -d)
# Bind the exact per-architecture companion to the router binary. The Web
# installer never trusts a downloaded manifest or a client-provided URL.
access_pins=''
for arch in aarch64_cortex-a53 aarch64_generic aarch64_cortex-a53_neon-vfpv4 x86_64; do
  PKG_RELEASE=1 sh packaging/homenet-access/build-ipk.sh "$arch" "$out"
  version="$(cat VERSION)-1"
  file="$out/homenet-access_${version}_${arch}.ipk"
  tar -xzOf "$file" ./control.tar.gz > "$b/access.tar.gz"
  tar -xzOf "$b/access.tar.gz" ./control > "$b/control"
  installed=$(sed -n 's/^Installed-Size: //p' "$b/control")
  case "$installed" in ''|*[!0-9]*) exit 1;; esac
  hash=$(sha256sum "$file")
  tar -xzOf "$file" ./data.tar.gz > "$b/data.tar.gz"
  for entry in usr/bin/homenet-access etc/init.d/homenet-access; do
    tar -xzOf "$b/data.tar.gz" "./$entry" > "$b/payload"
    sum=$(sha256sum "$b/payload")
    hash="${hash%% *},${sum%% *}"
  done
  access_pins="$access_pins$version,$arch,$(stat -c %s "$file"),$installed,${hash%% *};"
done
for a in arm64 amd64; do
  ACCESS_PACKAGE_PINS="$access_pins" sh scripts/build-core.sh "$a" "$b/homenet-$a"
  GOOS=linux GOARCH=$a GOAMD64=v1 go build -trimpath -buildvcs=false -ldflags='-s -w' -o "$out/homenet-serve_linux_$a" ./cmd/homenet-serve
  GOOS=linux GOARCH=$a go list -deps ./cmd/homenet | grep -v '\.' | grep -v '^vendor/' | sort > "$out/stdlib-$a.txt"
done
sh packaging/homenet/build-ipk.sh aarch64_cortex-a53 "$b/homenet-arm64" "$out"
sh packaging/homenet/build-ipk.sh aarch64_generic "$b/homenet-arm64" "$out"
sh packaging/homenet/build-ipk.sh aarch64_cortex-a53_neon-vfpv4 "$b/homenet-arm64" "$out"
sh packaging/homenet/build-ipk.sh x86_64 "$b/homenet-amd64" "$out"
(cd homenet-web && sh build-ipk.sh "$out")
(cd luci-app-homenet && sh build-ipk.sh "$out")
cp LICENSE THIRD_PARTY_NOTICES.md "$out/"
(cd "$b" && stat -c '%n %s' homenet-arm64 homenet-amd64 && sha256sum homenet-arm64 homenet-amd64) > "$out/router-binaries.txt"
go version > "$out/go-version.txt"
cd "$out" && sha256sum *.ipk homenet-serve_linux_* LICENSE THIRD_PARTY_NOTICES.md | sort -k2 > sha256sums
rm -rf "$b"
