#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run at the repository root. Keep inlining in the standard library and YAML.
set -eu
arch=${1:?expected arm64 or amd64}
out=${2:?expected output path}
case "$arch" in arm64|amd64) ;; *) exit 2 ;; esac
ldflags="-s -w"
if [ -n "${3:-}" ]; then ldflags="$ldflags -X main.version=$3"; fi
export CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOAMD64=v1
exec go build -trimpath -buildvcs=false \
    -gcflags='github.com/nbsean/HomeNetwork-Toolkit/...=-l' \
    -ldflags="$ldflags" -o "$out" ./cmd/homenet
