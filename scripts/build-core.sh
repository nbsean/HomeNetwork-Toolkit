#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run at the repository root. Use measured per-architecture profiles. Retain compiler optimizations for the Go runtime.
set -eu
arch=${1:?expected arm64 or amd64}
out=${2:?expected output path}
case "$arch" in arm64|amd64) ;; *) exit 2 ;; esac
ldflags="-s -w"
if [ -n "${3:-}" ]; then ldflags="$ldflags -X main.version=$3"; fi
export CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOAMD64=v1
if [ "$arch" = amd64 ]; then
    set -- -gcflags=all=-l -gcflags=runtime=
else
    set -- -gcflags='github.com/nbsean/HomeNetwork-Toolkit/...=-l' \
        -gcflags=go.yaml.in/yaml/v3=-l -gcflags=encoding/json=-l -gcflags=regexp/...=-l
fi
exec go build -trimpath -buildvcs=false "$@" -ldflags="$ldflags" -o "$out" ./cmd/homenet
