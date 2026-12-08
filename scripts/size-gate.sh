#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Gate 1 shared by scripts/g2-final-gates.sh and scripts/g3-final-gates.sh:
# stripped static linux build for amd64 and arm64 (the IPK flags), each
# checked against scripts/size-limits.conf (hard limit fails, warning line
# warns), statically linked and CGO_ENABLED=0.
#   size-gate.sh <out-dir> [version]
set -euo pipefail
ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
# shellcheck source=scripts/size-limits.conf
. "$ROOT/scripts/size-limits.conf"
OUT="$1"
VERSION="${2:-}"
LDFLAGS="-s -w"
[ -z "$VERSION" ] || LDFLAGS="$LDFLAGS -X main.version=$VERSION"
mkdir -p "$OUT"
echo "== gate 1: stripped static build, both arches (hard limit $GO_BIN_HARD B; arm64 warning line $GO_BIN_WARN_ARM64 B)"
for arch in amd64 arm64; do
  bin="$OUT/homenet-$arch"
  ( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOAMD64=v1 go build -trimpath -buildvcs=false \
      -ldflags="$LDFLAGS" -o "$bin" ./cmd/homenet )
  sz=$(stat -c%s "$bin")
  echo "linux/$arch stripped size: $sz bytes ($(awk -v s="$sz" 'BEGIN{printf "%.2f", s/1048576}') MiB)"
  [ "$sz" -le "$GO_BIN_HARD" ] || { echo "FAIL: linux/$arch stripped binary $sz B exceeds the hard limit $GO_BIN_HARD B"; exit 1; }
  [ "$arch" != arm64 ] || [ "$sz" -le "$GO_BIN_WARN_ARM64" ] || echo "::warning::WARN: linux/arm64 stripped $sz B exceeds the warning line $GO_BIN_WARN_ARM64 B"
  file "$bin" | tee "$OUT/file-$arch.txt"
  grep -q 'statically linked' "$OUT/file-$arch.txt" || { echo "FAIL: linux/$arch not statically linked"; exit 1; }
  go version -m "$bin" | grep -q 'CGO_ENABLED=0' || { echo "FAIL: linux/$arch not CGO_ENABLED=0"; exit 1; }
done