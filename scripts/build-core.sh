#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run at the repository root. Keep runtime optimizations on both router architectures.
set -eu
arch=${1:?expected arm64 or amd64}
out=${2:?expected output path}
case "$arch" in arm64|amd64) ;; *) exit 2 ;; esac
version=${3:-}
ldflags="-s -w"
export CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOAMD64=v1
# Compiler tuning flags are toolchain-specific. Keep the portable build
# for other Go versions supported by go.mod.
case "$(go env GOVERSION)" in
  go1.26.*)
    # Pack x86 instructions without inter-function padding. Keep v1, the
    # default ELF page alignment and normal runtime inlining on both targets.
    if [ "$arch" = amd64 ]; then ldflags="$ldflags -funcalign=1"; fi
    # Avoid duplicating the stack/heap paths for variable-size make.
    # Keep the same variable-make setting on the runtime and these
    # libraries. This avoids another 64 KiB text page on arm64 without
    # changing ELF alignment or the supported processor baseline.
    shape=-d=maxshapelen=42,variablemakethreshold=0
    set -- "-gcflags=all=-l $shape" \
        "-gcflags=runtime=-d=inlfuncswithclosures=0,maxshapelen=42,variablemakethreshold=0"
    # Use normal inlining in selected libraries. The runtime retains
    # inlining except for functions containing closures.
    for pkg in compress/... archive/tar bytes errors internal/reflectlite net/netip internal/strconv \
        encoding/binary sync path/filepath regexp regexp/syntax internal/poll sort \
        encoding/base64 encoding/hex slices unicode math/bits unique internal/oserror internal/abi \
        internal/runtime/maps internal/byteorder internal/fmtsort sync/atomic os/... internal/bytealg internal/cpu \
        internal/runtime/syscall/... math/rand/v2 math/rand math io \
        internal/filepathlite internal/syscall/... io/fs internal/godebug internal/bisect net/url math/big; do
        set -- "$@" "-gcflags=$pkg=$shape"
    done
    if [ "$arch" = arm64 ]; then
        set -- "$@" "-gcflags=strconv=$shape" "-gcflags=crypto/...=$shape" "-gcflags=internal/runtime/gc/...=$shape"
    else
        set -- "$@" "-gcflags=crypto/internal/fips140/...=$shape"
    fi
    ;;
  *) set -- -gcflags=all=-l -gcflags=runtime= ;;
esac
if [ -n "$version" ]; then ldflags="$ldflags -X main.version=$version"; fi
exec go build -trimpath -buildvcs=false "$@" -ldflags="$ldflags" -o "$out" ./cmd/homenet
