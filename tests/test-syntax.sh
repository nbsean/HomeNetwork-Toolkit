#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -f ./homenet ]]; then
  echo "checking ./homenet"
  bash -n ./homenet
fi

find . -type f -name '*.sh' ! -path './.git/*' -print0 | while IFS= read -r -d '' f; do
  echo "checking $f"
  bash -n "$f"
done

if command -v python3 >/dev/null 2>&1; then
  find . -type f -name '*.py' ! -path './.git/*' -print0 | while IFS= read -r -d '' f; do
    echo "checking $f (py_compile)"
    python3 -m py_compile "$f"
  done
fi
