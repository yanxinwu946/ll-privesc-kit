#!/usr/bin/env bash
# 21dirtywrap — CVE-2026-145930 Dirty Wrap（纯 Python，无编译步骤）
# 用法: build.sh <outdir> [gnu|musl]
set -euo pipefail
OUT="${1:?usage: build.sh <outdir> [gnu|musl]}"
cd "$(dirname "$0")"
mkdir -p "$OUT"
cp -f DirtyWrap.py "$OUT/"
echo "[21dirtywrap] -> $OUT/DirtyWrap.py"
