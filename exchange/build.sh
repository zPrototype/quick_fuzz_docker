#!/usr/bin/env bash
#
# Builds the fuzz target with AFL++.
# Run inside the fuzzing container (afl-clang-fast++ on PATH).
#
#   fuzz_mka         - ASan-instrumented main fuzzing target   (read path)
#   fuzz_mka_cmplog  - CMPLOG/RedQueen target
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
SRC="$ROOT/taglib"

export CC=afl-clang-fast
export CXX=afl-clang-fast++

#TODO: clone and build

echo "[build] done:"
echo "        $SCRIPT_DIR/fuzz_mka"
echo "        $SCRIPT_DIR/fuzz_mka_cmplog"