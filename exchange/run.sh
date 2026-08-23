#!/usr/bin/env bash
#
# Launches a multi-worker AFL++ campaign against the fuzz target.
#   1 primary (-M main) + cmplog + mopt + plain secondaries, up to WORKERS total.
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"

BIN="$SCRIPT_DIR/fuzz_mka"
CMPLOG_BIN="$SCRIPT_DIR/fuzz_mka_cmplog"
CORPUS="${CORPUS:-$ROOT/corpus}"
FINDINGS="${FINDINGS:-$ROOT/findings}"
WORKERS="${WORKERS:-8}"
LOGDIR="$FINDINGS/logs"
DICT_ARG=()

# Adjust dict file according to project, this is just placeholder
[ -f "$SCRIPT_DIR/mp4.dict" ] && DICT_ARG=( -x "$SCRIPT_DIR/mp4.dict" )
GMAX=1048576

PIDS=()

cleanup() {
    trap - INT TERM
    echo "[run] stopping workers"
    kill "${PIDS[@]}" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup INT TERM

if [ ! -x "$BIN" ]; then
    echo "[run] $BIN not found - run ./build.sh first" >&2
    exit 1
fi

mkdir -p "$FINDINGS" "$LOGDIR"

export AFL_TESTCACHE_SIZE=100
export AFL_IMPORT_FIRST=1
export AFL_AUTORESUME=1
export AFL_SKIP_CPUFREQ=1

rm -f /dev/shm/.cur_input
rm -rf /dev/shm/afl_main /dev/shm/afl_cmplog /dev/shm/afl_mopt /dev/shm/afl_sec*

launch() {
    local name="$1"; shift
    mkdir -p "/dev/shm/afl_$name"
    AFL_TMPDIR="/dev/shm/afl_$name" \
        afl-fuzz "$@" -i "$CORPUS" -o "$FINDINGS" -G "$GMAX" "${DICT_ARG[@]}" \
        -- "$BIN" >"$LOGDIR/$name.log" 2>&1 &
    PIDS+=("$!")
    echo "[run] launched $name (pid $!, log $LOGDIR/$name.log)"
}

echo "[run] starting $WORKERS workers -> $FINDINGS"

launch main -M main
for _ in $(seq 1 60); do
    [ -s "$FINDINGS/main/fuzzer_stats" ] && break
    kill -0 "${PIDS[0]}" 2>/dev/null || { echo "[run] main died:" >&2; tail -n 20 "$LOGDIR/main.log" >&2; exit 1; }
    sleep 0.5
done

launch cmplog -S cmplog -c "$CMPLOG_BIN"
launch mopt   -S mopt -L 0
i=1
while [ "${#PIDS[@]}" -lt "$WORKERS" ]; do
    n="$(printf 'sec%02d' "$i")"
    launch "$n" -S "$n"
    i=$((i + 1))
done

echo "[run] all workers launched. Status: afl-whatsup -s $FINDINGS"
echo "[run] logs: $LOGDIR   crashes: $FINDINGS/<worker>/crashes/"

wait