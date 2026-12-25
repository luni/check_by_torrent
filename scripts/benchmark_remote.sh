#!/usr/bin/env bash
# Drive the torsum benchmark matrix on the dedicated host ONLY.
#
#   scripts/benchmark_remote.sh root@192.168.178.177
#
# Builds static musl binaries locally, exports the python-legacy archive for
# the comparison baseline, transfers artifacts into private run directories
# on the remote, measures with examples/benchmark_remote, fetches results and
# cleans up only run-owned directories.
#
# Knobs (env): BENCH_JOBS, BENCH_MODES, BENCH_REPS, BENCH_PIECES,
#              BENCH_TMPFS_BYTES, BENCH_DISK_BYTES, BENCH_KEEP=1 (skip cleanup)

set -euo pipefail

readonly EXPECTED_HOST="root@192.168.178.177"
readonly ARCHIVE_COMMIT="4d932e579ddec68604e828511ac37e56aa0cc878" # python-legacy
readonly REMOTE_PREFIX="torsum-bench"

HOST="${1:-}"
if [ "$HOST" != "$EXPECTED_HOST" ]; then
    echo "usage: $0 $EXPECTED_HOST" >&2
    echo "refusing to benchmark anywhere else" >&2
    exit 2
fi

JOBS="${BENCH_JOBS:-1,4,16,32}"
MODES="${BENCH_MODES:-buffered,parallel,mmap,direct}"
REPS="${BENCH_REPS:-3}"
PIECES="${BENCH_PIECES:-262144,1048576,4194304}"
TMPFS_BYTES="${BENCH_TMPFS_BYTES:-1073741824}"   # 1 GiB
DISK_BYTES="${BENCH_DISK_BYTES:-4294967296}"     # 4 GiB
KEEP="${BENCH_KEEP:-0}"

for tool in ssh scp ssh-keyscan cargo uv git file python3; do
    command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 2; }
done

REPO="$(git rev-parse --show-toplevel)"
cd "$REPO"
REV="$(git rev-parse HEAD)"
STAMP="$(date +%Y%m%d-%H%M%S)"
LOCAL_OUT="$REPO/benchmarks/$STAMP"
mkdir -p "$LOCAL_OUT"

echo "== revision: $REV"
echo "== results: $LOCAL_OUT"

# --- SSH availability + host key recheck -----------------------------------
ssh -o BatchMode=yes -o ConnectTimeout=8 "$HOST" true \
    || { echo "ssh to $HOST unavailable" >&2; exit 1; }
ssh-keyscan -T 8 192.168.178.177 > "$LOCAL_OUT/host-key.txt" 2>/dev/null || true

# --- host facts -------------------------------------------------------------
ssh "$HOST" 'uname -a; nproc; grep MemTotal /proc/meminfo; \
    python3 --version; df -h /tmp /root; findmnt -T /tmp -n -o SOURCE,FSTYPE; \
    findmnt -T /root -n -o SOURCE,FSTYPE' | tee "$LOCAL_OUT/host.txt"

# --- local musl build --------------------------------------------------------
echo "== building static musl binaries"
cargo build --release --locked --target x86_64-unknown-linux-musl \
    --bin torsum --example benchmark_remote
BIN="target/x86_64-unknown-linux-musl/release"
HELPER="target/x86_64-unknown-linux-musl/release/examples/benchmark_remote"
file "$BIN/torsum" "$HELPER" | tee "$LOCAL_OUT/linkage.txt"
file "$BIN/torsum" | grep -q "static" \
    || { echo "torsum is not statically linked" >&2; exit 1; }
ldd "$BIN/torsum" 2>&1 | grep -qE "not a dynamic executable|statically linked" \
    || { echo "torsum links against a dynamic loader" >&2; exit 1; }
sha256sum "$BIN/torsum" "$HELPER" | tee "$LOCAL_OUT/checksums.txt"

# --- python baseline bundle from the archive commit --------------------------
echo "== bundling python baseline from $ARCHIVE_COMMIT"
PYWORK="$(mktemp -d)"
trap 'rm -rf "$PYWORK"' EXIT
git archive "$ARCHIVE_COMMIT" | tar -x -C "$PYWORK"
( cd "$PYWORK" && uv sync --locked --no-dev --no-install-project )
BUNDLE="$PYWORK/bundle"
mkdir -p "$BUNDLE"
cp -r "$PYWORK/check_by_torrent" "$BUNDLE/"
for pkg in bencodepy tqdm; do
    found="$(find "$PYWORK/.venv" -maxdepth 4 -name "$pkg" -type d | head -1)"
    [ -n "$found" ] || { echo "bundle missing $pkg" >&2; exit 1; }
    cp -r "$found" "$BUNDLE/"
done
tar -C "$BUNDLE" -czf "$PYWORK/pybundle.tar.gz" .
ls "$BUNDLE" | tee "$LOCAL_OUT/bundle.txt"

# --- remote staging ------------------------------------------------------------
echo "== staging on remote"
RBASE="$(ssh "$HOST" "mktemp -d /root/${REMOTE_PREFIX}.XXXXXX")"
RTMP="$(ssh "$HOST" "mktemp -d /tmp/${REMOTE_PREFIX}.XXXXXX")"
echo "remote dirs: $RBASE $RTMP" | tee "$LOCAL_OUT/remotes.txt"
scp -q "$BIN/torsum" "$HELPER" "$HOST":"$RBASE/"
scp -q "$PYWORK/pybundle.tar.gz" "$HOST":"$RBASE/"
ssh "$HOST" "mkdir -p $RBASE/pybundle && tar -xzf $RBASE/pybundle.tar.gz -C $RBASE/pybundle"

cleanup() {
    [ "$KEEP" = "1" ] && { echo "keeping remote dirs: $RBASE $RTMP"; return; }
    echo "== cleaning remote dirs"
    ssh "$HOST" "rm -rf -- '$RBASE' '$RTMP'" || true
}
trap 'rm -rf "$PYWORK"; cleanup' EXIT

ssh "$HOST" "chmod +x $RBASE/torsum $RBASE/benchmark_remote"
ssh "$HOST" "$RBASE/benchmark_remote info --dir /root" | tee "$LOCAL_OUT/info.json"

# --- smoke tests ---------------------------------------------------------------
echo "== remote smoke tests"
ssh "$HOST" "cd $RBASE && ./benchmark_remote gen --dir $RTMP/smoke --layout multi \
    --bytes 4000000 --files 2 --piece-length 1048576 >/dev/null && \
    ./torsum $RTMP/smoke/pl-1048576/manifest.torrent $RTMP/smoke/data --no-progress && \
    PYTHONPATH=$RBASE/pybundle PYTHONNOUSERSITE=1 python3 -m check_by_torrent \
    $RTMP/smoke/pl-1048576/manifest.torrent $RTMP/smoke/data --no-progress && \
    rm -rf $RTMP/smoke"

# --- workload generation (untimed) ---------------------------------------------
echo "== generating workloads"
for layout in single multi; do
    files=1; [ "$layout" = multi ] && files=8
    ssh "$HOST" "$RBASE/benchmark_remote gen --dir $RTMP/$layout --layout $layout \
        --bytes $TMPFS_BYTES --files $files --piece-length $PIECES"
    ssh "$HOST" "$RBASE/benchmark_remote gen --dir $RBASE/$layout --layout $layout \
        --bytes $DISK_BYTES --files $files --piece-length $PIECES"
done

# --- measured matrix --------------------------------------------------------------
echo "== running matrix (modes=$MODES jobs=$JOBS reps=$REPS pieces=$PIECES)"
RESULTS="$LOCAL_OUT/results.jsonl"
: > "$RESULTS"
for backing in tmpfs disk; do
    base="$RTMP"; [ "$backing" = disk ] && base="$RBASE"
    for layout in single multi; do
        wdirs=$(ssh "$HOST" "ls -d $base/$layout/pl-*")
        ssh "$HOST" "$RBASE/benchmark_remote run \
            $(for d in $wdirs; do printf -- '--workload %s ' "$d"; done) \
            --torsum $RBASE/torsum --python-bundle $RBASE/pybundle \
            --modes $MODES --jobs $JOBS --reps $REPS \
            --out $base/$layout-results.jsonl"
        scp -q "$HOST":"$base/$layout-results.jsonl" "$RESULTS.$backing.$layout"
        cat "$RESULTS.$backing.$layout" >> "$RESULTS"
    done
done

# --- summarize ------------------------------------------------------------------
scp -q "$RESULTS" "$HOST":"$RBASE/all-results.jsonl"
ssh "$HOST" "$RBASE/benchmark_remote summarize --input $RBASE/all-results.jsonl" \
    | tee "$LOCAL_OUT/summary.md"

echo "== done; raw data in $RESULTS.*, summary in $LOCAL_OUT/summary.md"
