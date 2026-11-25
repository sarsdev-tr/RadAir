#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# 1,000,000-frame ingestion and streaming export benchmark using `/usr/bin/time -v`.

set -eu

RADAIR_BIN="${RADAIR_BIN:-target/release/radair}"
FRAMES="${FRAMES:-1000000}"
TMP_DIR=$(mktemp -d /tmp/radair_bench_XXXXXX)
trap 'rm -rf "$TMP_DIR"' EXIT

TRACE="$TMP_DIR/bench_1m.pcapng"
JSON_OUT="$TMP_DIR/bench_1m_analyze.json"
CSV_OUT="$TMP_DIR/bench_1m_frames.csv"

echo "Generating $FRAMES synthetic mixed-PHY Radiotap frames..."
"$RADAIR_BIN" bench-gen --frames "$FRAMES" --out "$TRACE"
ls -lh "$TRACE"

echo ""
echo "=== Benchmark 1: radair analyze --format json --deterministic ==="
/usr/bin/time -v "$RADAIR_BIN" analyze "$TRACE" --format json --deterministic --out "$JSON_OUT" 2>&1

echo ""
echo "=== Benchmark 2: radair frames --format csv --deterministic ==="
/usr/bin/time -v "$RADAIR_BIN" frames "$TRACE" --format csv --deterministic --out "$CSV_OUT" 2>&1
wc -l "$CSV_OUT"
