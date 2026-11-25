#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Controlled constant-rate UDP traffic generator for validating RadAir PHY airtime calculations.
# Usage: const_rate_udp.sh <SERVER_IP> [BANDWIDTH=10M] [SECONDS=60] [PKT_BYTES=1400]

set -eu

if [ $# -lt 1 ]; then
    echo "Usage: $0 <SERVER_IP> [BANDWIDTH=10M] [SECONDS=60] [PKT_BYTES=1400]" >&2
    exit 1
fi

TARGET="$1"
RATE="${2:-10M}"
DURATION="${3:-60}"
LEN="${4:-1400}"

if ! command -v iperf3 >/dev/null 2>&1; then
    echo "Error: iperf3 not installed (install via: sudo apt install iperf3)." >&2
    exit 2
fi

echo "Running iperf3 UDP $RATE for ${DURATION}s (${LEN}B payload) -> $TARGET"
exec iperf3 -c "$TARGET" -u -b "$RATE" -t "$DURATION" -l "$LEN"
