#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Force a legacy 1 Mbps 802.11b client rate during UDP traffic to validate RadAir's slow-client detection and What-If predictions.

set -eu

if [ $# -lt 2 ]; then
    echo "Usage: $0 <STA_IFACE> <SERVER_IP> [BANDWIDTH=500K] [SECONDS=30]" >&2
    exit 1
fi

IFACE="$1"
SERVER="$2"
RATE="${3:-500K}"
DURATION="${4:-30}"

cleanup() {
    iw dev "$IFACE" set bitrates >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "Pinning $IFACE to legacy-2.4 1 Mbps..."
iw dev "$IFACE" set bitrates legacy-2.4 1
echo "Generating $RATE UDP traffic -> $SERVER for ${DURATION}s..."
iperf3 -c "$SERVER" -u -b "$RATE" -t "$DURATION" -l 1000
