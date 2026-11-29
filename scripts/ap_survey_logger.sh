#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# POSIX-compliant AP channel survey logger for OpenWrt / Linux hosts.
# Samples `iw dev <iface> survey dump` every INTERVAL seconds (or parses an offline dump)
# and emits delta busy percentage CSV rows for `scripts/compare_reference.py`.

set -eu

usage() {
    cat <<'EOF'
Usage:
  ap_survey_logger.sh <IFACE> [INTERVAL_S] [OUT_CSV]
  ap_survey_logger.sh --parse-dump <DUMP_FILE> [OUT_CSV]
EOF
    exit 1
}

if [ $# -lt 1 ]; then
    usage
fi

MODE="live"
PARSE_FILE=""
IFACE=""
INTERVAL_S=1
OUT_CSV=""

if [ "$1" = "--parse-dump" ]; then
    [ $# -ge 2 ] || usage
    MODE="parse"
    PARSE_FILE="$2"
    OUT_CSV="${3:-}"
elif [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
    usage
else
    IFACE="$1"
    INTERVAL_S="${2:-1}"
    OUT_CSV="${3:-}"
fi

parse_stream() {
    awk '
    BEGIN {
        print "ts_unix_s,freq_mhz,in_use,active_ms,busy_ms,rx_ms,tx_ms,d_active_ms,d_busy_ms,busy_pct"
        ts = 0; freq = ""; in_use = 0; active = ""; busy = ""; rx = ""; tx = "";
    }
    function flush_record() {
        if (freq != "" && active != "" && busy != "") {
            d_act = 0; d_bus = 0; pct = 0.0;
            if (freq in prev_act) {
                d_act = active - prev_act[freq];
                d_bus = busy - prev_bus[freq];
                if (d_act > 0 && d_bus >= 0) {
                    pct = (d_bus * 100.0) / d_act;
                } else {
                    d_act = 0; d_bus = 0; pct = 0.0;
                }
            }
            prev_act[freq] = active;
            prev_bus[freq] = busy;
            printf "%s,%s,%d,%s,%s,%s,%s,%d,%d,%.2f\n", ts, freq, in_use, active, busy, (rx==""?0:rx), (tx==""?0:tx), d_act, d_bus, pct;
            fflush();
        }
        freq = ""; in_use = 0; active = ""; busy = ""; rx = ""; tx = "";
    }
    /^# ts / {
        flush_record();
        ts = $3;
        next;
    }
    /^Survey data from / {
        flush_record();
        next;
    }
    /frequency:/ {
        flush_record();
        for (i = 1; i <= NF; i++) {
            if ($i == "frequency:" && (i + 1) <= NF) {
                freq = $(i + 1);
            }
        }
        if ($0 ~ /\[in use\]/) in_use = 1;
        next;
    }
    /channel active time:/ {
        for (i = 1; i <= NF; i++) if ($(i) ~ /^[0-9]+$/ && $(i+1) == "ms") active = $i;
        next;
    }
    /^[[:space:]]*channel busy time:/ {
        for (i = 1; i <= NF; i++) if ($(i) ~ /^[0-9]+$/ && $(i+1) == "ms") busy = $i;
        next;
    }
    /channel receive time:/ {
        for (i = 1; i <= NF; i++) if ($(i) ~ /^[0-9]+$/ && $(i+1) == "ms") rx = $i;
        next;
    }
    /channel transmit time:/ {
        for (i = 1; i <= NF; i++) if ($(i) ~ /^[0-9]+$/ && $(i+1) == "ms") tx = $i;
        next;
    }
    END { flush_record(); }
    '
}

if [ "$MODE" = "parse" ]; then
    if [ -n "$OUT_CSV" ]; then
        parse_stream <"$PARSE_FILE" >"$OUT_CSV"
    else
        parse_stream <"$PARSE_FILE"
    fi
    exit 0
fi

if ! command -v iw >/dev/null 2>&1; then
    echo "Error: 'iw' command not found in PATH." >&2
    exit 2
fi

if [ -n "$OUT_CSV" ]; then
    exec >"$OUT_CSV"
fi

{
    while true; do
        NOW=$(date +%s)
        printf "# ts %s\n" "$NOW"
        iw dev "$IFACE" survey dump 2>/dev/null || true
        sleep "$INTERVAL_S"
    done
} | parse_stream
