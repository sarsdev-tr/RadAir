#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Theoretical IEEE 802.11 beacon channel overhead calculator for multi-SSID planning."""

import argparse
import math


def beacon_airtime_us(frame_bytes, rate_mbps, short_preamble=False):
    if rate_mbps in (1.0, 2.0, 5.5, 11.0):
        pre = 96.0 if (short_preamble and rate_mbps > 1.0) else 192.0
        pay = math.ceil((frame_bytes * 8.0) / rate_mbps)
        return pre + pay
    # OFDM 802.11a/g (N_DBPS = rate_mbps * 4 bits/symbol, 4 us/symbol)
    n_dbps = int(rate_mbps * 4)
    syms = math.ceil((16 + frame_bytes * 8 + 6) / n_dbps)
    return 20 + syms * 4


def main():
    ap = argparse.ArgumentParser(description="Compute theoretical beacon overhead % for N VAPs")
    ap.add_argument("--vaps", type=int, default=4, help="Number of BSSIDs / SSIDs on channel")
    ap.add_argument("--beacon-tu", type=int, default=100, help="Beacon interval in TU (1024 us/TU)")
    ap.add_argument("--bytes", type=int, default=260, help="Beacon MPDU+FCS bytes on air")
    ap.add_argument("--rate-mbps", type=float, default=6.0, help="Beacon PHY rate in Mbps (1,2,5.5,11,6,12,24)")
    args = ap.parse_args()

    t_beacon = beacon_airtime_us(args.bytes, args.rate_mbps)
    period_us = args.beacon_tu * 1024.0
    overhead_pct = (args.vaps * t_beacon / period_us) * 100.0
    print(f"VAPs={args.vaps} BeaconInterval={args.beacon_tu}TU Bytes={args.bytes} Rate={args.rate_mbps}Mbps")
    print(f"Single beacon airtime: {t_beacon:.1f} us")
    print(f"Total beacon overhead: {overhead_pct:.2f}% of channel time")


if __name__ == "__main__":
    main()
