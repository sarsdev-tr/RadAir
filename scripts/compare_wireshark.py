#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare RadAir per-frame PHY airtime (`radair frames`) against Wireshark (`tshark`).

Reports per-PHY agreement on total frame duration, payload duration (duration - preamble),
and A-MPDU aggregate totals using only Python standard library modules.
"""

import argparse
import csv
import io
import math
import os
import shutil
import subprocess
import sys


def percentile(sorted_vals, pct):
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(sorted_vals[int(k)])
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def parse_opt_float(val):
    if val is None:
        return None
    val = val.strip()
    if not val:
        return None
    try:
        return float(val)
    except ValueError:
        return None


def run_tshark(trace_path):
    tshark = shutil.which("tshark")
    if not tshark:
        sys.stderr.write(
            "Error: 'tshark' is not installed or not in PATH.\n"
            "Install Wireshark CLI on Ubuntu/Debian via: sudo apt install tshark\n"
        )
        sys.exit(2)

    cmd = [
        tshark,
        "-r",
        trace_path,
        "-T",
        "fields",
        "-E",
        "header=y",
        "-E",
        "separator=,",
        "-E",
        "occurrence=f",
        "-e",
        "frame.number",
        "-e",
        "wlan_radio.phy",
        "-e",
        "wlan_radio.data_rate",
        "-e",
        "wlan_radio.duration",
        "-e",
        "wlan_radio.preamble",
        "-e",
        "frame.len",
        "-e",
        "wlan_radio.11n.mcs_index",
        "-e",
        "wlan_radio.11ac.mcs",
        "-e",
        "radiotap.ampdu.reference",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        sys.stderr.write(f"Error: tshark exited with code {proc.returncode}:\n{proc.stderr}\n")
        sys.exit(1)

    rows = {}
    reader = csv.DictReader(io.StringIO(proc.stdout))
    for row in reader:
        fno = parse_opt_float(row.get("frame.number"))
        if fno is None:
            continue
        rows[int(fno)] = {
            "phy": (row.get("wlan_radio.phy") or "").strip(),
            "rate": parse_opt_float(row.get("wlan_radio.data_rate")),
            "duration_us": parse_opt_float(row.get("wlan_radio.duration")),
            "preamble_us": parse_opt_float(row.get("wlan_radio.preamble")),
            "frame_len": parse_opt_float(row.get("frame.len")),
            "ampdu_ref": (row.get("radiotap.ampdu.reference") or "").strip(),
        }
    return rows


def run_radair_frames(radair_bin, trace_path):
    if not os.path.exists(radair_bin) and shutil.which(radair_bin) is None:
        sys.stderr.write(
            f"Error: RadAir binary '{radair_bin}' not found. Build with cargo build --release.\n"
        )
        sys.exit(2)

    cmd = [
        radair_bin,
        "frames",
        trace_path,
        "--format",
        "csv",
        "--no-header-comments",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        sys.stderr.write(f"Error: radair frames exited with code {proc.returncode}:\n{proc.stderr}\n")
        sys.exit(1)

    rows = {}
    lines = [ln for ln in proc.stdout.splitlines() if not ln.startswith("#")]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    for row in reader:
        if row.get("parse_ok") != "true":
            continue
        fno = int(row["frame_no"])
        rows[fno] = {
            "phy": row["phy"].strip(),
            "rate_kbps": parse_opt_float(row["rate_kbps"]),
            "airtime_us": float(row["airtime_us"]),
            "preamble_us": float(row["preamble_us"]),
            "payload_us": float(row["payload_us"]),
            "ampdu_ref": row["ampdu_ref"].strip(),
            "ampdu_subframe": row["ampdu_subframe"].strip() == "true",
            "rate_estimated": row["rate_estimated"].strip() == "true",
        }
    return rows


def summarize_errors(errs):
    if not errs:
        return None
    abs_us = sorted(e[0] for e in errs)
    abs_pct = sorted(e[1] for e in errs)
    worst = max(errs, key=lambda e: e[0])
    return {
        "n": len(errs),
        "mean_us": sum(abs_us) / len(abs_us),
        "mean_pct": sum(abs_pct) / len(abs_pct),
        "median_us": percentile(abs_us, 50),
        "p95_us": percentile(abs_us, 95),
        "max_us": worst[0],
        "max_frame_no": worst[2],
    }


def main():
    ap = argparse.ArgumentParser(description="Compare RadAir vs Wireshark (tshark) per-frame airtime")
    ap.add_argument("trace", help="Input .pcap or .pcapng trace path")
    ap.add_argument(
        "--radair-bin",
        default="target/release/radair",
        help="Path to radair binary (default: target/release/radair)",
    )
    ap.add_argument("--out", help="Optional CSV output path")
    args = ap.parse_args()

    ts_rows = run_tshark(args.trace)
    ra_rows = run_radair_frames(args.radair_bin, args.trace)

    by_phy = {}
    ampdu_ra_sum = {}
    ampdu_ts_sum = {}
    ampdu_phy = {}

    for fno, ra in sorted(ra_rows.items()):
        ts = ts_rows.get(fno)
        phy = ra["phy"] or "Unknown"
        grp = by_phy.setdefault(
            phy,
            {
                "total_frames": 0,
                "missing_tshark": 0,
                "total_errs": [],
                "payload_errs": [],
                "non_ampdu_errs": [],
            },
        )
        grp["total_frames"] += 1
        if not ts or ts["duration_us"] is None:
            grp["missing_tshark"] += 1
            continue

        t_dur = ts["duration_us"]
        r_dur = ra["airtime_us"]
        diff_us = abs(r_dur - t_dur)
        diff_pct = (diff_us / t_dur * 100.0) if t_dur > 0 else 0.0
        grp["total_errs"].append((diff_us, diff_pct, fno))

        if not ra["ampdu_ref"]:
            grp["non_ampdu_errs"].append((diff_us, diff_pct, fno))

        if ts["preamble_us"] is not None:
            t_pay = max(0.0, t_dur - ts["preamble_us"])
            p_diff = abs(ra["payload_us"] - t_pay)
            p_pct = (p_diff / t_pay * 100.0) if t_pay > 0 else 0.0
            grp["payload_errs"].append((p_diff, p_pct, fno))

        if ra["ampdu_ref"]:
            ref = ra["ampdu_ref"]
            ampdu_ra_sum[ref] = ampdu_ra_sum.get(ref, 0.0) + r_dur
            ampdu_ts_sum[ref] = ampdu_ts_sum.get(ref, 0.0) + t_dur
            ampdu_phy[ref] = phy

    print(f"# RadAir vs Wireshark (tshark) Airtime Comparison: `{args.trace}`\n")
    print(
        "| PHY | Frames | tshark No-Dur | Compared | Total MAE (us) | Total MAE (%) | Median (us) | p95 (us) | Max Err (us @frame) | Payload MAE (us) | Non-AMPDU MAE (us) |"
    )
    print(
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )

    csv_records = []
    for phy in sorted(by_phy.keys()):
        g = by_phy[phy]
        tot = summarize_errors(g["total_errs"])
        pay = summarize_errors(g["payload_errs"])
        noa = summarize_errors(g["non_ampdu_errs"])
        if tot:
            pay_s = f"{pay['mean_us']:.2f}" if pay else "n/a"
            noa_s = f"{noa['mean_us']:.2f}" if noa else "n/a"
            print(
                f"| {phy} | {g['total_frames']} | {g['missing_tshark']} | {tot['n']} | "
                f"{tot['mean_us']:.2f} | {tot['mean_pct']:.2f}% | {tot['median_us']:.2f} | "
                f"{tot['p95_us']:.2f} | {tot['max_us']:.1f} (@{tot['max_frame_no']}) | {pay_s} | {noa_s} |"
            )
            csv_records.append(
                {
                    "phy": phy,
                    "frames": g["total_frames"],
                    "tshark_missing": g["missing_tshark"],
                    "compared": tot["n"],
                    "total_mae_us": f"{tot['mean_us']:.3f}",
                    "total_mae_pct": f"{tot['mean_pct']:.3f}",
                    "median_us": f"{tot['median_us']:.3f}",
                    "p95_us": f"{tot['p95_us']:.3f}",
                    "max_us": f"{tot['max_us']:.3f}",
                    "max_frame_no": tot["max_frame_no"],
                    "payload_mae_us": f"{pay['mean_us']:.3f}" if pay else "",
                    "non_ampdu_mae_us": f"{noa['mean_us']:.3f}" if noa else "",
                }
            )
        else:
            print(
                f"| {phy} | {g['total_frames']} | {g['missing_tshark']} | 0 | n/a | n/a | n/a | n/a | n/a | n/a | n/a |"
            )
            csv_records.append(
                {
                    "phy": phy,
                    "frames": g["total_frames"],
                    "tshark_missing": g["missing_tshark"],
                    "compared": 0,
                    "total_mae_us": "",
                    "total_mae_pct": "",
                    "median_us": "",
                    "p95_us": "",
                    "max_us": "",
                    "max_frame_no": "",
                    "payload_mae_us": "",
                    "non_ampdu_mae_us": "",
                }
            )

    if ampdu_ra_sum:
        amp_errs = []
        for ref, r_sum in ampdu_ra_sum.items():
            t_sum = ampdu_ts_sum[ref]
            diff = abs(r_sum - t_sum)
            pct = (diff / t_sum * 100.0) if t_sum > 0 else 0.0
            amp_errs.append((diff, pct, ref))
        mean_amp_us = sum(e[0] for e in amp_errs) / len(amp_errs)
        mean_amp_pct = sum(e[1] for e in amp_errs) / len(amp_errs)
        print(
            f"\nA-MPDU aggregate groups compared: {len(amp_errs)}, "
            f"mean aggregate diff: {mean_amp_us:.2f} us ({mean_amp_pct:.2f}%)"
        )

    if args.out:
        out_dir = os.path.dirname(args.out)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(args.out, "w", newline="", encoding="utf-8") as f:
            fields = [
                "phy",
                "frames",
                "tshark_missing",
                "compared",
                "total_mae_us",
                "total_mae_pct",
                "median_us",
                "p95_us",
                "max_us",
                "max_frame_no",
                "payload_mae_us",
                "non_ampdu_mae_us",
            ]
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            w.writerows(csv_records)


if __name__ == "__main__":
    main()
