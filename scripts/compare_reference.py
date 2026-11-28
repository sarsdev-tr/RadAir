#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Align RadAir per-second timeline & QBSS telemetry against AP `iw survey` reference logs."""

import argparse
import csv
import math
import os


def freq_to_channel(freq_mhz):
    if freq_mhz == 2484:
        return ("2.4 GHz", 14)
    if 2412 <= freq_mhz <= 2472:
        return ("2.4 GHz", (freq_mhz - 2407) // 5)
    if 5005 <= freq_mhz <= 5895:
        return ("5 GHz", (freq_mhz - 5000) // 5)
    if freq_mhz == 5935:
        return ("6 GHz", 2)
    if 5955 <= freq_mhz <= 7115:
        return ("6 GHz", (freq_mhz - 5950) // 5)
    return ("Unknown", 0)


def pearson_r(xs, ys):
    n = len(xs)
    if n < 2:
        return None
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0.0 or dy == 0.0:
        return None
    return num / (dx * dy)


def load_non_comment_csv(path):
    with open(path, "r", encoding="utf-8") as f:
        lines = [ln for ln in f if not ln.startswith("#") and ln.strip()]
    return list(csv.DictReader(lines))


def main():
    ap = argparse.ArgumentParser(description="Compare RadAir timeline vs AP iw survey CSV")
    ap.add_argument("--timeline", required=True, help="CSV from radair timeline --per-second --format csv")
    ap.add_argument("--ap-csv", required=True, help="CSV from scripts/ap_survey_logger.sh")
    ap.add_argument("--qbss", help="Optional CSV from radair qbss --format csv")
    ap.add_argument(
        "--offset-s",
        type=int,
        default=0,
        help="Integer seconds added to AP relative timestamp to align clocks (default: 0)",
    )
    ap.add_argument("--out", help="Optional aligned CSV output path")
    args = ap.parse_args()

    tl_rows = load_non_comment_csv(args.timeline)
    ap_rows = load_non_comment_csv(args.ap_csv)
    qbss_rows = load_non_comment_csv(args.qbss) if args.qbss else []

    ra_by_sec_ch = {}
    for r in tl_rows:
        sec = int(r["sec_idx"])
        ch = int(r["channel"])
        band = r["band"].strip()
        qbss_med = r.get("qbss_median_util_pct", "").strip()
        ra_by_sec_ch[(sec, band, ch)] = {
            "computed_util_pct": float(r["computed_util_pct"]),
            "qbss_median_util_pct": float(qbss_med) if qbss_med else None,
            "frames": int(r["frames"]),
        }

    # Normalize AP timestamps relative to the first timestamp in AP CSV unless timeline matches epoch.
    ap_ts_vals = [int(float(r["ts_unix_s"])) for r in ap_rows]
    ap_t0 = min(ap_ts_vals) if ap_ts_vals else 0

    ap_by_sec_ch = {}
    for r in ap_rows:
        d_act = int(r["d_active_ms"])
        if d_act <= 0:
            continue
        ts_raw = int(float(r["ts_unix_s"]))
        sec = (ts_raw - ap_t0) + args.offset_s
        freq = int(float(r["freq_mhz"]))
        band, ch = freq_to_channel(freq)
        if ch == 0:
            continue
        ap_by_sec_ch[(sec, band, ch)] = float(r["busy_pct"])

    qbss_by_sec_ch = {}
    min_qbss_ts = min((int(r["ts_us"]) for r in qbss_rows), default=0)
    for r in qbss_rows:
        rel_raw = (r.get("rel_ts_us") or "").strip()
        ts_us = int(rel_raw) if rel_raw else (int(r["ts_us"]) - min_qbss_ts)
        sec = ts_us // 1_000_000
        band = (r.get("band") or "").strip()
        ch = int(r["channel"])
        val = float(r["channel_util_pct"])
        qbss_by_sec_ch.setdefault((sec, band, ch), []).append(val)

    aligned = []
    for (sec, band, ch), ap_busy in sorted(ap_by_sec_ch.items()):
        ra = ra_by_sec_ch.get((sec, band, ch))
        if ra is None:
            continue
        comp = ra["computed_util_pct"]
        qbss_val = ra["qbss_median_util_pct"]
        if qbss_val is None and (sec, band, ch) in qbss_by_sec_ch:
            vals = qbss_by_sec_ch[(sec, band, ch)]
            qbss_val = sum(vals) / len(vals)
        aligned.append(
            {
                "sec_idx": sec,
                "band": band,
                "channel": ch,
                "radair_util_pct": comp,
                "ap_busy_pct": ap_busy,
                "diff_pp": comp - ap_busy,
                "qbss_util_pct": qbss_val,
                "frames": ra["frames"],
            }
        )

    print("# RadAir vs AP Survey Reference Alignment\n")
    print(f"- **Aligned (sec, channel) samples:** {len(aligned)} (offset={args.offset_s}s)")
    if aligned:
        xs = [a["radair_util_pct"] for a in aligned]
        ys = [a["ap_busy_pct"] for a in aligned]
        diffs = [a["diff_pp"] for a in aligned]
        mae = sum(abs(d) for d in diffs) / len(diffs)
        rmse = math.sqrt(sum(d * d for d in diffs) / len(diffs))
        signed = sum(diffs) / len(diffs)
        corr = pearson_r(xs, ys)
        corr_s = f"{corr:.4f}" if corr is not None else "n/a"
        print(
            f"- **RadAir vs AP Busy %:** signed_mean={signed:+.2f} pp | MAE={mae:.2f} pp | RMSE={rmse:.2f} pp | Pearson r={corr_s}"
        )
        qb_pairs = [
            (a["qbss_util_pct"], a["ap_busy_pct"])
            for a in aligned
            if a["qbss_util_pct"] is not None
        ]
        if qb_pairs:
            q_xs = [p[0] for p in qb_pairs]
            q_ys = [p[1] for p in qb_pairs]
            q_mae = sum(abs(x - y) for x, y in qb_pairs) / len(qb_pairs)
            q_corr = pearson_r(q_xs, q_ys)
            q_corr_s = f"{q_corr:.4f}" if q_corr is not None else "n/a"
            print(f"- **QBSS vs AP Busy % (n={len(qb_pairs)}):** MAE={q_mae:.2f} pp | Pearson r={q_corr_s}")

        print("\n| Sec | Band | Channel | RadAir Util % | AP Busy % | Diff (pp) | QBSS % | Frames |")
        print("| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for a in aligned[:20]:
            q_s = f"{a['qbss_util_pct']:.1f}%" if a["qbss_util_pct"] is not None else "n/a"
            print(
                f"| {a['sec_idx']} | {a['band']} | {a['channel']} | "
                f"{a['radair_util_pct']:.2f}% | {a['ap_busy_pct']:.2f}% | {a['diff_pp']:+.2f} | {q_s} | {a['frames']} |"
            )

    if args.out:
        out_dir = os.path.dirname(args.out)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(args.out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(
                f,
                fieldnames=[
                    "sec_idx",
                    "band",
                    "channel",
                    "radair_util_pct",
                    "ap_busy_pct",
                    "diff_pp",
                    "qbss_util_pct",
                    "frames",
                ],
            )
            w.writeheader()
            w.writerows(aligned)


if __name__ == "__main__":
    main()
