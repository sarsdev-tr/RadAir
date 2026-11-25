#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure Vendor-IE (0xDD) byte-mutation false-positive and true-positive rates."""

import argparse
import csv


def load_vendor_rows(path):
    with open(path, "r", encoding="utf-8") as f:
        lines = [ln for ln in f if not ln.startswith("#") and ln.strip()]
    return list(csv.DictReader(lines))


def summarize(rows):
    n = len(rows)
    mut = sum(1 for r in rows if r["has_mutation"].strip().lower() == "true")
    entropies = [float(r["entropy_bits"]) for r in rows] if rows else []
    high_ent = sum(1 for e in entropies if e > 6.5)
    mean_ent = (sum(entropies) / len(entropies)) if entropies else 0.0
    max_ent = max(entropies) if entropies else 0.0
    return {
        "streams": n,
        "mutating": mut,
        "high_entropy": high_ent,
        "mean_entropy": mean_ent,
        "max_entropy": max_ent,
    }


def main():
    ap = argparse.ArgumentParser(description="Compute Vendor-IE 0xDD false/true positive rates")
    ap.add_argument("--static", required=True, help="CSV from radair vendor-ie on static AP trace")
    ap.add_argument("--mutating", required=True, help="CSV from radair vendor-ie on mutating trace")
    args = ap.parse_args()

    st = summarize(load_vendor_rows(args.static))
    mt = summarize(load_vendor_rows(args.mutating))

    fpr = (st["mutating"] / st["streams"] * 100.0) if st["streams"] else 0.0
    tpr = (mt["mutating"] / mt["streams"] * 100.0) if mt["streams"] else 0.0

    print("# Vendor-IE (0xDD) Mutation Detection Precision Benchmark\n")
    print("| Split | Unique Streams | Flagged Mutating | Rate | High Entropy (>6.5) | Mean Entropy (b/B) | Max Entropy |")
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    print(
        f"| Static baseline (FP) | {st['streams']} | {st['mutating']} | {fpr:.2f}% FPR | "
        f"{st['high_entropy']} | {st['mean_entropy']:.2f} | {st['max_entropy']:.2f} |"
    )
    print(
        f"| Mutating trace (TP) | {mt['streams']} | {mt['mutating']} | {tpr:.2f}% TP rate | "
        f"{mt['high_entropy']} | {mt['mean_entropy']:.2f} | {mt['max_entropy']:.2f} |"
    )


if __name__ == "__main__":
    main()
