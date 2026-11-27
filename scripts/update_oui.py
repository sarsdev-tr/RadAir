#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline IEEE MA-L / MA-M / MA-S OUI CSV compiler for RadAir."""

import argparse
import csv
import io
import pathlib
import re
import struct
import sys
import urllib.request

IEEE_URLS = {
    "mal": "https://standards-oui.ieee.org/oui/oui.csv",
    "mam": "https://standards-oui.ieee.org/oui28/mam.csv",
    "mas": "https://standards-oui.ieee.org/oui36/oui36.csv",
}

LEGAL_SUFFIX_RE = re.compile(
    r",?\s*\b(?:Co\.?,?\s*Ltd\.?|Co\.?|Ltd\.?|Inc\.?|Corp\.?|Corporation|GmbH|LLC|S\.?A\.?|B\.?V\.?|AB|AG|Oy|Pvt\.?)\b\.?$",
    re.IGNORECASE,
)


def derive_short_name(full_name: str) -> str:
    clean = " ".join(full_name.replace("\t", " ").split())
    short = LEGAL_SUFFIX_RE.sub("", clean).strip(" ,.-")
    if not short:
        short = clean
    words = short.split()
    if len(words) > 3:
        short = " ".join(words[:3])
    return truncate_utf8(short, 48) or "Unknown"


def truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    out = encoded[:max_bytes]
    while out:
        try:
            return out.decode("utf-8")
        except UnicodeDecodeError:
            out = out[:-1]
    return ""


def parse_assignment_prefix(hex_str: str, expected_hex_len: int) -> bytes | None:
    cleaned = "".join(ch for ch in hex_str.strip() if ch in "0123456789abcdefABCDEF")
    if len(cleaned) != expected_hex_len:
        return None
    if expected_hex_len == 6:
        return bytes.fromhex(cleaned)
    if expected_hex_len == 7:
        return bytes.fromhex(cleaned[:6]) + bytes([(int(cleaned[6], 16) << 4) & 0xF0])
    if expected_hex_len == 9:
        return bytes.fromhex(cleaned[:8]) + bytes([(int(cleaned[8], 16) << 4) & 0xF0])
    return None


def load_csv_entries(
    raw_text: str, expected_hex_len: int, out_map: dict[bytes, tuple[str, str]]
) -> int:
    count = 0
    reader = csv.DictReader(io.StringIO(raw_text))
    for row in reader:
        assignment = (
            row.get("Assignment")
            or row.get("assignment")
            or row.get("Registry")
            or ""
        )
        # IEEE CSV header guarantees Assignment + Organization Name; guard blank rows
        org = (
            row.get("Organization Name")
            or row.get("organization name")
            or row.get("Organization")
            or ""
        ).strip()
        prefix = parse_assignment_prefix(assignment, expected_hex_len)
        if prefix is None or not org:
            continue
        full = truncate_utf8(" ".join(org.replace("\t", " ").split()), 255)
        short = truncate_utf8(derive_short_name(full), 255)
        if not short or not full:
            continue
        out_map[prefix] = (short, full)
        count += 1
    return count


def format_prefix_tsv(prefix: bytes) -> str:
    if len(prefix) == 3:
        return ":".join(f"{b:02X}" for b in prefix)
    if len(prefix) == 4:
        return f"{prefix[0]:02X}:{prefix[1]:02X}:{prefix[2]:02X}:{prefix[3]:02X}/28"
    if len(prefix) == 5:
        return (
            f"{prefix[0]:02X}:{prefix[1]:02X}:{prefix[2]:02X}:"
            f"{prefix[3]:02X}:{prefix[4]:02X}/36"
        )
    raise ValueError(f"Unexpected prefix length {len(prefix)}")


def encode_roui_bin(
    mal: dict[bytes, tuple[str, str]],
    mam: dict[bytes, tuple[str, str]],
    mas: dict[bytes, tuple[str, str]],
) -> bytes:
    vendor_to_id: dict[tuple[str, str], int] = {}
    vendors: list[tuple[str, str]] = []

    def get_vid(pair: tuple[str, str]) -> int:
        vid = vendor_to_id.get(pair)
        if vid is None:
            if len(vendors) >= 65536:
                raise ValueError("Vendor table exceeds ROUI u16 capacity (65535).")
            vid = len(vendors)
            vendor_to_id[pair] = vid
            vendors.append(pair)
        return vid

    mal_rows = sorted((p, get_vid(v)) for p, v in mal.items())
    mam_rows = sorted((p, get_vid(v)) for p, v in mam.items())
    mas_rows = sorted((p, get_vid(v)) for p, v in mas.items())

    blob = bytearray()
    offsets = bytearray()
    for short, full in vendors:
        sb = short.encode("utf-8")[:255]
        fb = full.encode("utf-8")[:255]
        offsets.extend(struct.pack("<I", len(blob)))
        blob.append(len(sb))
        blob.extend(sb)
        blob.append(len(fb))
        blob.extend(fb)

    buf = bytearray()
    if not mam_rows and not mas_rows:
        buf.extend(struct.pack("<4sIII", b"ROUI", 1, len(mal_rows), len(vendors)))
    else:
        buf.extend(
            struct.pack(
                "<4sIIIII",
                b"ROUI",
                2,
                len(mal_rows),
                len(mam_rows),
                len(mas_rows),
                len(vendors),
            )
        )

    for p, vid in mal_rows:
        buf.extend(p)
        buf.extend(struct.pack("<H", vid))
    for p, vid in mam_rows:
        buf.extend(p)
        buf.extend(struct.pack("<H", vid))
    for p, vid in mas_rows:
        buf.extend(p)
        buf.extend(struct.pack("<H", vid))

    buf.extend(offsets)
    buf.extend(blob)
    return bytes(buf)


def fetch_csv(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "RadAir-OUI-Updater/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="replace")


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Compile IEEE MA-L / MA-M / MA-S CSV files into ROUI binary/TSV."
    )
    ap.add_argument("--oui-csv", type=pathlib.Path, help="Local IEEE MA-L oui.csv path")
    ap.add_argument("--mam-csv", type=pathlib.Path, help="Local IEEE MA-M mam.csv path")
    ap.add_argument("--mas-csv", type=pathlib.Path, help="Local IEEE MA-S oui36.csv path")
    ap.add_argument("--fetch", action="store_true", help="Download missing CSVs from ieee.org")
    ap.add_argument("--out-bin", type=pathlib.Path, help="Output ROUI binary path")
    ap.add_argument("--out-tsv", type=pathlib.Path, help="Optional output TSV override path")
    args = ap.parse_args()

    if not any([args.oui_csv, args.mam_csv, args.mas_csv, args.fetch]):
        ap.error("Provide at least one --oui-csv / --mam-csv / --mas-csv or pass --fetch.")
    if not args.out_bin and not args.out_tsv:
        ap.error("Specify --out-bin and/or --out-tsv.")

    mal: dict[bytes, tuple[str, str]] = {}
    mam: dict[bytes, tuple[str, str]] = {}
    mas: dict[bytes, tuple[str, str]] = {}

    sources = [
        ("mal", args.oui_csv, 6, mal),
        ("mam", args.mam_csv, 7, mam),
        ("mas", args.mas_csv, 9, mas),
    ]
    for key, csv_path, hex_len, target in sources:
        text = None
        if csv_path is not None:
            text = csv_path.read_text(encoding="utf-8", errors="replace")
        elif args.fetch:
            print(f"Fetching {IEEE_URLS[key]}...", file=sys.stderr)
            text = fetch_csv(IEEE_URLS[key])
        if text is not None:
            load_csv_entries(text, hex_len, target)

    if args.out_bin is not None:
        args.out_bin.parent.mkdir(parents=True, exist_ok=True)
        payload = encode_roui_bin(mal, mam, mas)
        args.out_bin.write_bytes(payload)
        print(
            f"Wrote {args.out_bin} ({len(payload)} bytes; MA-L={len(mal)}, MA-M={len(mam)}, MA-S={len(mas)})."
        )

    if args.out_tsv is not None:
        args.out_tsv.parent.mkdir(parents=True, exist_ok=True)
        lines = []
        for table in (mal, mam, mas):
            for p, (short, full) in sorted(table.items()):
                lines.append(f"{format_prefix_tsv(p)}\t{short}\t{full}\n")
        args.out_tsv.write_text("".join(lines), encoding="utf-8")
        print(f"Wrote {args.out_tsv} ({len(lines)} lines).")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
