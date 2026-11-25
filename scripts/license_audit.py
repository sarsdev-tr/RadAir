#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline SPDX license compliance auditor for RadAir dependencies."""

import argparse
import collections
import json
import re
import subprocess
import sys

ALLOWED_LICENSES = {
    "MIT",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "0BSD",
    "ISC",
    "Zlib",
    "MPL-2.0",
    "LGPL-2.1-or-later",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "CC0-1.0",
    "BSL-1.0",
    "Unlicense",
    "OFL-1.1",
    "Ubuntu-font-1.0",
}

EXPECTED_WORKSPACE_LICENSE = "GPL-3.0-or-later"


def split_license_tokens(expr: str) -> list[str]:
    """Splits an SPDX-like expression into atomic license identifiers."""
    cleaned = expr.replace("(", " ").replace(")", " ").replace("/", " OR ")
    parts = re.split(r"\s+(?:OR|AND)\s+", cleaned.strip())
    return [p.strip() for p in parts if p.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit RadAir workspace and third-party crate licenses."
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="Emit a Markdown summary table of third-party licenses.",
    )
    args = parser.parse_args()

    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        print(f"cargo metadata failed: {proc.stderr.strip()}", file=sys.stderr)
        return 1

    meta = json.loads(proc.stdout)
    workspace_ids = set(meta.get("workspace_members", []))

    ws_failures = []
    dep_failures = []
    expr_counts: collections.Counter[str] = collections.Counter()
    special_notes = []

    for pkg in meta.get("packages", []):
        name = pkg.get("name", "<unknown>")
        version = pkg.get("version", "?")
        lic = pkg.get("license")
        if pkg.get("id") in workspace_ids:
            if lic != EXPECTED_WORKSPACE_LICENSE:
                ws_failures.append((name, lic))
            continue

        if not lic:
            dep_failures.append((name, version, "NONE"))
            continue

        expr_counts[lic] += 1
        tokens = split_license_tokens(lic)
        disallowed = [tok for tok in tokens if tok not in ALLOWED_LICENSES]
        if disallowed:
            dep_failures.append((name, version, f"{lic} (disallowed: {disallowed})"))
        if any(t in lic for t in ("OFL-1.1", "Ubuntu-font-1.0", "LGPL")):
            special_notes.append((name, version, lic))

    if args.markdown:
        print("| License Expression | Crate Count |")
        print("| :--- | :---: |")
        for expr, count in sorted(expr_counts.items()):
            print(f"| `{expr}` | {count} |")
    else:
        print(
            f"Workspace crates verified ({EXPECTED_WORKSPACE_LICENSE}): "
            f"{len(workspace_ids) - len(ws_failures)}/{len(workspace_ids)}"
        )
        print(
            f"Third-party packages audited: {sum(expr_counts.values())} "
            f"across {len(expr_counts)} distinct license expressions"
        )
        for name, ver, lic in sorted(special_notes):
            print(f"  Notice: {name} {ver} ({lic})")

    if ws_failures or dep_failures:
        for name, lic in ws_failures:
            print(
                f"FAIL workspace crate {name}: license={lic!r} "
                f"(expected {EXPECTED_WORKSPACE_LICENSE})",
                file=sys.stderr,
            )
        for name, ver, detail in dep_failures:
            print(f"FAIL dependency {name} {ver}: {detail}", file=sys.stderr)
        return 1

    if not args.markdown:
        print("LICENSE AUDIT PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
