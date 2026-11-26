#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline SPDX license compliance auditor for RadAir dependencies."""

import argparse
import collections
import json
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


def _tokenize_spdx(expr: str) -> list[tuple[str, str]]:
    """Tokenizes an SPDX license expression, keeping `<LIC> WITH <EXC>` as one identifier."""
    spaced = expr.replace("(", " ( ").replace(")", " ) ").replace("/", " / ")
    words = spaced.split()
    tokens: list[tuple[str, str]] = []
    i = 0
    op_or_delim = {"(", ")", "/", "OR", "AND", "WITH"}
    while i < len(words):
        w = words[i]
        if w == "(":
            tokens.append(("LPAREN", "("))
            i += 1
        elif w == ")":
            tokens.append(("RPAREN", ")"))
            i += 1
        elif w in ("OR", "/"):
            tokens.append(("OR", "OR"))
            i += 1
        elif w == "AND":
            tokens.append(("AND", "AND"))
            i += 1
        elif w == "WITH":
            tokens.append(("INVALID", w))
            i += 1
        elif (
            i + 2 < len(words)
            and words[i + 1] == "WITH"
            and words[i + 2] not in op_or_delim
        ):
            tokens.append(("IDENT", f"{w} WITH {words[i + 2]}"))
            i += 3
        else:
            tokens.append(("IDENT", w))
            i += 1
    return tokens


def evaluate_spdx_expression(expr: str, allowed: set[str] | None = None) -> bool:
    """Evaluates boolean SPDX expressions (`OR`, `/`, `AND`, parens) against allowlist."""
    allow = ALLOWED_LICENSES if allowed is None else allowed
    tokens = _tokenize_spdx(expr)
    if not tokens:
        return False
    pos = [0]

    def parse_or() -> bool | None:
        left = parse_and()
        if left is None:
            return None
        while pos[0] < len(tokens) and tokens[pos[0]][0] == "OR":
            pos[0] += 1
            right = parse_and()
            if right is None:
                return None
            left = left or right
        return left

    def parse_and() -> bool | None:
        left = parse_primary()
        if left is None:
            return None
        while pos[0] < len(tokens) and tokens[pos[0]][0] == "AND":
            pos[0] += 1
            right = parse_primary()
            if right is None:
                return None
            left = left and right
        return left

    def parse_primary() -> bool | None:
        if pos[0] >= len(tokens):
            return None
        kind, val = tokens[pos[0]]
        if kind == "LPAREN":
            pos[0] += 1
            inner = parse_or()
            if inner is None or pos[0] >= len(tokens) or tokens[pos[0]][0] != "RPAREN":
                return None
            pos[0] += 1
            return inner
        if kind == "IDENT":
            pos[0] += 1
            return val in allow
        return None

    result = parse_or()
    return result is True and pos[0] == len(tokens)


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
        ["cargo", "metadata", "--format-version", "1", "--offline", "--locked"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        proc = subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked"],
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
        if not evaluate_spdx_expression(lic):
            disallowed = [
                val
                for kind, val in _tokenize_spdx(lic)
                if kind in ("IDENT", "INVALID") and val not in ALLOWED_LICENSES
            ]
            detail = f"{lic} (disallowed: {disallowed})" if disallowed else lic
            dep_failures.append((name, version, detail))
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
