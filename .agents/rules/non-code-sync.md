# Pre-push and pre-release non-code synchronization

Before every `git push` (and before cutting any `vX.Y.Z` tag), check that all non-code repository files match the current code, paths, CLI flags, packaging, and dependency state.

## 1. Sync checklist for every push

When code, CLI commands, packaging, or dependencies change, inspect and update these files as needed:

- `README.md`: platform support, workspace crate summaries, view descriptions, Filter DSL operators, CLI examples, and build commands.
- `docs/HARDWARE_MATRIX.md`: systemd install paths, `/etc/default/radair-sensor` environment variables, adapter verification status, and cross-compile steps.
- `docs/PERFORMANCE.md`, `docs/ACCURACY.md`, `docs/RELEASE_SIGNING.md`, and `fuzz/README.md`: verify every relative markdown link and `scripts/` command path exists in the repository.
- `packaging/radair-sensor.service`, `packaging/radair.desktop`, `.github/workflows/release.yml`, `start_radair.sh`, and `start_radair.cmd`: confirm binary paths (`/usr/bin/radair-sensor`), `Environment=` defaults, icon dimensions (`hicolor/512x512/apps`), and desktop launcher names match the docs.
- `THIRD_PARTY_NOTICES.md`: update package counts and registry scopes whenever `Cargo.lock` or `assets/oui_*` changes (`python3 scripts/license_audit.py`).
- `assets/oui_core.tsv`: confirm vendor entries use current `RadAir` naming and re-run `cargo test --locked --workspace` after edits.
- Local knowledge graph (`graphify-out/`): run `graphify update .` (or `graphify update . --force` after deletions) whenever code files change so the local graph stays current alongside the git hooks.

## 2. Extra sync checklist for version bumps and releases

When bumping `Cargo.toml` or preparing a `vX.Y.Z` release:

- Update `Cargo.toml`, `Cargo.lock` (only workspace crate versions unless dependencies intentionally changed), and `crates/radair/tests/golden/*`.
- Update `CHANGELOG.md` (`## [X.Y.Z]` entry and `[X.Y.Z]` compare URL), `SECURITY.md` supported version table, `.github/ISSUE_TEMPLATE/bug_report.yml` version placeholder, and `docs/TEST_REPORT.md` exact observed test counts and release fixes.
- Refresh `docs/screenshots/` (especially `17_modal_about_license.png` and any modified UI views) when running on a desktop session with display capture tools available; if headless/unavailable, note that explicitly before finishing.

## 3. Automated pre-push hygiene check

Run before pushing:

- Confirm every relative markdown link target in `README.md`, `docs/*.md`, `SECURITY.md`, `THIRD_PARTY_NOTICES.md`, `CONTRIBUTING.md`, and `fuzz/README.md` exists on disk.
- Check for stale version strings, removed script names, or old project names across `docs/`, `.github/`, `packaging/`, and `assets/`.
- Check strict ASCII, sentence-case headings, and `AGENTS.md` Rule 3 prose rules across modified markdown files.
