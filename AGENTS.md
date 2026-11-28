# RadAir repository and release rules

These rules apply to all coding agents and contributors working in this repository.

## 1. Atomic Conventional Commits

- Never bundle multiple unrelated fixes, refactorings, version bumps, and documentation updates into a single mega-commit.
- Split work into small, single-purpose commits that each compile and pass tests on their own so `git bisect` and `git revert` remain usable.
- Format commit messages with Conventional Commits: `<type>(<scope>): <imperative summary>` (under 72 characters on the subject line).
  - Common types: `fix`, `feat`, `refactor`, `perf`, `test`, `docs`, `ci`, `chore`.
  - Common scopes: `core`, `capture`, `oui`, `cli`, `gui`, `sensor`, `release`, `rules`.
- Example sequence for a multi-part session:
  1. `fix(capture): fall back to pkexec when sudoers has unrelated NOPASSWD rules`
  2. `fix(sensor): return error on capture disconnect after first interval`
  3. `refactor(core): share visit_capture_reader across offline and merge readers`
  4. `docs(release): update changelog and test report for v0.2.2`
  5. `chore(release): bump workspace version to 0.2.2`

## 2. Release cadence and tag immutability

- Do not bump crate versions in `Cargo.toml` or create a new git tag (`vX.Y.Z`) unless the user explicitly asks to cut a release.
- Accumulate ordinary bug fixes, refactorings, and test additions as atomic commits on `main` (or a feature branch) until a release is requested.
- Once a release tag (`vX.Y.Z`) is pushed and published on GitHub, treat that tag as immutable. Never move, delete, or force-push an existing release tag, because doing so invalidates published `SHA256SUMS.txt` hashes and GitHub SLSA build provenance attestations.
- If documentation, release notes, or CI workflows need adjustments after a tag is published, commit those updates as normal `docs(...)` or `ci(...)` commits on `main`. If the text shown on a published GitHub Release page needs updating, update the release body via the GitHub Releases API instead of re-tagging.

## 3. Single-source changelog and user-first release notes

- Follow [`docs/RELEASE_NOTES_STYLE.md`](docs/RELEASE_NOTES_STYLE.md) for all entries in `CHANGELOG.md` and documentation prose.
- `CHANGELOG.md` is the canonical source for release notes. `.github/workflows/release.yml` automatically extracts the matching `## [X.Y.Z]` section from `CHANGELOG.md` when no `docs/RELEASE_NOTES_vX.Y.Z.md` file exists. Do not create new `docs/RELEASE_NOTES_v*.md` files for future versions unless the user explicitly requests a standalone file.
- Write every release entry in two layers:
  1. `### Highlights`: 3 to 5 plain-language bullets explaining what changed from an operator or end-user perspective (problems solved, visible behavior changes, platform impact) without requiring the reader to know internal function or struct names.
  2. `### Added`, `### Changed`, `### Deprecated`, `### Removed`, `### Fixed`, `### Security` (in that fixed order, omitting empty sections): concise technical bullets naming the affected crates, functions, flags, and regression tests for contributors.
- Follow the `blader/humanizer` writing rules across all English prose (`CHANGELOG.md`, `README.md`, `SECURITY.md`, `docs/*.md`):
  - Strict ASCII characters only.
  - Sentence-case markdown headings.
  - No em dashes, en dashes, or spaced double-hyphens (` -- `) in prose outside code spans.
  - No `- **Bold Label:**` lead-ins on bullet items in newly written prose.
  - No stock AI filler words (`delve`, `robust`, `seamless`, `comprehensive`, `leverage`, `streamline`, `elevate`, `bolster`, `ensure`, `utilize`, `harness`, `landscape`, `underscore`, `testament`, `pivotal`, `crucial`, `vital`, `foster`, `intricate`, `tapestry`, `realm`, `beacon`, `showcase`, `navigate`).

## 4. Verification and credential safety

- Before pushing code changes, run:
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`
  - `cargo clippy --locked --workspace --target x86_64-pc-windows-gnu -- -D warnings`
  - `cargo check --locked -p radair --no-default-features --bin radair-sensor` (native and `x86_64-pc-windows-gnu`)
  - `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps`
  - `python3 scripts/license_audit.py`
  - `cargo test --locked --workspace`
- Never echo, print, or log git remote URLs or personal access tokens. Run push and API commands with `set +x` and scrub any `https://[^@]+@` pattern from stderr.

## 5. Non-code synchronization before every push

- Follow [`.agents/rules/non-code-sync.md`](.agents/rules/non-code-sync.md) before every `git push` and release bump so documentation, packaging units, workflow asset paths, issue templates, golden baselines, and OUI/license notices stay aligned with the codebase.

## 6. Knowledge graph queries and updates (graphify)

- When `graphify-out/graph.json` exists, query it first for architecture, call-flow, impact, or dependency questions before grepping or reading broad source files (`graphify query "<question>"`, `graphify path "<A>" "<B>"`, `graphify explain "<concept>"`, `graphify affected "<symbol>"`, `graphify god-nodes`). Include this rule in code-exploration subagent prompts as well.
- Read raw source files only for the specific files and line ranges located by the graph or needed for editing. Read `graphify-out/GRAPH_REPORT.md` only for broad architecture overviews.
- If `graphify-out/graph.json` does not exist on a fresh clone, initialize it locally with `graphify extract . --code-only --cargo`.
- After modifying, adding, or deleting source files in any session, run `graphify update .` (AST-only, no LLM calls). Use `graphify update . --force` after refactors that delete symbols and lower the node count.
- Keep `graphify-out/` local (ignored via `.gitignore`); never commit generated graph files.
