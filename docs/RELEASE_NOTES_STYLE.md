# Release notes and changelog style guide

This guide defines the single format used across `CHANGELOG.md` and GitHub Releases in RadAir. It combines Keep a Changelog 1.1.0, user-first release notes, and the `blader/humanizer` anti-slop prose rules.

## Core structure

Every release entry in `CHANGELOG.md` follows newest-first order and uses the exact same two-layer structure:

1. Version header with ISO 8601 date: `## [X.Y.Z] - YYYY-MM-DD` (or `## [Unreleased]` for unreleased drafts).
2. `### Highlights`: 3 to 5 plain-language bullets written for operators and end users. Explain what problem was solved, what changed in visible behavior, and which platforms or workflows benefit, without requiring knowledge of internal struct or function names.
3. Technical sections in fixed order (include only sections that have entries):
   - `### Added`
   - `### Changed`
   - `### Deprecated`
   - `### Removed`
   - `### Fixed`
   - `### Security`
   - `### Hardware scope` (optional, used when physical hardware coverage or limits need explicit notice)
4. Reference comparison links at the bottom of `CHANGELOG.md` for every version tag (`[0.3.0]: https://github.com/sarsdev-tr/RadAir/compare/v0.2.2...v0.3.0`).

## Keep a Changelog and user-first rules

- Write for humans, not git parsers. Never paste raw commit titles or issue dumps.
- Lead with user value in `### Highlights` before listing crate, module, flag, or test names in the technical sections below.
- State breaking changes and CLI/format changes explicitly in `### Changed` with migration notes if existing scripts or flags change.
- Keep one flat bullet per logical change. Do not nest sub-bullets unless listing distinct sub-features in an initial major milestone.
- Treat `CHANGELOG.md` as the single source of truth. `.github/workflows/release.yml` extracts the matching `## [X.Y.Z]` section automatically during tagged releases.

## blader/humanizer prose rules

Apply these rules across `CHANGELOG.md`, `README.md`, `SECURITY.md`, and `docs/*.md`:

- Use strict ASCII characters only. Do not use Unicode dashes, curly quotes, or decorative symbols.
- Use sentence-case markdown headings (`### Highlights`, `### Hardware scope`, not `### Hardware Scope`).
- Never use em dashes, en dashes, or spaced double-hyphens (` -- `) in prose outside code spans. Use commas, parentheses, or split into two sentences.
- Never start bullet items with `- **Bold Label:**` lead-ins. Start directly with a concrete verb or subject (`Added ...`, `Fixed ...`, `Updated ...`).
- Never use reflexive triads (forcing three adjectives or nouns together for rhythm, like `fast, reliable, and secure`) or formulaic contrasts (`It is not just X, it is Y`, `Not only X, but also Y`).
- Never use hype adjectives or inflated significance (`game-changer`, `state-of-the-art`, `next-level`, `pivotal moment`, `future-proof`). State the measured fact instead.
- Ban stock AI filler verbs and nouns: `delve`, `robust`, `seamless`, `comprehensive`, `leverage`, `streamline`, `elevate`, `bolster`, `ensure`, `utilize`, `harness`, `landscape`, `underscore`, `testament`, `pivotal`, `crucial`, `vital`, `foster`, `intricate`, `tapestry`, `realm`, `beacon`, `showcase`, `navigate`.
- Keep tone direct and factual. Cite exact numbers, file paths, flags, and test counts only when directly verified.
