# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Parse sudoers user specifications, aliases, defaults, includes, comments, continuations, and escaped commas.
- Detect `NOPASSWD`, broad runas (`ALL`), all-command grants, dangerous binaries, and wildcard commands.
- Severity levels with `--min-severity` filtering and `--fail-on-findings` for CI use.
- Text and JSON reports.
- CLI entry point `sudoers-audit`.

[0.1.0]: https://github.com/noahv10fox-byte/sudoers-audit/releases/tag/v0.1.0
