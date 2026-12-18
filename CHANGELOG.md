# Changelog

All notable changes to this project are documented in this file.

## [0.2.0] - 2026-12-18

### Added

- Added `sudo -l` output parsing with automatic format detection and `--input-format`.
- Added `unsafe_defaults` and `setenv_tag` rules.
- Added recursive `Cmnd_Alias` expansion with a cycle guard.
- Added common CI gate: `--format text|json|sarif`, `--fail-on`, `--min-severity`, `--ignore`, `--baseline`/`--write-baseline`.

### Changed

- Raised the coverage gate to 90% branch coverage and added gate, fuzz, and edge-case tests.
- Updated README with new input formats, gate options, a real output example, and declared limits.

## [0.1.0] - 2026-12-16

Initial release.

[0.2.0]: https://github.com/noahv10fox-byte/sudoers-audit/releases/tag/v0.2.0
[0.1.0]: https://github.com/noahv10fox-byte/sudoers-audit/releases/tag/v0.1.0
