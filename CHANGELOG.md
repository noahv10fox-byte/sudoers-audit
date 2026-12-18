# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-18

### Added

- Added normalized JSON export parsing (`--input-format json`) with validation and malformed-record accounting.
- Added `nopasswd_all_commands` and `sudoedit_wildcard` rules, expanded dangerous binaries, and added more loader environment tokens.
- Added `--config` JSON settings (`ignore`, `min_severity`, `fail_on`, `severity_overrides`, `correlate`) and `--correlate` cross-finding correlation.
- Added severity summary trailer in text output and documented exit codes 0/1/2.

### Changed

- Added gate tests for external config, correlations, severity overrides, and exit codes; all repositories stay above 90% branch coverage.
- Updated README with new formats, rules, config examples, and declared limits.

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

[0.3.0]: https://github.com/noahv10fox-byte/sudoers-audit/releases/tag/v0.3.0
[0.2.0]: https://github.com/noahv10fox-byte/sudoers-audit/releases/tag/v0.2.0
[0.1.0]: https://github.com/noahv10fox-byte/sudoers-audit/releases/tag/v0.1.0
