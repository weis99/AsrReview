# Changelog

This project follows [Semantic Versioning](https://semver.org).

## Unreleased

First version, planned as 0.1.0.

- `Get-AsrEvent` reads ASR events from `.evtx` files, the local log or an advanced hunting CSV.
- `Get-AsrExclusionCandidate` groups events into narrow per-rule exclusions.
- `Test-AsrExclusion` checks existing exclusions for broad, invalid, duplicate and covered entries.
- `Export-AsrReport` writes the results to one HTML file.
