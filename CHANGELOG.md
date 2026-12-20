# Changelog

All notable changes to Sentinel are documented in this file.

The format is based on Keep a Changelog, and this project uses semantic versioning.
Version `0.1.0` is reserved for the completed milestone 1 static preview described in
`docs/sentinel-architecture.md`. This package is not that release.

## [Unreleased]

- Keep history listing read-only and prevent report output from replacing SQLite history sidecars.
- Serialize concurrent SQLite history initialization and migration so one process cannot discard another's pending database copy.
- Load a saved report from one SQLite snapshot so a concurrent prune cannot produce incomplete findings.
- Redact quoted secret assignments, escaped and truncated excerpts, and finding text written directly to history.
- Mask likely secrets in scanner diagnostics and omit raw scanner exception text and source lines from debug tracebacks.
- Keep the static scan running after a file read or manifest parsing failure, record skipped non-UTF-8 content, and bound reads of files that grow mid-scan. Invalid explicit configuration is instead refused with a normal CLI error.

- Report unrepresentable filesystem names without breaking UTF-8 reports; skip optional external tools when detection cannot inspect those paths.

- Verify both release archives with isolated installs, packaged asset checks, and an offline CLI smoke test on the CI Python matrix.

- Report failures and skips from static scanner adapters instead of labeling every attempted scan as successful.
- Expose the documented opt-in `--semgrep-config` flag for an operator-owned local rules file outside the scan target. Disable Semgrep network version checks and telemetry on both probe and scan.

- Add opt-in full offline OSV-Scanner with an explicit external local cache, without an online fallback.

### Added

- Local scan history listing and explicit age-based pruning. Prune deletes old
  reports and their findings atomically and does not modify scanned projects.
- Read-only preview of history pruning and private, atomic report file writes.
- Offline HTML output for static scans and saved reports with the optional HTML extra.
- Optional Docker lifecycle support for an internal bridge, restricted container,
  and supervised cleanup. The runner fails closed if Docker does not report
  both isolated gateway modes. No ports are published.

### Coverage limits

- The command-line scanner runs static checks only. URL checks and dynamic HTTP
  scanning are specified, not implemented. There is
  no built-in automatic exploit verification. Framework-specific coverage is
  limited to the checks listed in [the support matrix](docs/supported-tech.md).
- The [support matrix](docs/supported-tech.md) distinguishes planned coverage
  from items not planned in milestones 1–6. A scan can only report results from
  the scanners that actually ran.

## [0.0.1] - 2026-11-02

### Added

- Package skeleton under `src/sentinel`.
- `sentinel version`, which prints the package version and exits 0.
- Tests for that command.
- GitHub Actions workflow that runs pytest on Python 3.12 and 3.13 with no Docker service.

### Not included

- Project detection, static scanning, dynamic scanning, reports, and the Docker sandbox.
  Those remain specified and are not implemented.
