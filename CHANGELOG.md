# Changelog

All notable changes to Sentinel are documented in this file.

The format is based on Keep a Changelog, and this project uses semantic versioning.
Version `0.1.0` is reserved for the completed milestone 1 static preview described in
`docs/sentinel-architecture.md`. This package is not that release.

## [Unreleased]

### Added

- Local SQLite history listing, age-based pruning, and read-only retention
  preview. History listing also supports JSON output and a limit on the
  number of entries printed. Pruning does not modify scanned projects.
- Offline HTML reports with the optional HTML extra, including comparison
  against a saved baseline and summaries of resolved findings.
- Opt-in Semgrep local rules via `--semgrep-config` and full offline
  OSV-Scanner via `--osv-offline-db`; offline OSV never falls back to online.
- Optional internal Docker lifecycle with supervised cleanup. No ports are
  published. This does not enable dynamic scanning in the CLI.

### Fixed

- SQLite history prepares safely across concurrent processes and reads a saved
  report and its findings from a single snapshot.
- Report writes are private and atomic and cannot replace the history database
  or its sidecars. New history writes and scanner diagnostics redact likely
  secrets; old history is not silently rewritten.
- Static scans handle local read and manifest errors, bound reads of growing
  files, and keep reports encodable if a filesystem name is not valid UTF-8.
  Invalid explicit configuration is rejected.
- Tool failures and skips are visible in scanner status. Comparisons no longer
  infer resolution or novelty from incomplete scanner coverage. Invalid
  baselines fail before running a scan or creating history.
- Uncertain Docker cleanup is recorded as unconfirmed. Shutdown keeps cleanup
  workers available until the final cleanup jobs have been queued.

### Verification

- CI checks the wheel and source archive on Python 3.12 and 3.13, exercises
  base installs without Jinja2 or the Docker SDK, then installs the HTML
  extra and checks offline reports and comparisons on a synthetic fixture.

### Coverage limits

- The CLI runs static checks only. URL fetching, dynamic HTTP and API checks,
  and third-party scanner entry points are not available. There is no built-in
  automatic exploit verification or general framework-specific vulnerability
  coverage.
- A report reflects only the scanners that ran and the inputs they inspected.
  The [design matrix](docs/supported-tech.md) distinguishes planned coverage
  from items not planned in milestones 1–6.

## [0.0.1] - 2026-11-02

### Added

- Package skeleton under `src/sentinel`.
- `sentinel version`, which prints the package version and exits 0.
- Tests for that command.
- GitHub Actions workflow that runs pytest on Python 3.12 and 3.13 with no Docker service.

### Not included

- Project detection, static scanning, dynamic scanning, reports, and the Docker sandbox.
  Those remain specified and are not implemented.
