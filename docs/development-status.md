# Development status

Updated 2026-12-20. This is a snapshot, not a substitute for the
[architecture contract](sentinel-architecture.md) or the historical
[development log](development-log.md).

## Git and scope

- GitHub `develop`: `2f8a224` (merge of PR #27), which contains the
  consolidated defensive fixes.
- The follow-up local branch `fix/history-preparation-race` starts from that
  merged commit. It serializes history creation and schema preparation and
  reads a saved report and its findings from one SQLite snapshot. New finding
  records also apply redaction at the storage boundary; this does not
  rewrite existing history.
- Regression tests use temporary databases only. They exercise simultaneous
  new and legacy opens, lock contention across processes, and a saved report
  read during pruning. The same branch tests that read errors and parser limits
  do not crash a static scan, while invalid explicit config is refused. On POSIX,
  unrepresentable nested names no longer prevent valid UTF-8 reports.

## Verified capabilities

| Scope | Status |
| --- | --- |
| M1–M3 static workflow | Component detection, static scanner registry and reporting, SQLite history, offline HTML and scan comparison are present. External tools are optional; installed, executed and skipped are not interchangeable. |
| M4 / PR21–22 | Start-plan policy and Docker lifecycle are present. A daemon 404 after an uncertain create is not proof of absence. Shutdown stops admitting scans first and keeps workers alive until final cleanup jobs are queued. Unresolved resources remain unconfirmed. |
| Remaining M4 | CLI dynamic and URL execution remain unavailable. Docker smoke tests do not establish end-to-end HTTP safety or prove that every gateway or metadata service is unreachable. |
| M5 | The live API, authorization-boundary and rate checks in the architecture are not delivered. |
| M6 | Reporting, comparison, and history listing/pruning are partly delivered. Extension and release criteria are not complete. |

## Validation and release limitations

- Shutdown-fix validation on Python 3.13: 619 ordinary tests passed; the opt-in Docker test was skipped
  in that run and passed separately on Docker Engine 29.1.3.
- The shutdown regression reproduced the failure on `534bb8d` and passed with
  the fix. The real Docker smoke test left no Sentinel-managed test resource.
- Ruff and `git diff --check` passed. Both wheel and sdist installed into
  separate clean environments; the packaged `images.toml`, CLI entry point,
  and `image_references()` were verified.
- This is not a new remote CI result or a release. Python 3.12 was not
  independently rerun for the shutdown change. Permanent daemon failure can
  still prevent cleanup.

## Static release preflight

- The local release check passed on Python 3.12.16 and 3.13.7: 664 ordinary
  tests on each, plus separate opt-in Docker validation on the host.
- Both interpreters built and installed the wheel and source distribution.
  The installed CLI found a synthetic filename, generated JSON and HTML,
  and read SQLite history without running external scanners. The verifier
  also rejected an archive missing its report template.
- A separate local check ran actual Bandit 1.9.4 on one Python fixture and
  confirmed its finding appeared in the installed CLI's report. This
  does not certify OSV-Scanner or Trivy.
- A freshly installed wheel ran Semgrep 1.189.0 with a local rules file
  against a synthetic Python marker inside a network-isolated namespace.
  The offline run recorded the fixture finding. Semgrep version checking and
  telemetry are disabled by the adapter; tool errors and skips now retain
  their actual status in the invocation row.
- Trivy 0.77.0 is still refused. The official Trivy 0.76.2 archive matched
  its published digest, and the isolated installed CLI reported two
  misconfiguration findings in a synthetic Dockerfile using that version.
- OSV-Scanner 2.7.1 reported one synthetic advisory from an operator-supplied
  local cache in the offline fixture. An empty cache produced a failed
  scanner status and no OSV findings. This does not certify a real project,
  live advisory coverage, or database freshness.
- CI now calls the same distribution verifier on both Python versions.
  This branch has not been pushed, so these are local results, not
  a successful GitHub Actions run or a published release.

## Comparison follow-up

- An unmatched finding is not called new or resolved when its scanner did
  not fully run on the side where it is missing. Reports explain withheld
  classifications; observed matches still persist. This uses stored
  invocation status and requires no history schema migration.
- HTML now shows the baseline ID, new/resolved/persisting fingerprints,
  changes, and resolved finding summaries. The wheel and sdist smoke check
  removes a synthetic finding and verifies it is rendered as resolved by
  the installed CLI.
- A new scan validates its comparison baseline before starting scanners
  or saving history. A missing baseline does not create a database, and
  pruning during an active scan does not invalidate its loaded baseline.

## Base-package release check

- Each archive is installed without extras first. Markdown and JSON scans
  work without Jinja2 or the Docker SDK. An HTML request without its extra
  and an invalid comparison baseline are rejected without creating a
  report or history file. Then the same install adds the HTML extra and
  verifies rendered HTML and comparisons.

## Next step

The shutdown fix is integrated in PR #27. The architecture sequences the
rest of M4–M6 behind earlier work. Keep the CLI
static-only until a supported design and acceptance tests exist. Offline
reporting and other independent defensive work should stay separate from
any new live-target capability.
