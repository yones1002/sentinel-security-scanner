# Development status

Updated 2026-12-20. This is a snapshot, not a substitute for the
[architecture contract](sentinel-architecture.md) or the historical
[development log](development-log.md).

## Git and scope

- GitHub `develop`: `8b6e48e` at the last read-only check.
- Local `develop`: `534bb8d`, the uncertain-resource cleanup change.
- Last reviewed implementation: `303aa4e`, on the local
  `fix/pr22-shutdown-cleanup` branch. Neither local fix is published.
- The consolidated integration change also includes the local storage fixes
  (`96327c5`) and cache ignore (`dcdf26c`). The history list is read-only,
  and report exports cannot replace the SQLite history database or its
  journal, recovery, or migration files.
- The integration starts at GitHub's `develop` tip and does not include the
  generated cache from the local development commit.

## Verified capabilities

| Scope | Status |
| --- | --- |
| M1–M3 static workflow | Component detection, static scanner registry and reporting, SQLite history, offline HTML and scan comparison are present. External tools are optional; installed, executed and skipped are not interchangeable. |
| M4 / PR21–22 | Start-plan policy and Docker lifecycle are present. A daemon 404 after an uncertain create is not proof of absence. Shutdown stops admitting scans first and keeps workers alive until final cleanup jobs are queued. Unresolved resources remain unconfirmed. |
| Remaining M4 | CLI dynamic and URL execution remain unavailable. Docker smoke tests do not establish end-to-end HTTP safety or prove that every gateway or metadata service is unreachable. |
| M5 | The live API, authorization-boundary and rate checks in the architecture are not delivered. |
| M6 | Reporting, comparison, and history listing/pruning are partly delivered. Extension and release criteria are not complete. |

## Validation and release limitations

- Python 3.13: 619 ordinary tests passed; the opt-in Docker test was skipped
  in that run and passed separately on Docker Engine 29.1.3.
- The shutdown regression reproduced the failure on `534bb8d` and passed with
  the fix. The real Docker smoke test left no Sentinel-managed test resource.
- Ruff and `git diff --check` passed. Both wheel and sdist installed into
  separate clean environments; the packaged `images.toml`, CLI entry point,
  and `image_references()` were verified.
- This is not a new remote CI result or a release. Python 3.12 was not
  independently rerun for the shutdown change. Permanent daemon failure can
  still prevent cleanup.

## Next step

The shutdown fix is on a local branch awaiting owner integration. The
architecture sequences the rest of M4–M6 behind earlier work. Keep the CLI
static-only until a supported design and acceptance tests exist. Offline
reporting and other independent defensive work should stay separate from
any new live-target capability.
