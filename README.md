# Sentinel

Sentinel is a local defensive security scanner for project trees the operator owns or is authorized to inspect. This build performs static scans. Without external binaries, the built-in surface scanner detects selected sensitive filenames and deployment-file literals; stack detection identifies components. A match is an observation, not proof of exploitability. Sentinel does not claim general SQL injection, XSS, RCE, or authentication-flaw coverage. Dynamic scanning and URL fetching are `specified, not implemented`.

## Current commands

- `sentinel version` prints the package version.
- `sentinel detect PATH` lists detected components.
- `sentinel plugins list` shows registered scanners and their availability.
- `sentinel scan PATH` runs a static scan and prints Markdown by default. `--format json`, `--output PATH`, `--fail-on SEVERITY`, and `--strict-tools` are supported.
- `sentinel scan PATH --history` saves the scan in local SQLite history. `sentinel scan PATH --compare SCAN_ID` compares the new report with a stored baseline.
- JSON, Markdown, and offline HTML can display scan comparisons.
- Comparisons do not label an unmatched finding new or resolved unless its scanner ran successfully on the side where the finding is missing. Check the limitations in the report; changed scan inputs or rules can still affect the result.
- `sentinel report --scan-id ID` loads a stored report. `--compare OTHER_ID`, `--format json`, and `--output PATH` are supported.
- `sentinel history list` prints stored scan IDs, UTC start times, targets, and finding counts.
- `sentinel history prune --older-than DAYS` permanently deletes stored scans (and their findings) strictly older than the requested age. It does not modify scanned projects.
- Add `--dry-run` to see how many scans would be deleted without modifying the history database.

`--dynamic`, `--all`, and `--url` do not perform a scan in this build. Install `sentinel[html]` to use `--format html` with `scan` or `report`. HTML reports escape report text and work offline without external assets. The [example HTML report](docs/examples/monorepo-report.html) comes from an actual synthetic fixture scan.

Reports written with `--output` are saved as private files. An existing report is replaced only after the new report has been written successfully. Symlinks, directories, and the history database are refused as output destinations.

## Install and optional tools

Python 3.12 or newer is required. Core Python dependencies are Pydantic and Typer.

```bash
python -m pip install .
# For development and HTML renderer tests:
python -m pip install -e ".[dev]"
# For HTML output, including from the CLI:
python -m pip install ".[html]"
```

Semgrep, OSV-Scanner, Trivy, and Bandit are optional **external binaries**, not Python dependencies of Sentinel. Semgrep also needs a local ruleset. Supply your own file outside the target with `sentinel scan PATH --semgrep-config /path/to/local-rules.yml`. Rules are not enabled automatically. An unavailable or skipped tool reduces actual scan coverage; inspect each report's executed scanners, skipped scanners, and limitations. `--strict-tools` makes selected tool failures affect the exit code. The built-in surface scanner still works without those binaries.

For OSV-Scanner, opt into the tool's full offline mode with
`sentinel scan PATH --osv-offline-db /path/to/osv-cache`. The cache must be
outside the target and already contain the applicable
[OSV offline database](https://google.github.io/osv-scanner/usage/offline-mode/).
This option does not download a database or fall back to online scanning.
It applies to OSV-Scanner only, not the network policy of other tools.

## Design support matrix

This is the design-contract matrix from [the architecture](docs/sentinel-architecture.md#support-matrix), copied also to [supported technologies](docs/supported-tech.md). Its status words describe planned coverage and do not say that the checks are available today. Universal checks are listed separately from framework-specific analyzers:

- Surface filename and literal rules, milestone 1, one root scan: `sentinel.surface.env-file`, `sentinel.surface.private-key-filename`, `sentinel.surface.vcs-metadata`, `sentinel.surface.compose-docker-sock`, `sentinel.surface.compose-privileged`, `sentinel.surface.k8s-host-network`, `sentinel.surface.world-writable`. `sentinel.surface.wp-config-in-tree` is the WordPress row, not this list.
- Semgrep, milestone 1, one root scan, only when the operator has a local config. It is not a per-framework analyzer.
- OSV-Scanner, milestone 2, lockfile advisories for the whole tree. CVE values are copied from tool output only.
- Trivy misconfig, milestone 2, whole tree. It does not set `cve`.
- Origin-level dynamic checks, not tied to a framework: admission-classified passive HTTP in milestone 4 (headers, cookie flags, one CORS GET, the fixed path list), then OpenAPI safe-method operations, the configured auth-boundary list, and the bounded rate-limit observation in milestone 5. A row below says "origin-level only" when those checks can run because a start plan or `--url` exists. It does not mean the framework has its own dynamic analyzer.

| Row | Detection | Static checks | Dynamic start | Dynamic checks | Status today |
| --- | --- | --- | --- | --- | --- |
| Laravel | Milestone 1: `composer.json` key `laravel/framework` and `artisan`. specified, not implemented. | None beyond the universal surface scanner. specified, not implemented. | Milestone 4 allowlist when `artisan` and `vendor/` both exist: `php artisan serve`. specified, not implemented. | No Laravel-specific dynamic check. Origin-level checks apply only if that plan starts. specified, not implemented. | specified, not implemented |
| WordPress | Milestone 1: `wp-config.php`, `wp-settings.php`, or both `wp-includes/` and `wp-content/`. specified, not implemented. | `sentinel.surface.wp-config-in-tree` only (filename, secrets not read). specified, not implemented. | not planned in milestones 1–6. | not planned in milestones 1–6. | specified, not implemented |
| Plain PHP | Milestone 1, and only `wp-content/plugins/<one segment>` when no core marker matches that directory or an ancestor. A directory that merely contains `.php` is not a component. specified, not implemented. | None beyond the universal surface scanner. specified, not implemented. | not planned in milestones 1–6. | not planned in milestones 1–6. | specified, not implemented |
| Go | Milestone 1: `go.mod`, kind `application`, no framework enum. specified, not implemented. | None beyond the universal surface scanner. No Go analyzer. specified, not implemented. | not planned in milestones 1–6. `build_spec` rejects `tmpfs_exec`. | not planned in milestones 1–6. | specified, not implemented |
| Django | Milestone 1: `manage.py` or a manifest dependency named `django`. specified, not implemented. | None beyond the universal surface scanner. That surface coverage is specified, not implemented. Bandit, when it runs, is the plain-Python fallback, not a Django rule pack. A Django rule pack is not planned in milestones 1–6. | not planned in milestones 1–6. | not planned in milestones 1–6. | specified, not implemented |
| Flask | Milestone 1: manifest dependency named `flask`. specified, not implemented. | None beyond the universal surface scanner. specified, not implemented. | Milestone 1 planner and milestone 4 runner when the `ast` rule finds one module-level `Flask()` assignment. specified, not implemented. | No Flask-specific dynamic check. Origin-level checks apply only if that plan starts. specified, not implemented. | specified, not implemented |
| FastAPI | Milestone 1: manifest dependency named `fastapi`. specified, not implemented. | None beyond the universal surface scanner. specified, not implemented. | Milestone 1 planner and milestone 4 runner when the `ast` rule finds one module-level `FastAPI()` assignment. specified, not implemented. | No FastAPI-specific dynamic check. Origin-level checks apply only if that plan starts. specified, not implemented. | specified, not implemented |
| Plain Python | Milestone 1: `pyproject.toml`, `requirements.txt`, `setup.py`, or `Pipfile`, frameworks empty. specified, not implemented. | Bandit fallback, milestone 2, only when Semgrep did not run. That is the Python fallback, not a framework analyzer. specified, not implemented. | Only when the `ast` rule matches Flask or FastAPI in that component (see those rows). That plan is specified, not implemented. Otherwise not planned in milestones 1–6. | No Python-specific dynamic analyzer. Origin-level checks apply only when a plan exists. specified, not implemented. | specified, not implemented |
| Express | Milestone 1: exact `package.json` key `express`. React in the same file is omitted. specified, not implemented. | None beyond the universal surface scanner. specified, not implemented. | No Express launcher. Milestone 4 may run `node server.js` or `node index.js` when that file exists (plain Node row). That Node plan is specified, not implemented. An Express-specific start is not planned in milestones 1–6. | No Express-specific dynamic check. Origin-level checks apply only if the Node plan starts. specified, not implemented. | specified, not implemented |
| NestJS | Milestone 1: exact key `@nestjs/core`. specified, not implemented. | None beyond the universal surface scanner. specified, not implemented. | not planned in milestones 1–6. TypeScript-only sources and `npm` / `yarn` / `pnpm` / `npx` are refused. | not planned in milestones 1–6. | specified, not implemented |
| Plain Node | Milestone 1: bare `package.json`, languages JavaScript. specified, not implemented. | None beyond the universal surface scanner. specified, not implemented. | Milestone 4: `node server.js`, or `node index.js` when `server.js` is absent. specified, not implemented. | No Node-specific dynamic check. Origin-level checks apply only if that plan starts. specified, not implemented. | specified, not implemented |
| Spring Boot | Milestone 1: `pom.xml` or Gradle file contains `spring-boot` or `springframework.boot`. specified, not implemented. | None beyond the universal surface scanner. specified, not implemented. | not planned in milestones 1–6. | not planned in milestones 1–6. | specified, not implemented |
| ASP.NET Core | Milestone 1: `*.csproj` or `*.sln` with `Microsoft.NET.Sdk.Web` or `Microsoft.AspNetCore`. specified, not implemented. | None beyond the universal surface scanner. specified, not implemented. | not planned in milestones 1–6. | not planned in milestones 1–6. | specified, not implemented |
| Rails | Milestone 1: `Gemfile` gem `rails` and `config/routes.rb` or `bin/rails`. specified, not implemented. | None beyond the universal surface scanner. specified, not implemented. | not planned in milestones 1–6. | not planned in milestones 1–6. | specified, not implemented |
| React | Milestone 1: exact key `react`. Omitted when an application framework matched the same directory. Otherwise kind `frontend`. specified, not implemented. | None beyond the universal surface scanner. specified, not implemented. | not planned in milestones 1–6. | not planned in milestones 1–6. | specified, not implemented |
| Vue | Milestone 1: exact key `vue`. Same omission rule as React. specified, not implemented. | None beyond the universal surface scanner. specified, not implemented. | not planned in milestones 1–6. | not planned in milestones 1–6. | specified, not implemented |
| Angular | Milestone 1: exact key `@angular/core` or `angular.json`. Same omission rule as React. specified, not implemented. | None beyond the universal surface scanner. specified, not implemented. | not planned in milestones 1–6. | not planned in milestones 1–6. | specified, not implemented |
| Repository root | Milestone 1: synthetic `component_id="."`, kind `repository`, when no rule selected the root. Languages are the union of children. specified, not implemented. | The universal surface scanner runs once here. That is not a second analyzer. specified, not implemented. | The root is a start target only when the root directory itself matches an allowlisted plan. That case is specified, not implemented. Otherwise not planned in milestones 1–6. | Path-mode origin checks use `"."` when it was not suppressed. URL mode uses the synthetic `url` component, not this row. specified, not implemented. | specified, not implemented |

## Security boundaries

Static scans read the original target tree. Sentinel confines its own reads, but external tools keep the current user's file permissions; inspect only authorized trees and account for tool trust. In-repository configuration cannot grant authorization or enable network checks. Sentinel does not modify the target or validate discovered credentials. See the [security model](docs/security-model.md) and [full architecture](docs/sentinel-architecture.md).

## Verify release packages

From a clean checkout with Python 3.12 or 3.13:

```bash
python -m pip install build
python -m build --outdir dist
python scripts/verify_static_distributions.py dist
```

Use a fresh `dist` directory. The preflight installs each archive into its own
temporary environment, checks the packaged license, Docker image index and
HTML template, and runs a static scan on a synthetic local fixture. It
verifies Markdown and JSON work without Jinja2 or the Docker SDK, then adds
the HTML extra and checks reporting and comparison. It checks that missing
extras and invalid baselines do not leave reports or history behind. No
external scanner binaries are used. Package installation can use the configured package index;
the fixture scan does not contact any network target. CI runs the same
preflight on Python 3.12 and 3.13.

## Tests and license

```bash
python -m pytest -q
```

The project is MIT licensed; see [LICENSE](LICENSE).
