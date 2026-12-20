# Sentinel

Sentinel is a local defensive security scanner for project trees the operator owns or is authorized to inspect. This build performs static scans. Without external binaries, the built-in surface scanner detects selected sensitive filenames and deployment-file literals; stack detection identifies components. A match is an observation, not proof of exploitability. Sentinel does not claim general SQL injection, XSS, RCE, or authentication-flaw coverage. Dynamic scanning and URL fetching are not available in the CLI.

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
  Add `--format json --limit 10` for the ten newest entries as a JSON array.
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

## What this build supports

| Capability | Available behavior |
| --- | --- |
| Component detection | Identifies known language, manifest and framework markers. Detection does not imply a framework-specific security analyzer. |
| Built-in static checks | Reports selected filenames and deployment-file patterns on local project trees. A finding is an observation to review, not proof of a vulnerability. |
| Optional static scanners | Semgrep with local rules, Bandit for eligible Python sources, OSV-Scanner for recognized dependency inputs, and pinned Trivy for supported configuration files. A missing, skipped or failed scanner does not count as coverage. |
| Reports and history | Markdown and JSON in the base install; offline HTML with the extra. Local SQLite history, retention preview and comparison with a saved baseline. |
| Docker lifecycle | Internal runtime and separate opt-in integration tests. It does not enable live scanning from the CLI. |
| Live and extension features | URL checks, dynamic HTTP and API checks, and third-party scanner entry points are not available in this build. `plugins list` lists built-in scanners. |

The [design matrix](docs/supported-tech.md) describes the planned scope,
including checks not planned for milestones 1–6. It is not an inventory of
working analyzers. See [development status](docs/development-status.md) for
implementation and validation notes.

## Save a baseline and compare a later scan

After installing the package, choose an authorized local project and keep
generated reports outside that project:

```bash
project=/path/to/authorized-project
reports=$(mktemp -d)

sentinel detect "$project"
sentinel scan "$project" --history --format json --output "$reports/baseline.json"
baseline=$(python -c 'import json, sys; print(json.load(open(sys.argv[1]))["scan_id"])' "$reports/baseline.json")

# After you make and review changes to the project:
sentinel scan "$project" --history --compare "$baseline" --format json --output "$reports/comparison.json"
sentinel history list
```

If you installed `sentinel[html]`, replace `--format json` and the output
filename on the comparison command with `--format html` and
`"$reports/comparison.html"`. Read the limitations before treating an
unmatched finding as new or resolved.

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
external scanner binaries are used. Package installation can use the
configured package index; the fixture scan does not contact any network
target. CI runs the same preflight on Python 3.12 and 3.13.

For a **static preview**, review the changelog and coverage limits, run the
test and package checks for the exact candidate commit on both Python
versions, and review the matching GitHub Actions result before tagging or
publishing. Run the Docker smoke test separately if the candidate changes
the lifecycle code. A successful local build is not a published release.

## Tests and license

```bash
python -m pytest -q
```

The project is MIT licensed; see [LICENSE](LICENSE).
