# Sentinel architecture in this build

The [architecture contract](sentinel-architecture.md) defines the full milestone plan. This page describes the code currently present in this repository. The design matrix in [supported technologies](supported-tech.md) is a plan, not a claim that every planned check runs today.

Sentinel is a local CLI. `cli.py` validates arguments, builds a `ScanContext`, and passes registered scanners to `engine.run_scan`. The engine detects components, runs applicable static scanners, validates and redacts findings, stamps canonical fingerprints, and returns a `ScanReport`. It does not import the scanner registry. A built-in surface scanner works without external binaries. Semgrep, OSV-Scanner, Trivy, and Bandit are optional subprocess adapters; each run records execution, a skip, or a limitation. Tool availability and operator-supplied Semgrep rules determine actual coverage.

JSON and Markdown are available through the CLI. SQLite history stores scans when `--history` is requested; `report --scan-id` reloads them. `scan --compare` and `report --compare` compare fingerprints with a stored baseline. A shared fingerprint is canonical identity, even when evidence text changes. A move across a ten-line bucket boundary can appear as resolved plus new. Different fingerprint versions produce empty comparison sets and an explicit limitation.

The Jinja2 HTML renderer exists and produces an offline document with escaped report data and no external assets. **`--format html` is not yet available through the CLI.** The checked-in [example](examples/monorepo-report.html) is generated through that renderer from a real fixture scan.

Dynamic path scanning, URL fetching, the Docker runner, passive HTTP checks, and framework-specific dynamic analyzers are specified, not implemented. `--dynamic`, `--all`, and `--url` do not start an application or send a request in this build. The pure sandbox specification is present; it does not provide isolation for a current static scan.

Sentinel does not claim general SQL injection, XSS, RCE, or authentication-flaw detection. A local Semgrep ruleset may report patterns, but a pattern is not proof of exploitability. A dependency advisory is not proof that the affected code is reachable. See [the security model](security-model.md).
