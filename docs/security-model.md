# Security and authorization model

Sentinel scans local trees the operator is authorized to inspect. Static path scans read the original tree on the operator's machine. Sentinel's own detector and surface scanner use confined reads and reject paths outside the target; a symlink or unreadable path may become a report limitation. This confinement does not sandbox external programs. Semgrep, OSV-Scanner, Trivy, and Bandit run as subprocesses with the current user's permissions. Only run them on trees you trust them to inspect. Sentinel never modifies the target tree.

The operator supplies Semgrep rules from outside the target. An in-repository `sentinel.toml` cannot authorize a URL, add allowed hosts, enable network checks, or define a project start command. User-level configuration and CLI arguments are separate from target-controlled files. `--authorized` is an explicit CLI attestation for future dynamic work; target files cannot set it.

Dynamic scanning and URL fetching are specified, not implemented. In this build, authorized dynamic requests still stop before starting a container, resolving a host, or sending HTTP. The Docker `ContainerSpec` is a policy specification, not a running sandbox. Future path-mode execution requires the Docker runner and an allowlisted start plan; it must never execute project code on the host. Future URL mode requires explicit authorization and host allowlisting. GET or HEAD is never admitted automatically merely because of its method. Sentinel does not send POST, PUT, PATCH, or DELETE requests.

Findings are observations with severity, confidence, kind, evidence, and limitations. A sensitive filename match does not read or validate a secret. External binaries may be missing, skipped, or unable to inspect a tree; the report records those gaps. Absence of a finding is not evidence that a codebase is secure. Sentinel does not provide general SQL injection, XSS, RCE, authentication, reachability, or exploitation coverage.

Reports and SQLite history remain local. HTML rendering is offline, escapes untrusted report text, and has no CDN, external font, image, or JavaScript dependency. The renderer exists, but `--format html` is not yet available through the CLI. The example report contains synthetic fixture data and no credential validation.

See the [authoritative architecture](sentinel-architecture.md) for the full trust-boundary and planned sandbox contracts.
