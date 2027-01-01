# nexora-cli

Open-source security scanner for non-human identities in CI/CD and cloud infrastructure.

[![CI](https://github.com/Nexora-NHI/nexora-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/Nexora-NHI/nexora-cli/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/Nexora-NHI/nexora-cli)](https://goreportcard.com/report/github.com/Nexora-NHI/nexora-cli)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/Nexora-NHI/nexora-cli)](https://github.com/Nexora-NHI/nexora-cli/releases)

---

## What it does

Four kinds of analysis, in one binary:

**Scan** reads workflow files, Kubernetes manifests, and Terraform locally, and flags
identity-related misconfigurations: unpinned actions, `pull_request_target` checkouts,
wildcard RBAC, hardcoded credentials.

**Audit** uses the GitHub API to check things that only exist in platform metadata:
credential age, rotation status, dormancy, expiration. File scans cannot see these
properties because they are not in any file. If a collector fails partway through,
the output says so — a partial inventory is never presented as a clean result.

**Drift** compares two audit snapshots and reports what changed: new credentials,
removed credentials, privilege expansion, risk movement. This is how you catch the
deploy key that quietly gained write access since last quarter.

**Map** builds an identity relationship graph from the GitHub API and answers
blast-radius questions: if this workflow identity is compromised, what can it reach?

Runs offline for file scans. No telemetry. Nothing is transmitted anywhere unless
you point it at the GitHub API yourself.

---

## Quick Start

```bash
# Install
go install github.com/Nexora-NHI/nexora-cli@latest

# Or download binary
curl -sSL https://github.com/Nexora-NHI/nexora-cli/releases/latest/download/nexora-linux-amd64 -o nexora
chmod +x nexora
```

---

## Commands

### 1. Scan (static analysis)

```bash
# Local files
nexora scan workflows --path ./.github/workflows/
nexora scan k8s --path ./manifests/
nexora scan iac --path ./terraform/

# Via GitHub API
nexora scan github --org my-org
```

**Output:**
```
NXR-GH-001 | HIGH | Broad workflow-level write permissions
  File: .github/workflows/ci.yml:5

  Workflow has write-all permissions. Scope to job level with minimal permissions.

NXR-GH-002 | HIGH | Action not pinned to commit SHA
  File: .github/workflows/ci.yml:15
  Evidence: uses: actions/checkout@v4

  Pin to SHA: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
```

### 2. Audit (credential lifecycle via API)

```bash
nexora audit github --org my-org

# Save a snapshot for drift comparison later
nexora audit github --org my-org --output audit-2025-06.json
```

**Output:**
```
═══════════════════════════════════════════════════════════
CREDENTIAL AUDIT: my-org
═══════════════════════════════════════════════════════════

Total Credentials: 47

By Risk Level:
  CRITICAL: 3
  HIGH:     8
  MEDIUM:   12
  LOW:      24

Issues Detected:
  Stale (>90 days old):        15
  Dormant (unused >30 days):   12
  Never rotated:               23
```

### 3. Drift (compare two snapshots)

```bash
nexora drift --baseline audit-2025-01.json --current audit-2025-06.json
```

**Output:**
```
New credentials:              1
Removed credentials:          0
Privilege expansions:         1
Risk increases:               1

Privilege expansions (review first):
  prod deploy key: contents:read -> contents:write
```

Exits non-zero when privileges expanded or risk increased, so it works as a
CI gate.

### 4. Map (identity relationships and blast radius)

```bash
nexora map --org my-org --blast-from "ci-workflow"

# Export for visualization
nexora map --org my-org --format dot --output graph.dot
dot -Tpng graph.dot -o identity-map.png
```

---

## What it detects

### GitHub Actions
| Rule | Description |
|------|-------------|
| NXR-GH-001 | Workflow-level write permissions (should be job-scoped) |
| NXR-GH-002 | Action not pinned to commit SHA (supply chain risk) |
| NXR-GH-003 | pull_request_target with PR head checkout (code injection) |
| NXR-GH-004 | Hardcoded credentials in workflow |
| NXR-GH-005 | Self-hosted runner without restrictions |
| NXR-GH-006 | Token exposed via pull_request_target |
| NXR-GH-007 | Untrusted input in run step |
| NXR-GH-008 | Scheduled workflow with write permissions |

### Kubernetes
| Rule | Description |
|------|-------------|
| NXR-K8S-001 | ServiceAccount bound to cluster-admin |
| NXR-K8S-002 | automountServiceAccountToken not disabled |
| NXR-K8S-003 | Default ServiceAccount used |
| NXR-K8S-004 | Wildcard RBAC verbs |
| NXR-K8S-005 | Projected token with long expiry |

### Infrastructure as Code
| Rule | Description |
|------|-------------|
| NXR-IAC-001 | IAM policy with wildcard actions |
| NXR-IAC-002 | Hardcoded AWS credentials |
| NXR-IAC-003 | IAM trust policy too broad |
| NXR-IAC-004 | Resource wildcard with broad actions |

### Lifecycle checks (API-powered)
| Check | What it detects |
|-------|-----------------|
| Age | Credentials older than 90 days (configurable) |
| Rotation | Never rotated or overdue for rotation |
| Dormancy | Credentials not used in 30+ days |
| Expiration | Expired or expiring soon |

---

## Known limitations

- **Coverage is GitHub-only for API analysis.** `audit` and `map` do not yet
  support GitLab, AWS, or Kubernetes APIs.
- **NXR-GH-006 is noisy.** It flags most `pull_request_target` workflows that
  reference `GITHUB_TOKEN`. A permissions-aware redesign is planned.
- **Dormancy is partially inferred.** The GitHub API does not expose last-used
  timestamps for most credential types, so dormancy detection applies only where
  metadata exists.
- **Drift matching is by credential ID.** A credential deleted and recreated
  appears as a removal plus an addition, not a modification.
- **Severity ratings are heuristics**, not proof of exploitability. Treat them
  as a prioritization aid.

If you hit a false positive, open an issue with the workflow file. We will
reproduce it, add a regression test, and fix it.

---

## Output formats

```bash
nexora scan workflows --path ./                     # terminal
nexora scan workflows --path ./ --format json       # JSON (severity as string)
nexora scan workflows --path ./ --format sarif      # SARIF, for GitHub Code Scanning
nexora scan workflows --path ./ --format ocsf       # OCSF, for SIEM integration
```

---

## CI/CD integration

### GitHub Actions

Use the Marketplace action. Pin it to a tag or commit SHA: the installation
logic is embedded in the action itself, and it installs exactly the CLI
version declared in its `cli-version` input, with checksum verification and
cosign signature verification when available.

```yaml
- name: Scan NHI risks
  uses: Nexora-NHI/nexora-cli@v0.2.0
  with:
    scan-type: workflows
    path: .github/workflows/
    severity: low
    fail-on: high
```

The action runs in three ordered stages — scan, SARIF upload, policy
enforcement — so findings are always published to Code Scanning even when
they fail the build.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Scan complete, no findings at or above `--fail-on` |
| 1 | Scan complete, blocking findings present |
| 2 | Invalid arguments or execution failure |
| 3 | Scan incomplete: some inputs could not be analyzed |

`--severity` controls what is reported. `--fail-on` controls what fails the
build. Use `--fail-on never` to report everything and fail nothing. An
incomplete scan exits 3 regardless of findings, because partial results must
not be read as a complete assessment.

### Manual installation

```bash
# The version is required and must be pinned. cosign must be installed:
# the installer verifies the release signature before installing and
# refuses unauthenticated artifacts.
VERSION=0.2.1 bash scripts/install.sh
```

### GitLab CI

```yaml
nhi-scan:
  image: golang:1.21
  script:
    - go install github.com/Nexora-NHI/nexora-cli@latest
    - nexora scan workflows --path .gitlab-ci.yml --format sarif --output nexora.sarif
  artifacts:
    reports:
      sast: nexora.sarif
```

---

## Research

We scanned 32 popular open-source repos with the file scanner. Findings:

**Batch 1 (18 repos):** 823 total findings
- 83% had workflow-level write permissions
- 50% had unpinned actions

**Batch 2 (14 repos):** 267 total findings
- 94% unpinned actions
- 5% workflow-level permissions

Counts include informational findings; they measure rule hits, not confirmed
exploitable conditions. [Batch 1 research →](docs/research/ci-cd-nhi-scan-2026.md) | [Batch 2 research →](docs/research/ci-cd-nhi-scan-2026-batch2.md)

---

## Privacy

- **No telemetry.** Nothing is collected or transmitted.
- **Offline-first.** Static scanning works without network access.
- **API calls are explicit.** `audit` and `map` require a token you supply and
  only talk to the GitHub API.
- **Evidence bundles and audit output files are written with owner-only
  permissions** (0600).

---

## Contributing

Issues and PRs welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). False positive
reports are especially useful — include the workflow file or a minimal repro.

---

## License

Apache 2.0
