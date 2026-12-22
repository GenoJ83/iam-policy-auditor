# Cloud IAM Least-Privilege Policy Auditor

[![CI](https://github.com/GenoJ83/iam-policy-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/GenoJ83/iam-policy-auditor/actions)
[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen)](https://github.com/GenoJ83/iam-policy-auditor/releases/tag/v1.0.0)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A **zero-dependency static AWS/cloud IAM JSON policy auditor** that detects full-admin wildcards, `NotAction` bypasses, `iam:PassRole` privilege escalation vectors, public trust principals, and missing MFA guards—exporting **SARIF 2.1.0** for GitHub Code Scanning and CI gates.

---

## Architecture

```mermaid
flowchart LR
    JSON["IAM Policy JSON"] --> Parser["parse_policy_document()"]
    Parser --> Engine["IamPolicyAuditor (IAM001–IAM008)"]
    Engine --> Table["Terminal Report"]
    Engine --> Sarif["SARIF 2.1.0 / JSON"]
    Engine --> Gate["Severity CI Exit Gate (--fail-level)"]
```

---

## Installation & Quickstart

```bash
git clone https://github.com/GenoJ83/iam-policy-auditor.git
cd iam-policy-auditor
pip install -e ".[dev]"

# Audit overprivileged policy (exits 1)
python -m src.cli --input examples/overprivileged_policy.json

# Verify least-privilege policy passes (exits 0)
python -m src.cli --input examples/least_privilege_policy.json --fail-level low

# Export SARIF 2.1.0
python -m src.cli --input examples/overprivileged_policy.json --format sarif --fail-level none
```

## Rule Catalog (`IAM001`–`IAM008`)

| Rule ID | Severity | Check |
|---|---|---|
| `IAM001` | `CRITICAL` | Wildcard `Action: "*"` on `Resource: "*"` |
| `IAM002` | `HIGH` | `Allow` statement using `NotAction` |
| `IAM003` | `CRITICAL` | Public wildcard `Principal: "*"` |
| `IAM004` | `CRITICAL` | Unscoped `iam:PassRole` on `Resource: "*"` |
| `IAM005` | `HIGH` | Direct IAM policy mutation actions (`AttachRolePolicy`, `CreatePolicyVersion`, etc.) |
| `IAM006` | `HIGH` | Sensitive service wildcard (`s3:*`, `secretsmanager:*`, `kms:*`, `ssm:*`) on `*` |
| `IAM007` | `MEDIUM` | Service wildcard granted without `aws:MultiFactorAuthPresent` |
| `IAM008` | `LOW` | Unconditioned `Resource: "*"` statement |

## Testing & CI Quality Gates

```bash
ruff check src/ tests/
mypy src/
PYTHONPATH=. pytest --cov=src --cov-report=term-missing --cov-fail-under=85 tests/
```

## Contributing & Security

- [CONTRIBUTING.md](CONTRIBUTING.md) | [SECURITY.md](SECURITY.md) | [MIT License](LICENSE)

---

## Enterprise SIEM, ATT&CK & Policy Governance Modules

In addition to the core CLI, `iam-policy-auditor` ships composable defensive modules under `src/`:

- **`src/siem/`**: Elastic Common Schema (`ECS 8.11`), RFC 5424 structured syslog (`format_rfc5424`), and sliding-window `AlertDeduplicator` to suppress scan storms.
- **`src/threat_intel/`**: IPv4/IPv6 `CidrAllowlist`, `classify_ip_scope()`, **MITRE ATT&CK Navigator v4.5** layer JSON generator (`build_attack_layer`), and `CompositeRiskScorer` (`P1`–`P4` SLA routing).
- **`src/policy/`**: Time-bounded auditable `WaiverRegistry` and SHA-256 `BaselineDiffGate` for failing CI only on net-new regressions.
- **`src/remediation/`**: Domain incident-response playbooks (`lookup_playbook`, `render_markdown_brief`).
- **`docs/`**: [STRIDE Threat Model](docs/THREAT_MODEL.md), [ADRs](docs/adr/ADR-001-zero-dependency-architecture.md), and [CHANGELOG.md](CHANGELOG.md).
