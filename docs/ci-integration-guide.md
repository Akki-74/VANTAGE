# VANTAGE Integration Guide — CI Policy Regression & SIEM/Dashboard Interfaces

VANTAGE v1 runs completely offline once dependencies are staged while exposing stable, versioned JSON interfaces (`schema_version = "1.0.0"`) for downstream automation.

## 1. Versioned JSON Interfaces

| Interface | Schema File | Primary Consumers |
| :--- | :--- | :--- |
| Run Evidence Bundle | `schemas/vantage-run.v1.schema.json` | Local renderer, SIEM log ingestion, governance dashboards |
| Reusable Test Matrix | `schemas/vantage-test-matrix.v1.schema.json` | `vantage probe`, scheduled lab runners |
| Policy Regression Diff | `schemas/vantage-diff.v1.schema.json` | CI/CD gates (`vantage diff --fail-on-regression`), alerting pipelines |

## 2. CI-Based Policy Regression Gate (First Post-v1 Integration)

Any CI runner (GitHub Actions, GitLab CI, local cron) can compare a newly exported candidate run bundle against the approved hardened baseline (`run-D-combined-hardened`):

```bash
python -m vantage.cli diff runs/run-D-combined-hardened runs/run-E-drift-regression --fail-on-regression --out dist/regression-diff.json
```

`vantage diff` exits with status `2` and sets `"regression_detected": true` whenever:
- Any `deny_cross_zone` test transitions from `deny` to `allow` (`newly_allowed_deny_tests`)
- Any `approved_workflow` test stops passing (`broken_approved_workflows`)
- Any new `(start_node -> tier0_target)` exposure pair appears (`newly_exposed_tier0_pairs`)
- Edge evidence coverage falls below `100.0%`

See [.github/workflows/vantage-regression.yml](../.github/workflows/vantage-regression.yml) for the reference offline-capable CI workflow.
