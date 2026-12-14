# Security Detection & Response

A locally executable security-operations engineering tool for validating normalized events, correlating authentication activity, producing explainable alerts, and preserving investigation records in SQLite.

> **Scope:** Synthetic, explicitly labelled telemetry and local fixtures. No cloud account or external service is required. This is a local reference implementation, not a deployed SIEM or a claim of production incident-response experience.

## Capabilities

- Strict JSONL validation, timezone normalization and recursively immutable event attributes.
- Deterministic authentication-burst detection.
- Failure-to-success correlation scoped by principal, provider and available source IP/device/session identifiers.
- Privileged-role assignment alerts with actor context.
- Alert rationale, confidence, severity and source-event references.
- Incident state machine and SHA-256 chained evidence ledger.
- Optional SQLite persistence for events, alerts, cases and evidence records.
- Transactional writes, foreign-key constraints, schema versioning, idempotent event/alert ingestion and persisted evidence-chain verification.
- Scenario-based precision, recall and F1 evaluation against the bundled synthetic fixture set.

## Quick start

Requires Python 3.11 or newer.

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
python -m secops.cli detect data/events/authentication.jsonl
python -m secops.cli evaluate data/evaluation/scenarios.json
python -m secops.cli investigate data/events/authentication.jsonl
```

## Persist an investigation locally

```bash
python -m secops.cli investigate data/events/authentication.jsonl --database ./state/secops.db
python -m secops.cli verify --database ./state/secops.db
python -m secops.cli detect data/events/authentication.jsonl --database ./state/secops.db --output json
```

SQLite creates the parent directory when needed. Replaying identical event and alert records is idempotent. Reusing an identifier for different content is rejected rather than silently overwriting prior evidence.

## Detection catalogue

| Rule | Purpose | Default trigger |
|---|---|---|
| AUTH-001 | Authentication failure burst | 5+ failures in 10 minutes per principal |
| AUTH-002 | Failure followed by success | 3+ failures in 10 minutes, same principal/provider and matching available source context |
| IAM-002 | Privileged role assignment | Successful assignment of a known privileged role or explicit boolean flag |

Rules produce investigative leads, not proof of compromise. Missing source context lowers AUTH-002 confidence. Thresholds require environment-specific baselining before operational use.

## Evaluation

Run the labelled scenario suite:

```bash
python -m secops.cli evaluate data/evaluation/scenarios.json
```

The bundled cases are synthetic regression fixtures, not independently reviewed ground truth or a statistically meaningful benchmark. Their metrics must not be presented as real-world detection efficacy.

## Trust boundaries and operational limits

- Input events are only as trustworthy as their source; timestamps are normalized, not independently authenticated.
- SQLite is a local persistence layer, not a multi-user database service or immutable evidence vault.
- The evidence chain detects modification within the stored sequence. It is not signed, remotely anchored or protected from an attacker with database write access.
- No external SIEM/EDR integration, automated containment, high availability or production SLA is implemented.
- CI and local tests must execute successfully before a passing validation claim is made.

See [architecture and trust boundaries](docs/architecture.md) and the [authentication-burst runbook](docs/runbooks/authentication-burst.md).
