# Security Detection & Response

A locally executable security-operations engineering lab for event validation, explainable detections, incident workflow controls, and tamper-evident evidence recording.

> **Scope:** Synthetic, explicitly labelled telemetry and local fixtures only. No production SIEM, EDR, Azure, Microsoft 365, or external service integration is required. This project demonstrates the behaviour of this code; it does not claim production platform operation or verified incident response experience.

## Capabilities

- Strict JSONL event parsing, timezone validation, and UTC normalization.
- Deterministic authentication-burst detection using a sliding time window.
- Correlation of repeated authentication failures followed by a successful sign-in.
- Privileged-role assignment alerts with actor context.
- Stable rule IDs, severity, confidence, rationale, and source event references.
- Incident case state machine with explicit transition and closure controls.
- End-to-end local investigation case generation from emitted alerts and source-event references.
- SHA-256 chained evidence ledger with integrity verification.
- Local CLI output in readable or JSON form.
- Scenario-based evaluation with per-rule precision, recall, and F1.
- Automated positive, negative, boundary, ordering, input-validation, and integrity tests.

## Quick start

Requires Python 3.11 or newer.

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
python -m secops.cli detect data/events/authentication.jsonl
python -m secops.cli detect data/events/authentication.jsonl --output json
python -m secops.cli evaluate data/evaluation/scenarios.json
python -m secops.cli investigate data/events/authentication.jsonl
```

## Repository map

```text
src/secops/       Event, detection, CLI, and incident workflow modules
data/events/      Synthetic JSONL fixtures
tests/            Automated regression and adversarial tests
docs/             Architecture, trust boundaries, and response runbooks
.github/workflows CI validation
```

## Detection catalogue

| Rule | Purpose | Default trigger |
|---|---|---|
| AUTH-001 | Authentication failure burst | 5+ failures in 10 minutes per principal |
| AUTH-002 | Failure followed by success | 3+ prior failures in 10 minutes before success |
| IAM-002 | Privileged role assignment | Successful assignment of a known privileged role or explicit boolean flag |

Rules emit investigative leads, not proof of compromise. Thresholds require environment-specific baselining before operational use.

## Detection evaluation

Run the labelled synthetic scenario suite:

```bash
python -m secops.cli evaluate data/evaluation/scenarios.json
```

The evaluator compares emitted rule IDs with explicit expected labels and reports per-rule and aggregate precision, recall, and F1. The bundled scenarios are a smoke-test corpus, not a statistically meaningful benchmark or evidence of real-world detection efficacy. Extend the corpus with independently reviewed benign and malicious cases before making operational performance claims.

## Engineering and evidence limits

- Fixtures are synthetic and contain no real incident evidence.
- Input timestamps are not independently trusted or clock-validated.
- The evidence chain detects tampering within the exported sequence but is not cryptographically signed, remotely anchored, or immutable storage.
- The case model is an in-process reference implementation, not a multi-user case-management service.
- No automated containment or external integration is implemented.
- CI must execute successfully before a passing test status is claimed.

See [architecture and trust boundaries](docs/architecture.md) and the [authentication-burst runbook](docs/runbooks/authentication-burst.md).
