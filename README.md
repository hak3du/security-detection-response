# Security Detection & Response

A locally executable security-operations engineering lab for deterministic event ingestion, detection, alert triage, investigation, and response evidence.

> **Scope:** This repository uses synthetic, explicitly labelled telemetry and local fixtures. It does not connect to production SIEM, EDR, Azure, Microsoft 365, or external services. Results demonstrate the behaviour of this implementation, not production platform operation.

## Engineering objectives

- Normalise heterogeneous security events into a stable schema.
- Detect suspicious authentication and privilege activity using explainable rules.
- Preserve rule identifiers, event references, severity, and rationale in each finding.
- Support deterministic command-line execution and machine-readable JSON output.
- Test positive, negative, malformed, and boundary cases.
- Keep detection logic separate from ingestion, reporting, and response guidance.

## Initial capability

The first increment implements:
1. A versioned normalized event model.
2. Deterministic JSONL event loading.
3. Explainable detections for repeated authentication failures and privileged role assignment.
4. A CLI that emits structured alerts.
5. Unit tests and a GitHub Actions test workflow.

## Quick start

Requires Python 3.11 or newer.

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
python -m secops.cli detect data/events/authentication.jsonl
```

## Repository layout

```text
src/secops/       Core event and detection implementation
data/events/      Synthetic JSONL event fixtures
tests/            Automated tests
docs/             Architecture and operational documentation
.github/workflows Automated validation
```

## Security and evidence principles

- Synthetic fixtures are not real incident evidence.
- Detection thresholds are illustrative and configurable.
- An alert is an investigative lead, not proof of compromise.
- The engine does not execute containment actions.
- Every finding should be reviewed for false positives and contextual risk.
- No secrets, credentials, or personal data belong in fixtures.

## Roadmap

- [x] Normalized event contract and first deterministic detections
- [ ] Correlation windows and alert deduplication
- [ ] Investigation case model and evidence ledger
- [ ] Response playbooks with approval gates
- [ ] PowerShell host triage utilities
- [ ] KQL query library with documented assumptions
- [ ] Detection quality evaluation and false-positive fixtures
- [ ] Release and evidence automation

## Validation status

The repository's automated tests must be executed by CI or a local Python environment before any passing status is claimed. GitHub file creation alone does not execute the test suite.
