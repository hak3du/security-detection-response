# Security threat model

**Status:** initial engineering threat model; not a completed independent assessment.
**Scope:** the current local event-ingestion, detection, incident-case and SQLite persistence implementation. The future HTTP service and PostgreSQL deployment are not yet in scope.

## Security objectives

1. Preserve the integrity and provenance of normalized security events and investigation evidence.
2. Prevent malformed or hostile input from exhausting the process or changing the meaning of an event.
3. Ensure detections are explainable and traceable to source event identifiers.
4. Prevent unauthorized users from reading, changing or deleting operational records when a service interface is introduced.
5. Make failures visible and recovery procedures testable.

## Assets and trust boundaries

| Asset | Security property | Current boundary |
|---|---|---|
| Raw event input | Bounded, unambiguous parsing | Untrusted JSONL file |
| Normalized events | Stable identity and validated fields | In-process immutable objects |
| Alerts | Traceable, explainable output | Deterministic detection functions |
| Incident cases | Correct state and linked evidence | In-process case model |
| Evidence ledger | Detect modification within the recorded chain | SHA-256 hash chain; not an external trust anchor |
| Persisted records | Transactional consistency | Local SQLite file and host filesystem |
| Operator environment | Controlled access and recovery | Host administrator / filesystem permissions |

All event data, including strings, attributes, timestamps and identifiers, is untrusted until validated. A local process boundary is not an authorization boundary: anyone with sufficient host or database-file privileges can alter local records.

## Threat scenarios and current controls

| Threat | Impact | Current control | Remaining work |
|---|---|---|---|
| Oversized JSONL record | Memory/CPU exhaustion | Per-record byte ceiling | File-level ingestion quotas and streaming pipeline |
| Deep or oversized attributes | Parser/serializer exhaustion | Attribute byte, depth and node limits | Fuzzing and sustained-load tests |
| Duplicate JSON keys | Parser disagreement / hidden values | Duplicate-key rejection | Cross-parser compatibility tests |
| NaN / Infinity | Non-standard JSON semantics | Non-finite number rejection | Test all ingestion adapters |
| CR/LF and control characters | Log/terminal injection | Reject control characters in event fields and attribute strings | Structured logging and output encoding |
| Duplicate event IDs | Evidence ambiguity | Duplicate ID rejection; persistence conflict checks | Multi-source identity namespace policy |
| Evidence row alteration/deletion | Evidence integrity loss | Hash-chain and persisted-snapshot verification | Signed exports, protected keys, external anchoring / immutable storage |
| Unauthorized case access | Confidentiality / integrity loss | No network service currently exposed | Authentication, authorization, audit trail, rate limits |
| Database loss/corruption | Operational loss | Transactional writes | Backup, restore drills, integrity checks and recovery objectives |
| Detection evasion / false positives | Missed or noisy incidents | Explainable rules and synthetic evaluation | Independent labelled corpus, adversarial testing, rule tuning |
| Dependency compromise | Code execution / supply-chain risk | Dependency declarations and CI | Locking, dependency audit, SBOM, provenance and release policy |

## Explicit non-goals and assumptions

- The current command-line application is not a multi-user service.
- SQLite filesystem permissions are controlled by the host operator; the application does not provide database-level user isolation.
- A SHA-256 chain is tamper-evident only relative to a trusted copy of its expected state. It is not a digital signature, trusted timestamp, WORM store or protection against a privileged attacker rewriting all related records.
- Synthetic evaluation results do not establish real-world detection efficacy.
- No automated containment action is permitted by the current design.

## Release-blocking controls before production use

1. Establish a documented operator and attacker threat model for the actual deployment.
2. Add service authentication, least-privilege authorization and auditable administrative actions before exposing a network API.
3. Define data classification, retention, redaction, encryption-at-rest and key-management policies.
4. Implement backup and restore, then demonstrate recovery from a clean environment.
5. Test parser limits, malformed input, database failure, concurrent writes and process restart.
6. Add signed evidence export with independently held verification material; document key rotation and compromise response.
7. Establish independent detection ground truth and measure false-positive and false-negative rates.
8. Complete dependency, container and application security checks; publish an SBOM for releases.

## Verification record

A control is not considered verified because it is documented. Each release gate must link to executable tests, CI output or a reproducible operator exercise. At the time of this document, the branch's authored tests have not yet completed a successful CI run.
