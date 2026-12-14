# Architecture and trust boundaries

## Data flow

```text
JSONL fixture / exported telemetry
          |
          v
  Event validation + UTC normalization
          |
          v
     Detection rules
          |
          v
 Explainable alert records
          |
          v
 Case workflow + evidence ledger
          |
          v
 JSON output / operator review
```

## Components

- `events.py`: validates the normalized event contract and converts timestamps to UTC.
- `detections.py`: deterministic, pure detection functions. Rules return alert records with rule IDs, rationale, and source event references.
- `incident.py`: a constrained case-state machine and append-only-in-process SHA-256 evidence chain.
- `cli.py`: local operator entry point; no network calls or automated containment.

## Trust boundaries and assumptions

1. Input files are untrusted. JSON parsing and schema validation occur before detection.
2. Event identifiers are source references, not proof of authenticity or uniqueness across systems.
3. Timestamps are supplied by the event source. UTC normalization does not establish clock accuracy.
4. Alert severity and confidence are rule metadata, not a calibrated probability of compromise.
5. The evidence ledger detects changes to its serialized chain. It is not signed, remotely anchored, immutable storage, or a trusted timestamping service.
6. A human analyst remains responsible for validating context and authorizing response.

## Non-goals

No live SIEM ingestion, identity-provider integration, endpoint agent, cloud control plane, automated account disablement, or production SLA is claimed.
