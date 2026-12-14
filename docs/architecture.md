# Architecture and trust boundaries

## Data flow

```text
JSONL telemetry
      |
      v
Strict parsing + immutable normalized events
      |
      v
Deterministic, context-aware detection rules
      |
      v
Explainable alerts with source event IDs
      |
      v
Incident case + chained evidence ledger
      |
      v
Transactional SQLite persistence / JSON output
```

## Components

- `events.py`: validates the normalized event contract, normalizes timestamps to UTC, and recursively freezes nested attributes.
- `detections.py`: deterministic detection functions. Authentication sequence correlation is scoped by principal, provider and available source IP/device/session context. Missing context is not treated as a wildcard.
- `incident.py`: constrained case state machine and SHA-256 evidence chain.
- `store.py`: versioned SQLite schema, transaction boundaries, foreign keys, conflict-aware idempotent persistence and persisted evidence-chain verification.
- `cli.py`: local operator interface; database persistence is opt-in.

## Persistence model

Events and alerts use stable source/rule identifiers as primary keys. Replaying an identical record is idempotent. Reusing an identifier for different serialized content raises an error; the store does not silently replace the earlier record. A run is committed in one transaction, so a failure rolls back the complete batch. Cases and evidence entries are stored separately with a foreign-key relationship.

SQLite is appropriate for a single-user local tool and reproducible lab. It is not a substitute for a managed multi-writer database, access-controlled evidence repository, backup policy or disaster-recovery design.

Run `python -m secops.cli verify --database ./state/secops.db` to recompute persisted evidence hashes and chain links after storage. The verifier detects payload edits and broken sequence links; it cannot prevent an actor with database write access from rewriting the complete database and recomputing the hashes.\n\n## Trust boundaries and assumptions

1. Input events are untrusted. Parsing and schema validation occur before detection.
2. Frozen event attributes prevent accidental in-process mutation after parsing; they do not authenticate the source.
3. Event IDs are source references, not proof of authenticity or globally unique identifiers.
4. Timestamps are supplied by the source. UTC normalization does not establish clock accuracy.
5. Alert severity and confidence are qualitative rule metadata, not calibrated probabilities. AUTH-002 confidence is reduced when source/device/session context is absent.
6. The evidence ledger detects changes to its chain. It is not signed, remotely anchored, immutable storage or a trusted timestamping service.
7. SQLite database files remain modifiable by anyone with sufficient filesystem access. Protect, back up and export them according to the environment's evidence-handling policy.
8. A human analyst remains responsible for validating context and authorizing response.

## Operational non-goals

No live SIEM ingestion, identity-provider integration, endpoint agent, cloud control plane, automated account disablement, multi-user concurrency service, high availability or production SLA is claimed.
