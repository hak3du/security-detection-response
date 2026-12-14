# Detection evaluation

## Run

```bash
python -m secops.cli evaluate data/evaluation/scenarios.json
```

The evaluator treats each scenario as one binary decision per supported rule. The expected rule IDs are the fixture's declared labels; emitted IDs are the implementation's outputs. It reports TP, FP, FN, precision, recall, and F1 by rule and in aggregate.

## Interpretation

- The bundled corpus is intentionally small and synthetic.
- Perfect scores on this corpus demonstrate agreement with these fixtures only.
- They do not establish production precision, recall, detection coverage, or resistance to evasion.
- Scenario labels are authored test expectations, not independently adjudicated incident truth.
- Expand with benign edge cases, adversarial variants, different identity providers, service accounts, MFA outcomes, event duplication, clock skew, and source-specific field mappings.
- Have a second reviewer independently label the expanded corpus before using its metrics in a performance claim.

## Release gate proposal

Before treating a rule as operationally ready, require:
1. Documented data-source schema and field mapping.
2. Positive, negative, boundary, and adversarial scenarios.
3. Independently reviewed expected labels.
4. Recorded precision/recall by scenario family and time period.
5. Runbook ownership, alert severity rationale, and tuning procedure.
6. Re-test evidence after every rule or schema change.
