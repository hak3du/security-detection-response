# KQL reference templates

These are starting points for Microsoft Sentinel / Log Analytics schema adaptation. They are not executed or validated against a tenant in this repository. Field availability, retention, table names, and operation names vary by connector and configuration.

## AUTH-001 — authentication failure volume

```kusto
SigninLogs
| where TimeGenerated >= ago(24h)
| where ResultType != "0"
| summarize
    FailureCount = count(),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    SourceIPs = make_set(IPAddress, 20),
    Applications = make_set(AppDisplayName, 20)
  by UserPrincipalName, Window = bin(TimeGenerated, 10m)
| where FailureCount >= 5
| project UserPrincipalName, Window, FirstSeen, LastSeen, FailureCount, SourceIPs, Applications
| order by FailureCount desc
```

**Semantic difference:** this query uses fixed ten-minute buckets. The Python rule uses a rolling time window. Events near bucket boundaries can therefore produce different results. A production implementation should use an explicitly tested sliding-window query or analytics-rule schedule appropriate to the data volume.

## AUTH-002 — failures followed by success

```kusto
let Failed = materialize(
    SigninLogs
    | where TimeGenerated >= ago(24h)
    | where ResultType != "0"
    | project UserPrincipalName, FailureTime = TimeGenerated, FailureIP = IPAddress
);
let Successful = materialize(
    SigninLogs
    | where TimeGenerated >= ago(24h)
    | where ResultType == "0"
    | project UserPrincipalName, SuccessTime = TimeGenerated, SuccessIP = IPAddress
);
Failed
| join kind=inner Successful on UserPrincipalName
| where FailureTime <= SuccessTime and FailureTime >= SuccessTime - 10m
| summarize
    FailureCount = count(),
    FirstFailure = min(FailureTime),
    FailureIPs = make_set(FailureIP, 20)
  by UserPrincipalName, SuccessTime, SuccessIP
| where FailureCount >= 3
| order by SuccessTime desc
```

This is a correlation template, not a one-to-one semantic port: it can emit multiple success rows for overlapping windows and counts joined failure rows. Tune deduplication and event identity to the actual source schema.

## IAM-002 — privileged directory role changes

```kusto
AuditLogs
| where TimeGenerated >= ago(7d)
| where Result =~ "success"
| where OperationName has_any (
    "Add member to role",
    "Add eligible member to role",
    "Add member to directory role"
)
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| extend Target = tostring(TargetResources[0].userPrincipalName)
| extend RoleName = tostring(TargetResources[0].displayName)
| where RoleName has_any (
    "Global Administrator",
    "Privileged Role Administrator",
    "Security Administrator"
)
| project TimeGenerated, OperationName, Actor, Target, RoleName, Result
| order by TimeGenerated desc
```

Validate the tenant's audit schema and role-name representation before deployment. Some connectors expose role details in modified properties rather than the first target resource.

## Operational guardrails

- Validate each query in a representative non-production workspace.
- Confirm ingestion latency, table coverage, result semantics, and duplicate behaviour.
- Use a documented analytics-rule suppression and grouping strategy.
- Map each query result to the repository's rule ID and retain original event identifiers.
- Do not automatically disable users or revoke sessions from these alerts alone.
