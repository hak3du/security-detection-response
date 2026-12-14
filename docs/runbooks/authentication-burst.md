# Runbook: repeated authentication failures

**Rule:** AUTH-001  
**Default trigger:** at least five failed authentication events for one principal within ten minutes.  
**Classification:** high severity / medium confidence investigative lead.

## Triage sequence

1. Confirm the event source, collection interval, timestamp timezone, and whether duplicate events are present.
2. Compare source IP, device, application, geography, and user-agent attributes where available.
3. Determine whether MFA was challenged, satisfied, denied, bypassed, or unavailable.
4. Check for a subsequent successful authentication (AUTH-002) and inspect the resulting session and resource activity.
5. Establish account criticality, recent credential resets, known automation, service-account behaviour, and approved change windows.
6. Preserve relevant event identifiers and original exports. Record analyst, collection time, source, and handling notes.
7. Escalate according to the organisation's incident severity matrix.

## Response guardrails

- Do not disable an account solely because this rule fired.
- Confirm the identity and business impact with an authorised owner before containment.
- If compromise is substantiated, follow the organisation's approved session revocation, credential reset, access review, and notification procedures.
- Record actions, approvals, timestamps, and outcomes in the case record.

## False-positive considerations

Password managers, stale service credentials, scheduled integrations, user device changes, identity sync, and test automation can create bursts. Tune thresholds only against a documented baseline and measured false-positive/false-negative outcomes.
