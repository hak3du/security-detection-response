# Public Engineering Journal

A dated, evidence-linked record of engineering work on this repository.

## Purpose

This journal makes the engineering process inspectable: problem framing, design decisions, implementation changes, validation evidence, failures, limitations, and next steps.

It is not a claim that the system is production-ready. Each entry distinguishes completed work from work that is proposed, unverified, or blocked.

## Entry format

Each daily entry should include:

1. **Objective** — the problem being addressed.
2. **Investigation** — observations, hypotheses, and relevant constraints.
3. **Changes** — files, behaviour, and design decisions changed.
4. **Evidence** — commit links, tests, command output, CI runs, reports, or reproducible steps.
5. **Validation** — what was actually executed and its result. Never report authored tests as passing tests.
6. **Risks and limitations** — what remains uncertain or incomplete.
7. **Next step** — the next concrete engineering action.

## Evidence rules

- Link claims to immutable commits, pull requests, test output, or reproducible artifacts wherever possible.
- Label work as **implemented**, **executed**, **verified**, **proposed**, or **blocked** precisely.
- Record failed checks and infrastructure failures without disguising either as successful validation.
- Do not publish secrets, credentials, personal data, customer data, or sensitive operational details.
- Do not rewrite historical entries to make progress appear greater than it was. Corrections should be appended with dates.
- This journal begins on 2026-12-15. Earlier work may be documented in a separate retrospective, clearly labelled as retrospective and supported by available repository evidence.

## Index

- [2026-12-15 — Establishing the public engineering record](2026-12-15.md)
