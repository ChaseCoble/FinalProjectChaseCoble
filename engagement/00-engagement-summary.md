# Engagement Summary — Threat Intel Aggregator Security Assessment

| | |
|---|---|
| **Target** | `http://10.99.0.51:8000/` — Django 6.1 application (CISA KEV + NVD aggregator), isolated lab network |
| **Tester** | clcoble@mail.fhsu.edu |
| **Engagement date** | 2026-10-29 |
| **Rules of engagement** | Per `CLAUDE.md` — findings proven to existence only; no deep exploitation, no data destruction, no pivoting |

This folder documents one full cycle of a black-box penetration test, root-cause-driven
mitigation, and post-mitigation retest, run against a deliberately exposed instance of this
application as part of a live class exercise. It is kept out of the graded submission and is
not published while the target remains live for other students' testing.

## Documents in this folder

| File | Contents |
|---|---|
| [`01-pentest-initial.md`](01-pentest-initial.md) | Initial black-box assessment: six findings (F-1 through F-6), the controls that were verified effective, methodology notes, and the assessment's known limitations. |
| [`02-mitigations.md`](02-mitigations.md) | For each finding: root cause, the decision made, and — where a code change was made — the test-first approach used to implement it. Introduces the disposition vocabulary (Resolved / Mitigated (partial) / Deferred / Accepted risk / Closed — not applicable) used consistently across this and the retest report. |
| [`03-pentest-retest.md`](03-pentest-retest.md) | Retest of each finding against the live, redeployed application, plus a regression pass of previously verified controls. |

## Outcome at a glance

| ID | Finding | Final disposition |
|----|---|---|
| F-1 | Registration returns HTTP 500 on all valid sign-ups | Resolved, confirmed |
| F-3 (spray) | Login lockout has no per-address limit on distinct usernames | Mitigated (partial), confirmed |
| F-3 (single-account) | Login lockout rejects even the correct password once tripped | Deferred |
| F-4 | Possible log injection via login `username` | Closed — not applicable |
| F-5 | Username enumeration via the registration form | Accepted risk |
| F-6 | Unauthenticated HTTP 500 on an over-length search parameter | Resolved, confirmed |
| F-2 | Non-production WSGI server disclosed in response headers | Accepted risk |

Two findings (F-1, F-6) were fully resolved and confirmed against the live deployment. One
(F-3) was split into two scenarios: the specific gap demonstrated in testing — username
spraying from a single address — was mitigated and confirmed; a related but distinct gap —
hard lockout of a single targeted account — was deliberately deferred rather than addressed
in this round. One (F-4) was investigated and closed as not exploitable under the current
logging configuration. Two (F-5, F-2) were accepted as permanent characteristics of this
deployment, with no code or configuration change planned.

## Process

Each code change in this engagement followed a test-first workflow: a failing test encoding
the expected behavior was written before the implementation that satisfies it. This is
recorded per finding in `02-mitigations.md`. Status language throughout these documents
distinguishes "the code was changed and the test suite passes" from "the fix is confirmed
against the live deployment" — the former is recorded in the mitigations document, the
latter only after the retest in `03-pentest-retest.md` actually exercises it.
