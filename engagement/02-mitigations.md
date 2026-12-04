# Mitigations — Threat Intel Aggregator

Companion document to `01-pentest-initial.md`. For each finding, this records the root
cause, the decision taken, and how the fix (where one was made) was implemented. Code
changes in this project follow a test-first workflow: a failing test is written to encode
the expected behavior, then the implementation is changed to satisfy it. Where that
applies, it is noted below. Whether a given change actually closes the finding against the
live deployment is determined by retest, not by the test suite passing — see
`03-pentest-retest.md`.

**Disposition vocabulary used throughout this document and the retest report:**

| Disposition | Meaning |
|---|---|
| Resolved | Root cause addressed; verified against the live deployment. |
| Mitigated (partial) | The scenario tested is addressed; a related scenario is explicitly out of scope for this round. |
| Deferred | A real, acknowledged gap. Not addressed this round. Planned for future work. |
| Accepted risk | A deliberate, permanent decision not to change this. No future work planned. |
| Closed — not applicable | Investigated and determined not to be exploitable as configured. |

---

## F-1 — Registration returns HTTP 500 on all valid sign-ups

**Disposition: Resolved**

**Root cause.** The `db.sqlite3` database file was owned by `root:root` instead of the
application's service account, leaving it unwritable by the process handling requests. Every
read-only code path (credential checks, browsing existing data) worked normally, which is
why only registration — the only unauthenticated write path — failed. This is an environment
and deployment-configuration defect, not an application code defect: the application's own
logic for creating a user account was correct.

This same condition is also the reason the login rate limiter did not appear to engage
during early testing: that limiter persists its attempt counters to the same database, so it
silently failed to record anything until the database became writable. One environmental
cause explains both symptoms.

**Fix.** Corrected file ownership and permissions on `db.sqlite3` so the service account can
write to it. No application code was changed. This is a configuration fix, not a test-first
code change, and is verified by functional check: registration now returns a redirect and
the account is persisted.

**Process note.** This condition recurred once after an administrative `git pull` was run as
`root` rather than as the service account, which reset file ownership. The operating
procedure going forward is to run all application-management commands as the service
account, never as `root`, to prevent recurrence.

---

## F-3 — Account-lockout denial of service

This finding covers two related but distinct scenarios, and they are tracked separately
below because the fix made this round addresses only one of them.

### Scenario A: username spraying from a single source address (many usernames, one address)

**Disposition: code changed, test written — see `03-pentest-retest.md` for confirmation**

**Decision.** Add a per-source-address limit on the number of *distinct usernames* attempted
within a rolling window, independent of the existing per-username lockout. This closes the
specific gap the pentest demonstrated — one address locking out many different accounts —
without changing the behavior of the existing per-username control.

**Implementation (test-first).** New primitives were added to the rate-limiting module to
track distinct-username attempts per source address and evaluate them against a threshold:
recording an attempt, counting distinct usernames seen for an address within a window, and
determining whether that address has exceeded the configured limit. Unit tests were written
first to specify this behavior — including that tracking is per-address, that entries expire
after the window, and that the primitives reject a non-timezone-aware timestamp — followed by
integration tests exercising the login flow directly: five distinct usernames tried from one
address trips the new limiter on a sixth, while a single username retried repeatedly does not
trip it (that remains governed by the existing per-username control). The implementation was
written to satisfy these tests.

### Scenario B: hard lockout of a single targeted username

**Disposition: Deferred**

**Decision.** Not addressed this round. The existing behavior — five failed attempts on one
username lock out even the correct password for the remainder of the window — is unchanged.
This is a real, acknowledged gap: an attacker who already knows (or enumerates, see F-5) a
target's username can still lock that one account out. Addressing it would mean replacing
the hard lockout with a different control, such as incremental backoff or a design that never
rejects a correct credential outright. That is future work and has not been implemented or
tested in this round.

---

## F-5 — Username enumeration via the registration form

**Disposition: Accepted risk**

**Decision.** No code change planned. The registration form will continue to return a
distinct message when a submitted username is already taken. This is treated as a permanent,
deliberate tradeoff for this deployment rather than a defect scheduled for a fix: closing it
would require a different registration flow (for example, a generic post-submission message
regardless of outcome, or an email-confirmation step), which is a larger design change than
this engagement's scope covers.

This decision is made with the F-3/F-5 chaining risk noted in the initial report in mind: the
Scenario A fix above limits how many usernames a single address can spray against in the
login flow, which reduces — but does not eliminate — the practical impact of chaining
enumeration into account lockout.

---

## F-6 — Unauthenticated HTTP 500 on an over-length search parameter

**Disposition: code changed, test written — see `03-pentest-retest.md` for confirmation**

**Root cause.** The search parameter is passed directly into a case-insensitive SQL `LIKE`
lookup with no length check. A sufficiently long value produces a pattern that exceeds
SQLite's internal limit on `LIKE` pattern length, which raises a database error that the view
does not catch.

**Decision.** Reject overly long search input before it reaches the database, rather than
attempting to catch the underlying database error. A 200-character cap was chosen as well
beyond any realistic search term.

**Implementation (test-first).** Two tests were written first: a query of 201 characters must
return 400, and a query of exactly 200 characters must return 200. The view was then changed
to validate the search parameter's length and return 400 before constructing the database
query when it is exceeded.

---

## F-4 — Possible log injection via login `username`

**Disposition: Closed — not applicable**

**Resolution.** Resolved by reviewing the logging configuration directly rather than by
further black-box testing, since whether this is exploitable depends on what the server
actually writes to its logs — something black-box testing cannot observe. The review found:

- No custom log formatter is configured; the default format is used.
- The only logger relevant to request handling (`django.request`, level `ERROR`) fires only
  on a 500 response. A failed login returns 200, so this logger never fires on that path at
  all.
- Even on a 500, the default error log records the request path and the exception traceback —
  it does not record POST body or form field values. The username submitted at login is never
  written to any log record under this configuration.

No sink exists for the attacker-controlled value, so there is no injection path. No code
change was made. If logging is changed in the future to record submitted usernames (for
example, for audit purposes), this should be re-opened and the recorded value should be
sanitized (e.g., via `repr()` or control-character stripping) before being written.

---

## F-2 — Application served by a non-production WSGI server

**Disposition: Accepted risk**

**Decision.** No change planned for this deployment. Running behind a production WSGI/ASGI
server and a reverse proxy, and suppressing the version-disclosing `Server` header, are
standard production-hardening steps, but this instance is deployed as a lab exercise target
rather than a production service, and that deployment posture is treated as a permanent,
deliberate characteristic of this environment rather than a defect with planned remediation.

---

## Other observations from the initial report

**Plain HTTP / no TLS, and `SECRET_KEY` generated per process: Accepted risk**, for the same
reason as F-2 — this is a lab deployment posture, not a defect with planned remediation.

**Registration throttle keyed on the direct connection address: Closed — not applicable** to
this deployment, since there is no reverse proxy in front of the application; it would need
revisiting if one were added.
