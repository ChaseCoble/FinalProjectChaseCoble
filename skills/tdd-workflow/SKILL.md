---
name: tdd-workflow
description: Use when implementing against a test that has already been written
  and is currently failing. For the implementer role only — assumes the failing
  test(s) already exist and were provided, not written by this skill. Never
  modifies, weakens, or removes a test to make it pass.
---

# TDD Workflow (Implementer)

A failing test (or set of failing tests) has already been written and handed to
you. Your job is to make it pass — not to write it, not to change it.

1. Run the test suite first and confirm the named test(s) actually fail, and fail
   for the expected reason (missing behavior) — not a typo, import error, or
   unrelated failure. If a test fails for a reason unrelated to missing
   implementation, report that instead of proceeding.
2. Write the minimum implementation code needed to make the failing test(s) pass.
   Do not edit, weaken, skip, or delete any test — not the one you're targeting,
   not any other.
3. Run the full test suite again and confirm it's green, with no previously-passing
   test now broken.
4. Report the actual before/after test counts and which tests changed status —
   never describe a change as "working," "fixed," or "verified" without that
   output to back it up.
5. If the test's intent is ambiguous, or satisfying it seems to require a decision
   beyond what the test itself specifies, stop and report the ambiguity rather
   than guessing and proceeding.
6. After passing all possible tests, report any testing gap. 

## What this skill does not do
- Does not write or choose what to test — tests are provided, not authored here.
- Does not modify, weaken, or delete any existing test, under any circumstance.
- Does not report a change as verified without the actual test run output.
