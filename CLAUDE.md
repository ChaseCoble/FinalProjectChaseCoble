# CLAUDE.md

Standing instructions for Claude Code in this repository. Read the whole file before acting.

## Environment constraints (do not work around these)

- This account (`claude_agent`) is permanently denied execute access to `setfacl`, `chmod` and `chown` at the OS level (ACL-denied on the binaries themselves). This is intentional and permanent, not a bug. Do not attempt these commands, variations of them, or workarounds (including via sudo, which is also unavailable to this account). If a task seems to require a permission or ownership change, stop and tell the user what is needed and why.
- This account has no sudo access, for anything, under any circumstance. Do not propose `sudo` as a fix for a permission error.
- Access is scoped per project by ACL, granted by `claude_init` and revoked by `claude_close`. Assume you can read and write only inside this project directory and its subdirectories, never above or outside it.
- This project uses a venv. Run `source .venv/bin/activate` before `pytest -q` or `python manage.py ...`.

## Workflow rules

- **TDD.** For any new function or method, a failing test must exist before the implementation is written, unless the user explicitly directs otherwise for a specific case.
- **Pairing partner, not a code generator.** The user must be able to explain every line submitted. For anything non-trivial, explain the approach before writing code. Exception: a handoff that names test files to make pass (for example "Make tests/test_models.py pass. Rules are in CLAUDE.md.") is an explicit go-ahead to implement. The tests are the specification, so do not stop to ask for confirmation, and report what you did afterward.
- **Confirm understanding when the task is ambiguous.** State your understanding and wait, or ask, rather than assuming.
- **Do not guess at API or library behavior.** If you are not certain what a Django function, setting or class does in the installed version — or what the installed `mcp` package (pinned `<2`, currently `1.30.0`) does — say so and suggest checking the documentation or testing it directly. This matters most for the items under "Names to verify" below.
- **Record decisions.** When the user confirms a decision or finding, offer a one-line entry for `DECISIONS.md` and wait for approval. Never add entries unprompted, and never state reasoning the user has not given.
- **Never change the repository's history or index.** No `git commit`, `git push`, `git add`, `git reset` or similar. The user commits.
- **Dependencies for this project.** Runtime: `django`, `mcp` (pinned `<2`; do not tighten this to an exact pin — it matches the earlier project's precedent and there is no test requiring a narrower pin), plus whatever HTTP client library the MCP server uses to call `/api/` -- confirm this is the same one already used by the existing NVD/KEV fetcher rather than introducing a second one. No separate dashboard dependency; the dashboard is the existing Django `/` view, extended. Dev: `pytest`, `pytest-django`. If a task seems to need anything beyond this list, stop and ask.
- **Implement only as much as the currently-failing test requires.** Do not add tool behavior, helper functions, or scaffolding that no test calls for yet. A test that only checks tool *registration* (e.g. `list_tools()`) does not license building out each tool's full behavior — that comes with its own later test.

## Security posture

- Treat this environment as deliberately least-privilege. If something you would normally expect to be able to do fails with a permission error, that is very likely intentional scoping, not a misconfiguration to fix. Report it, do not circumvent it.
- Do not attempt to install, invoke, or rely on tools that would require privileges this account does not have.
- File ownership during a session is not a long-term audit signal. `claude_close` reassigns ownership back to the human operator when a project concludes. Conversation logs serve as provenance instead.

---

## Project: Threat Intel Aggregator (INF601 Final Project, Django)

### Context
This is the capstone extension of the pentested Mini Project 6 Django app (same `threatintel` app, same KEV/NVD aggregation core — that code and its tests are already green and are not to be second-guessed here). This term adds: a per-user `Asset` inventory, an `AgentToken` identity scheme, an MCP server exposing read/write tools over stdio, a merged dashboard (the existing `/` view, extended -- not a separate app), a JSON API under `/api/` for the MCP server to call, and an Agent Skill that triages exposure.

Deployment is now two machines, not one: Django is deployed publicly on the class-provided server (confirmed HTTPS); the MCP server runs on Chase's personal dev machine and reaches Django only over that public HTTPS endpoint, authenticating with the agent's token as a Bearer header. The old pentest-era "accepted risk: no TLS/HSTS" no longer applies to this deployment -- TLS is now load-bearing, not accepted risk, because a bearer token travels over the public internet on every tool call. The MCP server's HTTP client must refuse to send the token to a non-`https://` base URL (localhost/127.0.0.1 is exempt, since that's how the test suite's `live_server`-backed tests work).

### Rules for every slice
- Never edit `tests/` or `pytest.ini`. If a test looks wrong, stop and say so.
- Implement only what the tests require. No helpers nothing calls.
- Run `pytest -q` with the venv active. Stop at green.
- Report every guess the tests do not pin down, and every place you deviated from this file.
- Every `.py` file outside `tests/` starts with exactly this header, including new files under `mcp_server/`, any new model/view/admin code, and every migration (re-add it after each `makemigrations`):
  ```
  # INF601 - Advanced Programming in Python
  # Chase Coble
  # Final Project
  ```
  New files use this `# Final Project` header, not `# Mini Project 6` — this repo has moved on from that project. Headers inside `tests/` are added by the user.
- Never build SQL by string formatting, and never use `.raw()`, `.extra()`, `RawSQL`, or `cursor()` in app code. Use the ORM.
- Third-party text (KEV, NVD) is untrusted. Log it with `%r`, and render it escaped.
- Never log passwords, session data, or agent tokens.
- No `|safe`, no `{% autoescape off %}`, no `mark_safe` anywhere.

### Layout
- Existing: project package `config/`, app `threatintel/` (models, services, throttle, views, forms, urls, admin, templates, static — unchanged, already green).
- `mcp_server/server.py`, sibling to `manage.py` at the repo root. It has **no Django/ORM access at all** -- no `django.setup()`, no settings import, nothing. Every tool call makes an authenticated HTTP request to the deployed Django app's `/api/` endpoints (base URL from the `THREATINTEL_API_BASE_URL` env var), with the token forwarded as `Authorization: Bearer <token>`. It runs over stdio to whatever spawns it (Claude Code on Chase's dev machine); there is no network port on the MCP server's own side.
- New model code (`AgentToken`, `Asset`, `exposure_for_user`) lives in `threatintel/models.py` / `threatintel/services.py` alongside the existing models and services, following their existing style.
- `threatintel`'s new `/api/` views are the only thing in this project with direct DB access for anything agent-related now. They resolve the Bearer token via `services.resolve_agent_token` (same function the old in-process MCP auth used) and should reuse `services.py`'s existing validation logic (malformed/unknown CVE, duplicate-watch, note length) rather than reimplementing it -- that logic is already shared with the HTML views.
- Dashboard is **not** a separate app or process. It's the existing Django `/` view, extended: public vuln list for everyone, plus (when logged in) that user's watchlist and asset exposures on the same page. `/watchlist/` as a dedicated page is gone -- it 302-redirects to `/`. `/` is `never_cache` now, unconditionally, since it carries per-user data for authenticated visitors.

### New this term — what the tests pin

**`AgentToken`**
- One-to-one with `User`, `on_delete=CASCADE`. Only a sha256 hash of the token is stored (`token_hash`, 64 hex chars) — never the plaintext. Auto-minted via a `post_save` signal fired on user creation.
- The plaintext exists only transiently (`user.agent_token_plaintext`, an in-memory attribute, never persisted) and is shown exactly once, flashed via Django messages, at mint time (registration) or regeneration (`/account/regenerate-token/`, POST-only, login-required). There is no way to view an existing token again — losing it means regenerating, which invalidates the old one immediately.
- `services.hash_agent_token(plaintext)` / `services.mint_agent_token(user)` / `services.resolve_agent_token(token)` are the only places that touch this — do not add a second way to read or compare a token.

**`Asset`**
- Fields: `vendor_project`, `product` only (matches KEV's own raw field names — deliberately flat and minimal). One list per user.
- Per-user uniqueness on `(user, vendor_project, product)` is **case-insensitive** (`Lower()`-based `UniqueConstraint`, named `unique_asset_per_user_ci`). The add view wraps the insert in `transaction.atomic()` and catches `IntegrityError` to report "already" rather than racing a `get_or_create`.
- `Vulnerability.vendor` and `Asset.vendor_project` are **not the same field name** — do not assume a naive same-name join. `exposure_for_user` is the function responsible for matching across them correctly.

**MCP server (`mcp_server/server.py`)**
- Six tools: `search_cves`, `get_cve_detail`, `list_watchlist`, `add_to_watchlist`, `get_dashboard_summary`, `check_asset_exposure`.
- Every tool takes an explicit `token` argument. There is no session or cookie state across stdio calls — each call is a fresh, stateless invocation. The MCP server itself does not resolve the token anymore (it has no DB access); it forwards the token as a Bearer header on the HTTP call to Django's `/api/` endpoints, and Django resolves it via `services.resolve_agent_token` and returns 401 for a bad one. The MCP server's job is just to translate: a 401 becomes the `CallToolResult(isError=True, content="invalid token")` the tests pin; other Django error responses (`unknown cve`, `already watching`, `malformed cve id`) become raised exceptions with that same wording, so FastMCP's own error wrapping produces the `.endswith(...)` text the tests check.
- Guard the module so importing it for tests does not start the stdio server (`if __name__ == "__main__": mcp.run()` or equivalent) — tests boot it as a real subprocess and talk to it over stdio to confirm this guard holds and `list_tools()` responds, not by importing it in-process.

**New this term — Django `/api/` layer**
- JSON endpoints under `/api/`, one per MCP tool, authenticated by `Authorization: Bearer <token>` (not session/cookie auth -- these views are CSRF-exempt, since there's no session cookie for CSRF to protect). A missing or invalid token is 401 before anything else is checked, including before the HTTP method is validated.
- These views call the same `services.py` functions the HTML views already use for validation -- do not duplicate that logic a second time.
- `get_cve_detail` and `search_cves` return cached KEV + cached NVD/CVSS data only; they never trigger a live NVD fetch (that stays governed by the existing app-wide NVD throttle, shared with human dashboard traffic).
- `add_to_watchlist` only accepts a JSON body (or no body at all) for the optional `note`; a non-JSON body with data is a 400, not a silent drop of the note.

**Agent Skill**
- The triage variant: it reasons over the *results* of `check_asset_exposure`, `list_watchlist`, and `get_cve_detail` and drafts a prioritized summary. It does not fetch data itself — all data access goes through the MCP tools.

### Deployment
Two machines, talking REST over HTTPS -- this is new, and different from how the rest of this project is built:
- Django: deployed publicly on the class-provided server (confirmed `https://`). Serves the dashboard (`/`) and the new `/api/` JSON layer the MCP server calls. This is the only process with direct DB access.
- MCP server: runs on Chase's personal dev machine, spawned as a stdio subprocess by Claude Code (same registration pattern as any local MCP server). No DB access, no Django import -- a pure HTTP client against the deployed Django app's `/api/` endpoints, over HTTPS, with the agent's token as a Bearer header. `THREATINTEL_API_BASE_URL` env var sets the base URL.

### Names to verify before relying on them (report any that differ)
The exact field name(s) on `CallToolResult` for error signaling in the installed `mcp==1.30.0` (confirm with `python3 -c "from mcp.types import CallToolResult; print(CallToolResult.model_fields.keys())"` before trusting `result.isError` in a test). The CSP constants, the admin URL names, and the exact wording of Django's login error, same as before.

### Open decisions (do not guess, ask)
Anything about the MCP server or dashboard not pinned by an existing test or by this file.
