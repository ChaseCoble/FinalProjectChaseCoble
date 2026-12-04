# Threat Intel Aggregator (Django)

A Django web application that aggregates known-exploited vulnerability data from the CISA
KEV catalog and supplementary CVE detail from the NVD API, letting registered users browse,
search, and maintain a personal watchlist and asset inventory with private notes. A JSON API
and an MCP server let an AI agent act on a user's behalf — searching CVEs, checking which of
their registered assets are exposed, and managing their watchlist — using the same identity
and access scoping as the web dashboard.

## Features

- Ingests and displays entries from the CISA Known Exploited Vulnerabilities (KEV) catalog
- Looks up supplementary CVE detail from the NVD API, with graceful degradation to
  KEV-only data if NVD is unavailable
- User registration and authentication
- Per-user watchlist with private notes, access-scoped so one user cannot read, edit, or
  delete another user's entries
- Per-user asset inventory (vendor/product pairs) with automatic exposure matching against
  the KEV catalog — the dashboard shows which of your assets are affected by a known-exploited
  vulnerability, alongside your watchlist, in one merged view
- Search across tracked CVEs
- `AgentToken`-based identity for programmatic access: a per-user token (shown once, hashed
  at rest, never recoverable — only regenerable) authenticates API and MCP tool calls as that
  user, scoped exactly the same way the web dashboard is
- A JSON API (`/api/`) and an MCP server exposing six tools over stdio, so an AI agent can
  search CVEs, check asset exposure, and manage a watchlist on the user's behalf — see
  "Agent access" below
- Hardened for exposure to untrusted traffic: CSRF protection, a strict Content-Security-Policy,
  standard security response headers, and rate limiting on registration, login, and
  refresh actions

## Tech stack

- Python 3.13, Django 6.1
- SQLite, with foreign-key-enforced relations between users, watchlist entries, assets, and notes
- `mcp` (pinned `<2`) for the MCP server; its HTTP calls to the `/api/` layer use the standard
  library (`urllib`), the same client this project's NVD/KEV fetcher already uses — no new
  HTTP dependency was introduced for this
- Bootstrap for the front end
- Automated tests via the Django test runner / pytest

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Environment variables

The application reads its configuration from environment variables rather than hardcoding
it in `settings.py`. These must be set before running any `manage.py` command
(`runserver`, `migrate`, `test`, etc.):

| Variable | Required | Purpose |
|---|---|---|
| `DJANGO_SECRET_KEY` | Yes | Cryptographic signing key for sessions, CSRF tokens, and password-reset tokens. Generate your own per environment — never reuse one, and never commit a real one to this repository. |
| `DJANGO_ALLOWED_HOSTS` | Yes | Comma-separated list of hostnames Django will accept requests for. |
| `DJANGO_ADMIN_URL` | No (defaults to `staff-console/`) | Path segment the Django admin is mounted at. The default is already non-obvious; if you override it, pick something equally unguessable — never set this to the well-known default (`admin/`), in any deployment exposed beyond localhost. |
| `DJANGO_SECURE_COOKIES` | No (defaults off) | When set, marks session and CSRF cookies `Secure` (browser will only send them over HTTPS). Turn this on for any deployment actually served over HTTPS — leaving it off on an HTTPS deployment is weaker than the code is capable of. |
| `DJANGO_HSTS_SECONDS` | No (defaults off) | When set to a nonzero value, enables HTTP Strict Transport Security for that many seconds. Same guidance as above: turn it on once you're genuinely serving over HTTPS. |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | No (defaults empty — required once served over HTTPS) | Comma-separated list of origins Django will accept unsafe (POST/PUT/DELETE) requests from, **scheme included** (e.g. `https://your-deployed-app.example`). Django's CSRF protection checks the `Origin` header against this list for any HTTPS request; without it, every form POST (including registration and login) on a public HTTPS deployment fails CSRF validation even with a correct token. Not needed for local HTTP development. |

Generate a real secret key rather than typing one in by hand:
```bash
python -c "import secrets; print(secrets.token_urlsafe(50))"
```

**Set them for local development** — pick one:

Export them directly in your shell (simplest; lost when the shell closes):
```bash
export DJANGO_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(50))')"
export DJANGO_ALLOWED_HOSTS="127.0.0.1,localhost"
```

Or put them in a local file and source it before running the app:
```bash
cat > .env.local <<'EOF'
DJANGO_SECRET_KEY=replace-with-output-of-the-command-above
DJANGO_ALLOWED_HOSTS=127.0.0.1,localhost
EOF
set -a; source .env.local; set +a
```
Confirm `.env.local` (or whatever name you use) is covered by `.gitignore` before creating
it — this file will contain a real secret key and must never be committed.

Then apply migrations, create the database-backed cache table, and run the app:
```bash
python manage.py migrate
python manage.py createcachetable
python manage.py runserver
```

`createcachetable` is a one-time step, separate from `migrate` — Django's database-backed
cache (used here to back the rate limiters) is not managed by the normal migration system,
so skipping this step produces a confusing `OperationalError: no such table` on the first
request that touches a rate-limited view (registration, login) rather than on startup. Run
it once per fresh database; running it again against a database that already has the table
will error, so don't add it to a script that runs on every deploy.

### Deploying with `DEBUG=False`

Django's development server (`runserver`) only serves static files automatically when
`DEBUG=True`. Any deployment running with `DEBUG=False` — which this project's security
posture requires outside of local development — needs an explicit step to serve them
instead. This project uses [whitenoise](https://whitenoise.readthedocs.io/) for that:

```bash
pip install -r requirements.txt   # includes whitenoise
python manage.py collectstatic --noinput
```

`collectstatic` must be re-run after any change to static assets or to the `STORAGES`
setting in `settings.py`, since it's what builds the hashed-filename manifest whitenoise
serves from.

If the deployment is served over HTTPS (it should be, for anything public), also set
`DJANGO_SECURE_COOKIES=1`, a nonzero `DJANGO_HSTS_SECONDS`, and `DJANGO_CSRF_TRUSTED_ORIGINS`
(scheme included) — see the environment variable table above. Skipping `CSRF_TRUSTED_ORIGINS`
is the single most common way a deployment looks fine (pages load, you can browse) but every
form submission 403s. Run `python manage.py check --deploy` and address anything it flags
before treating a deployment as production-ready.

**After deploying new code, always run `python manage.py migrate` against the deployed
database before assuming the app works.** A `git pull` on its own doesn't apply pending
migrations — a database that's missing recent migrations will fail or silently misbehave
on the features those migrations back, not fail loudly at startup. Likewise, a `git pull`
on its own doesn't restart whatever process is already running `manage.py runserver` —
restart it explicitly after pulling, or you'll be testing against the old code while
believing it's current.

## Agent access (MCP server and `/api/`)

An AI agent can act as a specific user — searching CVEs, listing or adding to that user's
watchlist, and checking which of their assets are exposed — through a small JSON API
(`/api/`) and an MCP server (`mcp_server/server.py`) that calls it.

**Getting a token.** Every user gets an `AgentToken` automatically when their account is
created. The plaintext token is shown exactly once, right after registration (or after
using "regenerate token" on the account page) — there is no way to view it again afterward.
Losing it means regenerating, which immediately invalidates the old one. Only a hash of the
token is ever stored.

**The `/api/` layer.** A small set of endpoints under `/api/`, one per MCP tool, authenticated
by sending the token in a custom header: `X-Agent-Token: <your-token>`. The token is
deliberately kept off the standard `Authorization` header so it never collides with a
reverse proxy or CDN in front of the deployment that uses `Authorization` for its own
access control (see below). These endpoints are not meant to be used directly from a
browser — they exist for the MCP server to call, and return JSON, not HTML.

**Optional: a proxy or CDN in front of the deployment.** If the app is deployed behind
something that itself requires HTTP Basic Auth before any request reaches Django (common
for a restricted staging/class environment), set two more variables and the MCP server
will send that credential too, on every call:

```bash
export THREATINTEL_PROXY_USER="your-proxy-username"
export THREATINTEL_PROXY_PASS="your-proxy-password"
```

Both must be set for this header to be sent; if either is missing, requests go out without
it. These are separate from, and unrelated to, the agent token — one gets you past the
proxy, the other identifies you to the app.

**Running the MCP server.** `mcp_server/server.py` has no database access of its own — it's
a pure HTTP client against this app's deployed `/api/` endpoints, over HTTPS. It needs one
required environment variable and two optional ones:

```bash
export THREATINTEL_API_BASE_URL="https://your-deployed-app.example/"
export THREATINTEL_PROXY_USER="your-proxy-username"   # optional, see above
export THREATINTEL_PROXY_PASS="your-proxy-password"   # optional, see above
```

(For anything other than `localhost`/`127.0.0.1`, `THREATINTEL_API_BASE_URL` must be an
`https://` URL — the server refuses to send the token anywhere else, since the token is a
long-lived credential and shouldn't travel in cleartext.)

Register it with an MCP-capable client (such as Claude Code) the same way you'd register
any local stdio MCP server, pointing the command at this file with those environment
variables set, for example:

```json
{
  "mcpServers": {
    "threat-intel-aggregator": {
      "command": "/path/to/.venv/bin/python3",
      "args": ["/path/to/mcp_server/server.py"],
      "env": {
        "THREATINTEL_API_BASE_URL": "https://your-deployed-app.example/",
        "THREATINTEL_PROXY_USER": "your-proxy-username",
        "THREATINTEL_PROXY_PASS": "your-proxy-password"
      }
    }
  }
}
```

Register this locally (not committed to the repo) — it carries real credentials. Note that
this only isolates those credentials from the MCP protocol channel itself (a tool call never
returns them); it does not isolate them from a coding agent that also has ordinary shell or
file access on the same machine the MCP server runs on. True isolation would mean running
the MCP server as a separate, less-privileged OS account — out of scope here, but worth
knowing if this setup is ever handling a credential that matters beyond a class project.

**The six tools:** `search_cves`, `get_cve_detail`, `list_watchlist`, `add_to_watchlist`,
`get_dashboard_summary`, `check_asset_exposure`. Every tool call requires the token and acts
only as that token's user — there's no way to act as anyone else through these tools.

**Triage skill.** `skills/threat-intel-triage/SKILL.md` teaches an agent to pull a user's
exposures, cross-reference their watchlist, and return a prioritized "fix this first" list
using only these tools — it never fetches or guesses at vulnerability data itself. For an
MCP-capable client to actually discover and load this skill automatically, a copy also needs
to live at `.claude/skills/threat-intel-triage/SKILL.md` (or your client's equivalent
project-skill location) — the copy under `skills/` is kept as the documented deliverable.

## Running the tests

```bash
python manage.py test
# or, if pytest-django is configured:
pytest
```

This project follows test-driven development: for each feature or fix, a failing test was
written first to specify the expected behavior, and implementation code was written
afterward to satisfy it. The test suite is the executable record of those requirements —
running it is the fastest way to confirm the application still behaves as specified.
This also follows my attention triage: tests are written closely and exhaustively, while implementation can be more cursory, since the tests catch regressions.
**`tdd-workflow` skill.** `.claude/skills/tdd-workflow/SKILL.md` formalizes the implementer
side of this process as an Agent Skill. Given a test that has already been written and is
currently failing, it confirms the failure is for the right reason (missing behavior, not a
typo or import error), writes the minimum implementation needed to make it pass without
touching the test itself, and reports the actual before/after test counts rather than a
narrative claim of success. It deliberately does not write tests — this project keeps that
as a separate step, done by a person or a separate assistant, before this skill is ever
invoked. First used to drive the `Asset`/`AgentToken` Django admin registration fix described
in the AI usage disclosure below.

## AI usage disclosure

I designed and built this project's architecture, infrastructure, and process. AI tools
were used for specific, bounded tasks under my direction and review — not as an
unsupervised author of this repository.

**What I did directly:**
- Decided the application's architecture, including the port from the original Flask
  version of this project to Django, and specified the security requirements this version
  needed to meet, since it would serve as a live attack target for other students in class.
- Designed and built the isolated environment this application runs in for that
  exercise — network isolation, host provisioning, service configuration, and the egress
  controls on what the application and its tooling can reach — and diagnosed
  environment-level problems myself from direct evidence (for example, tracing a
  registration failure to a file-ownership problem using the application's own logs, not
  by asking an AI what was wrong).
- Wrote the `CLAUDE.md` contract that bounds how AI-assisted implementation is allowed to
  proceed on this project: it may not modify tests, may not commit changes, and must
  report every assumption instead of resolving ambiguity on its own.
- Reviewed every AI-assisted test, implementation change, and document before accepting
  it, and rejected or corrected output that was wrong, imprecise, or overclaimed something
  not yet verified — including catching a misplaced pair of tests, status language that
  described a fix as "verified" when only the test suite had passed, and inconsistent
  terminology in an early draft of the security report.
- Made every scoping and risk-acceptance decision reflected in this project's security
  documentation — what gets fixed, what gets deferred, and what gets accepted as a
  permanent tradeoff — and authored every commit.

**Where AI assistance was used, within that process:**
- I wrote failing tests with the assistance of Claude for library specific syntax before
  any implementation existed to satisfy them.
- A separate AI coding agent (Claude Code) implemented application code against those
  tests, operating under the `CLAUDE.md` contract above.
- During the live security exercise, an AI coding agent ran black-box tests against the
  deployed application from a separate host and reported candidate findings, which I then
  reviewed — discarding retracted false leads and overclaiming language — before using
  them to decide the mitigations in this project's security documentation.
- AI assistance helped produce an initial draft of that security documentation, which I
  then edited for factual accuracy and consistent terminology before finalizing it.

**This capstone round** extended that process to the Agent Skill, the MCP server, and the
token/API architecture added this term. 

Specific decisions and catches from this round:
- I decided the `AgentToken` redesign (hash-at-rest instead of plaintext) and the dashboard
  merge (watchlist and exposures folded into the existing public view instead of kept as
  separate pages).
- When the test-writing assistant drifted into writing implementation code for one tool
  instead of discussing test gaps and syntax, I caught it and told it to stop.
- I identified the deployment constraint that mattered most this round myself: a stdio MCP
  server has to run on the same machine as whatever spawns it, which meant it couldn't live
  on the class-provided grading server once I confirmed I had no sudo access there. I made
  the call to keep the MCP server on my own machine instead, calling the deployed app over
  HTTPS, and chose the token transport and the test strategy (both live-integration and
  isolated tests) used to build it.
- Mid-deployment, I noticed the class server wouldn't respond to a plain `curl` without a
  username and password, and flagged it as a likely conflict with the Bearer-token design
  before building anything further on top of it — confirmed with `curl -v` that it was a
  genuine proxy-level Basic Auth gate, not Django's own login, which meant the agent token
  had to move off the standard `Authorization` header entirely. I made the call to accept
  environment variables as sufficient isolation for the proxy credential rather than build
  out a separate, less-privileged OS account for the MCP server, given the time available.
- I verified before trusting, rather than after, at several points: I checked the class
  server's actual URL scheme myself before accepting that tokens were going out over HTTPS;
  when a reviewing AI agent claimed `CLAUDE.md` had been silently truncated, I checked the
  file directly myself before accepting or rejecting that claim (it turned out to be
  wrong); and when a tool call reported "invalid token" during deployment troubleshooting,
  I didn't take that message at face value — I reproduced the same request with `curl`
  independently and used the real response to find the actual cause, a stale deployment on
  the class server, rather than assuming my token or credentials were bad.
- I decided to revoke the test account's token immediately after the first live
  demonstration of the MCP tools, rather than engineer a way to keep it out of a session
  transcript — treating any credential that touched a demo as burned is the simpler and
  more reliable rule.
- I formalized the implementer side of the existing TDD process into its own Agent Skill
  (`tdd-workflow`) this round, scoped specifically to assume the failing test already
  exists rather than write it. First use was a small, real fix identified during review —
  registering `Asset` and `AgentToken` in the Django admin, with `AgentToken` locked to
  read-only since it only ever holds a hash — after I'd written the failing tests for it
  myself.

I treat AI-authored code and text the way I'd treat a draft from anyone else I'm
responsible for reviewing: useful, but not authoritative until I've checked it myself.

## License / Author

Chase Coble — FHSU, submitted as coursework. See repository history for commit-level detail
on individual changes.
