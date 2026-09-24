# ScamHunt CTF

A self-hosted competition platform where participants find **live scam websites** and the **crypto
wallets** they collect into. Every submission is checked automatically (DNS liveness, URLScan.io
history, domain age, wallet checksums) and scored on a live leaderboard. Admins moderate from a live
feed and export the results as spreadsheets or JSON for takedown and blocklist work.

Built for a short-lived workshop: many people signing up from one shared IP in a few minutes, one
admin team, one event at a time (with archived past events).

## Contents

- [Features](#features)
- [Quick start (Docker)](#quick-start-docker)
- [Running a workshop](#running-a-workshop)
- [Rules participants see](#rules-participants-see)
- [Wallet validation](#wallet-validation)
- [Enrichment](#enrichment)
- [Scoring](#scoring)
- [Admin panel](#admin-panel)
- [Exports](#exports)
- [Accounts and security](#accounts-and-security)
- [Architecture](#architecture)
- [Tests](#tests)
- [Differences from the original brief](#differences-from-the-original-brief)

## Features

| Area | What you get |
|---|---|
| Submissions | One site URL plus any number of wallets (default max 25). URLs may be defanged (`hxxps://evil[.]site`). Live per-row wallet check with chain auto-detect and a chain dropdown. One invalid wallet blocks the whole submission, and the form keeps everything that was typed. |
| Dedup | Each domain and each wallet is credited once per user per CTF. The database enforces this with partial unique indexes, so two quick clicks can't both score. If other users find the same domain or wallet, they still score, and admins see those submissions flagged as duplicates. |
| Enrichment | Runs in the background with Celery. It checks DNS, then searches URLScan (newest scan → result → domain age, falling back to RDAP/WHOIS). If URLScan has nothing and the site is live, it submits an unlisted scan. Results are cached per domain. Failures retry with backoff, and a sweeper picks up anything a crashed worker left behind. |
| Scoring | Points for the website and for each wallet, a not-on-URLScan bonus and a tiered new-domain bonus. Every change goes into an append-only ledger, which drives the score-over-time graph. Scoring config is versioned and changes are **not retroactive** until an admin runs **Rescore all**. |
| Leaderboard | Live ranking that refreshes every 10 s, with a step graph comparing the top hunters and the viewer (SVG, keyboard- and screen-reader-accessible, with a table view). Each hunter has a profile page. Past CTFs can be viewed from a dropdown. |
| Admin | Users (disable, reset password, delete = anonymize, adjust score, grant or revoke admin, per-user .xlsx), a live feed with inline invalidate and reinstate, a submission drill-down with a URLScan screenshot, per-wallet invalidation, score edits, the CTF window (minute-precision dropdowns), archive → new CTF, scoring versions, settings (URLScan key stored encrypted, registration mode and invite code) and an append-only audit log. |
| Exports | .xlsx raw, .xlsx deduped (domains and wallets with every finder), per-user .xlsx, and JSON or JSONL with one `{"site_url", "wallets": [{"address", "chain"}]}` object per unique site. The JSON exports can be limited to live sites only. |
| Deploy | `docker compose up -d`, or Debian 12 with systemd + nginx ([guide](docs/deploy-debian12.md)). Alembic migrations run automatically on start. |

## Quick start (Docker)

```sh
cp .env.example .env
# edit: SECRET_KEY (openssl rand -hex 32), POSTGRES_PASSWORD, ADMIN_PASSWORD,
#       DISPLAY_TIMEZONE, REGISTRATION_CODE, URLSCAN_API_KEY
docker compose up -d --build
docker compose ps                            # web should become "healthy" within ~1 min
curl -i http://127.0.0.1:8000/healthz        # HTTP 200 {"status":"ok"}  (note port 8000)
```

**Nothing on port 8000? `docker compose logs web`** (`-d` hides the logs). If it says the
database refused the login, the `pgdata` volume was created with an older `POSTGRES_PASSWORD`.
PostgreSQL only reads that setting the first time the volume is created. On a fresh install, run
`docker compose down -v && docker compose up -d --build`. The log also shows how to keep the data
instead.

This starts `web` (gunicorn), `worker` (Celery), `beat` (the sweeper), `db` (PostgreSQL 16) and
`redis`. The web port is published on `127.0.0.1:8000` only. Put nginx in front for TLS using
[deploy/nginx/scamhunt.conf](deploy/nginx/scamhunt.conf) (for Docker, delete its `/static/` block).

Sign in as `admin` / `ADMIN_PASSWORD`. You'll be asked to choose a new password straight away.

```sh
docker compose exec web flask reset-password admin --generate   # locked out
docker compose exec web flask create-admin alice                # another admin
docker compose logs -f worker                                   # watch enrichment
```

**Quick LAN test without TLS:** set `WEB_BIND=0.0.0.0:8000`, `SESSION_COOKIE_SECURE=false` and
`TRUSTED_PROXY_COUNT=0` in `.env`.

**Upgrading from the Phase 1 preview:** migration `0001` was extended in place during development.
If you ran the Phase 1 build, start from a fresh database with `docker compose down -v`, then
`docker compose up -d --build`. This deletes that database.

## Running a workshop

1. **Before the event**
   - **Admin → Settings:** paste the URLScan API key (stored encrypted). Set the registration mode
     and a per-event invite code. The default is `invite_code` with `scamhunt-workshop`, so change it.
     Matching ignores case and spaces.
   - **Admin → CTF:** name the event and set the open and close times. Minute-precision dropdowns
     use `DISPLAY_TIMEZONE`.
   - **Admin → Scoring:** check the point values and new-domain tiers.
2. **Sign-up:** hand out the URL and invite code. Nothing throttles sign-ups or logins per IP or
   in total, so a room behind one NAT works fine. The only login limit is **failed** attempts per
   username (10 per 15 minutes), which stops guessing one account's password. For a large room,
   raise `GUNICORN_WORKERS`: each login hashes with 64 MiB of memory by design.
3. **During the event:** watch **Admin → Live feed**. Rows appear within 5 s, filter by
   duplicates / pending / failed / invalidated, and actions work inline. The leaderboard refreshes
   every 10 s.
4. **After the event:** download the exports, then **Admin → CTF → Archive and start new**. The old
   CTF stays viewable on the leaderboard and in exports, and the new one starts at zero.
5. **Tear down:** it's a temporary service. `docker compose down -v` removes all data.

## Rules participants see

These are shown next to the submit form:

- One submission = one scam site plus every wallet address it shows.
- The site must be **live**. If its domain doesn't resolve, the whole submission scores 0,
  wallets included, because there's no way to confirm the wallets were on the site.
- You're credited for each domain and each wallet once per CTF.
- **If you find another domain using wallets you've already reported, just submit the domain.**
- If a domain you already reported starts showing a *new* wallet, submit it again with that wallet.
  Only the new wallet scores, and the domain isn't credited twice.
- For `0x…` addresses, pick the network the site actually uses. The same address on two chains
  counts as two wallets.

## Wallet validation

Invalid wallets are a **hard block**. The same Python code runs the live check in the form
(`POST /api/wallets/check`, debounced as you type) and the server-side check on submit. The worker
re-validates again during enrichment.

| Chain | Accepted formats | Checksum |
|---|---|---|
| Bitcoin | `1…` P2PKH, `3…` P2SH, `bc1q…` SegWit v0, `bc1p…` Taproot | Base58Check / Bech32 (BIP-173) / Bech32m (BIP-350) |
| Ethereum, BNB Smart Chain, Polygon, Arbitrum, Optimism, Avalanche C-Chain | `0x` + 40 hex | EIP-55 (Keccak-256) when mixed-case |
| Avalanche X-Chain | `X-avax1…` | Bech32 |
| Tron | `T…` (version 0x41) | Base58Check |
| Litecoin | `L…`, `M…`, `ltc1…` | Base58Check / Bech32 |
| Dogecoin | `D…` | Base58Check |
| Dash | `X…` | Base58Check |
| Bitcoin Cash | `bitcoincash:q…`, bare `q…`/`p…`, legacy `1…`/`3…` (stored as CashAddr) | CashAddr BCH code |
| Cardano | `addr1…` (Shelley mainnet) | Bech32 |

- **Auto-detect:** the address format picks the chain, and the dropdown can override it.
  A `0x` address defaults to **Ethereum**, and the dropdown lists the other EVM networks first.
  An address on the wrong chain (such as a Tron address tagged ETH) is rejected with a message
  naming the right chain.
- **EIP-55:** a mixed-case `0x` address must match its checksum exactly, so one mistyped letter
  is caught. All-lowercase or all-uppercase addresses carry no checksum under EIP-55, so they're
  accepted and stored in checksummed form.
- **Dedup key** is per chain: `eth:0xabc…` and `bsc:0xabc…` are different wallets.

## Enrichment

The submit request never waits on an external API. The submission is saved as `pending` and a
Celery task is queued. The worker then does the following:

1. **DNS:** resolves A/AAAA/CNAME with a 5 s timeout → `live` or `dead` (NXDOMAIN or no records).
   SERVFAIL and timeouts count as transient and are retried.
2. **URLScan, cached per domain.** A domain is looked up once, ever, however many people submit it.
   The `domain_intel` row is locked while this runs, so two workers never search the same domain twice.
   - It searches `page.domain:("d" OR "www.d")`, takes the newest scan, fetches its result, and
     stores the JSON, screenshot URL and `apexDomainAgeDays`.
   - If nothing is found **and** the domain is live, it submits a scan (visibility `unlisted` by
     default; configurable), polls every 15 s for up to 5 min, and stores the result.
   - Our own scan never counts as "found on URLScan": that bonus measures whether *someone else*
     had already scanned it.
   - Without an API key, URLScan is skipped. Submissions still complete, but the not-on-URLScan
     bonus can't be judged, so it scores 0 ("URLScan status unknown"). Add the key before the
     event. If you add it later, **Re-run enrichment** on the affected submissions.
3. **Domain age:** taken from URLScan. If URLScan has no age and `WHOIS_FALLBACK_ENABLED`, an RDAP
   lookup through rdap.org runs once per domain, with the answer cached. The registration *date* is
   stored, so each submission gets the age as of its own submit time.
4. **Wallets are re-validated, then the submission is scored.**

Reliability:

- PostgreSQL is the source of truth. A worker claims a submission with a 10-minute lease, and a
  `beat` sweeper re-queues anything due every 60 s. Redis messages are only wake-up calls, so
  losing one can delay a submission but can't lose it.
- **Backoff:** 30 s, 1 min, 2 min … capped at 1 h. When URLScan returns HTTP 429, the worker waits
  as long as URLScan asks and doesn't count it as an attempt. After 8 failed attempts
  (`ENRICHMENT_MAX_ATTEMPTS`) the submission is marked `failed`, and an admin can re-run it from the
  drill-down, optionally forcing a fresh URLScan lookup.

## Scoring

Defaults, all editable per CTF:

| Component | Points | Awarded when |
|---|---|---|
| Website | 10 | the domain is live and it's your first submission of that domain this CTF |
| Not on URLScan | +10 | … and no URLScan scan existed before this platform looked |
| New domain | tiered, `< 7 days: +20`, `< 30 days: +10` | … and the domain is younger than a tier's limit. Only the best tier counts. |
| Wallet | 5 each | the domain is live and the wallet is valid, active, and new *for you* on that chain this CTF |

- **Dead domain:** everything scores 0, wallets included.
- **Resubmitted domain:** no website or bonus points, but new wallets still score.
- **Invalidated** submission or wallet: 0. An invalidated submission also cancels any manual score
  edit on it, and reinstating brings back the rule-based points only.
- Nothing scores until enrichment finishes. The UI shows "pending" until then.
- **Cross-user duplicates score normally for each finder.** They're flagged in the admin feed and
  exports (`dup ×N`, and "first" marks the earliest finder) so admins can decide.

**The ledger.** Every change is a row in `score_events` (component + cause + delta), such as
scored, invalidated, reinstated, rescored or an admin adjustment. Totals, the leaderboard and the
graph all read from it, so a score's history is always explainable. The participant's submission
page shows the breakdown under "How this scored".

**Config changes are not retroactive.** Saving the scoring form creates a new version, which
applies to submissions scored *from then on*. **Rescore all** re-applies the newest version to
every enriched submission in the active CTF by writing compensating events. Manual score edits sit
on top as adjustments and survive a rescore. Defaults for new CTFs come from `DEFAULT_*` in `.env`,
and the tiers are written `DAYS:BONUS,…` (`7:20,30:10`).

## Admin panel

`/admin`, admins only. Every action writes an audit entry recording who did it, the old and new
values, and the reason.

- **Overview:** user counts, the enrichment backlog (with a link to failed runs), system status and
  the active CTF.
- **Live feed:** newest first, polled every 5 s with a 3-minute overlap window so slow commits
  aren't missed. Filter by status or duplicates. Invalidate or reinstate inline.
- **Submission drill-down:** raw and normalized URL, DNS answer, URLScan link and screenshot,
  domain age and its source, every wallet with its validation detail, other finders of the same
  domain or wallets, the score ledger, and actions: invalidate or reinstate the submission or a
  single wallet, set the total with a reason, re-run enrichment.
- **Users:** search, disable (the user can still log in and keep their score, but can't submit),
  enable, reset password (shows a one-time temporary password, forces a change and signs them out
  everywhere), make or revoke admin, adjust score ±N with a reason, per-user .xlsx, and
  **delete = anonymize**. Deleting renames the account to `deleted-user-<id>`, wipes the password
  hash and IPs, and blocks login for good. Its submissions stay as intel, its score leaves the
  leaderboard, and the username becomes available again. You can't delete, disable or demote
  yourself or the last admin.
- **CTF:** name and window (year / month / day / hour / minute dropdowns; leave both empty for
  "not scheduled"). **Archive and start new** needs you to type `archive` to confirm.
- **Scoring:** edit values and tiers (each save makes a new version), view the version history,
  and **Rescore all**.
- **Settings:** URLScan key (Fernet-encrypted with a key derived from `SECRET_KEY`, and only the
  last 4 characters are ever shown), scan visibility, WHOIS fallback, registration mode, invite
  code, and new-account approval. These override the `.env` values.
- **Audit log:** filter by action, actor or target. Rows can't be updated or deleted, which a
  database trigger enforces.
- **Exports**, below.

## Exports

**Admin → Exports**, for the active CTF or any archived one.

| Export | Content |
|---|---|
| `submissions.xlsx?mode=raw` | One row per submission: user, time, raw and normalized URL, domain, live, found on URLScan, age, points, status, flags, and a Wallets sheet with one row per wallet |
| `submissions.xlsx?mode=deduped` | **Domains** sheet: one row per domain with first finder, all finders, live, age and wallets. **Wallets** sheet: one row per chain + address with all finders and domains. |
| `/admin/users/<id>/export.xlsx` | One participant's submissions |
| `sites.json` / `sites.jsonl` | One object per unique site: `{"site_url": "https://scam.example", "wallets": [{"address": "0x…", "chain": "eth"}]}`, with wallets merged across all finders and invalid or invalidated entries left out |

For the JSON exports, add `live=1` to include only domains that resolved. Every workbook has an
**About** sheet recording the CTF, the export time and what's included. Every download is recorded
in the audit log. Spreadsheet cells that start with `= + - @`
are written as text, so an exported sheet can't run formulas planted in a URL.

## Accounts and security

- **argon2id** password hashing (argon2-cffi, RFC 9106 low-memory profile), with hashes upgraded
  transparently. Unknown usernames still pay the cost of a hash, so response timing doesn't reveal
  which accounts exist.
- **Password policy:** at least 12 characters, and either 3 of 4 character classes or a passphrase
  of 16+ characters. It must not contain the username, and it rejects common patterns
  (`Password123!`, `P@ssw0rd`), keyboard runs and repetition. A live checklist in the form shows
  the rules.
- **Sessions:** without "remember me", the session ends when the browser closes (or after 12 h).
  With it, it lasts 30 days. Changing a password, an admin reset or deleting the account signs the
  user out everywhere.
- **Registration:** `invite_code` (default), `open` or `closed`. Optionally, new accounts can be
  held until an admin approves them. The mode and code can be changed live in Settings.
- **Rate limits:** there are deliberately **no per-IP or overall limits** on sign-ups or logins,
  so a workshop room on one IP works. Limits are keyed by account instead: 10 **failed** logins
  per username per 15 minutes, and **40 submissions per minute per user**. Counters live in Redis,
  with per-process memory as a fallback.
- **Default admin** comes from `ADMIN_USERNAME` / `ADMIN_PASSWORD` on first start and must change
  its password at first login.
- CSRF on every form, POST-only logout, `?next=` redirects that can't point off-site, and a strict
  CSP (no inline script or style; images only from self and urlscan.io). Pages are sent with
  `no-store`. Enrichment only makes outbound requests to DNS, urlscan.io and rdap.org, and never
  fetches the scam site itself.

## Architecture

```
            ┌──────────────── nginx (TLS, static files) ─────────────────┐
browser ──▶ │                                                              │
            └──▶ gunicorn ▶ Flask (Jinja pages + small JSON polling APIs) ─┘
                      │                     │
                      ▼                     ▼
               PostgreSQL 16             Redis ── rate-limit counters
               (source of truth)           │    └ Celery broker
                      ▲                    ▼
                      └───── Celery worker ──▶ DNS · urlscan.io · rdap.org
                             Celery beat (sweeper, every 60 s)
```

```
backend/scamhunt/
  validation/    stdlib-only: URL/domain normalization, wallet codecs + chain rules, passwords
  scoring/       pure scoring rules (facts + config → per-component targets)
  enrichment/    DNS, URLScan and RDAP clients (no Flask)
  exports/       pure dedup + workbook/JSON builders
  services/      database logic: submissions, enrichment, ledger, leaderboard, CTFs, users, settings
  auth/ submissions/ leaderboard/ admin/ main/    Flask blueprints
backend/migrations/   Alembic; DDL lives in migrations/sql/*.sql
frontend/             Jinja templates + static CSS/JS, no build step
worker/               Celery app and tasks (reuses backend services)
deploy/               entrypoint, gunicorn, systemd units, nginx, scamhunt-manage
docs/                 schema.md (design rationale), deploy-debian12.md
```

**Why this stack**

- **Flask, server-rendered Jinja and plain JS:** nothing to build or bundle. Pages work without JS;
  JS adds the live wallet check, auto-refresh, the graph and inline admin actions.
- **PostgreSQL:** partial unique indexes make dedup race-proof, a composite foreign key keeps
  denormalized columns honest, JSONB holds the URLScan payloads, and a trigger makes the audit log
  append-only. See [docs/schema.md](docs/schema.md).
- **Celery + Redis:** retries, a beat sweeper, and one Redis serving both the queue and shared
  rate-limit counters.
- **Session cookies rather than JWT:** httpOnly, Secure and SameSite cookies plus CSRF protection,
  and sessions can be revoked instantly.
- **Polling rather than WebSockets:** a few indexed queries every 5–10 s is trivial load, and it
  avoids long-lived connections through gunicorn and nginx.

## Tests

```sh
docker compose --profile test run --rm --build tests   # full suite against a throwaway PostgreSQL
# or locally:
cd backend && pip install -r requirements-dev.txt
pytest tests/unit                                             # no database needed
TEST_DATABASE_URL=postgresql+psycopg://…/scamhunt_test pytest     # + integration (WIPES that DB)
```

**The Docker test run checks your real `.env`.** The test image copies `.env` from the project
root, so the build needs it to exist, and the config tests fail if it wouldn't pass the app's
start-up checks: a placeholder `SECRET_KEY` or `POSTGRES_PASSWORD`, a bad timezone or tier spec,
or invite mode with no code. Only the test image contains the file, never the runtime image.
It holds your secrets, so don't push it to a registry. Without a `.env` (for example a plain
local checkout), the tests fall back to `.env.example`.

- **Unit:** URL normalization and defanging, every wallet format with official
  checksum test vectors (BIP-173/350, EIP-55, CashAddr, Keccak), chain detection, scoring rules
  and tiers, URLScan, DNS and RDAP response parsing, exports (dedup and formula-injection guard),
  password policy, config validation and time-window parsing.
- **Integration:** migrations up/down/up, model-vs-SQL drift check, the SQL constraint suite
  (`tests/sql/schema_constraints.sql`), and HTTP-level tests for auth (invite codes, remember-me,
  per-username limit, forced password change, session revocation), submissions (dedup, resubmit
  rules, per-chain keys, per-user rate limit, hard block), enrichment (with fake URLScan and DNS:
  caching, own-scan exclusion, dead domains, backoff, 429 handling, scan timeout, RDAP fallback,
  double-claim protection, sweeper), scoring (invalidate, reinstate, edits, rescore), admin pages,
  leaderboard and exports.

## Differences from the original brief

- **Graph:** a small, dependency-free SVG chart instead of Chart.js. It follows the strict CSP (no
  inline code), needs no vendored bundle, and comes with accessible extras: a table view, keyboard
  crosshair, and colours that stay fixed per user.
- **Checksum libraries:** the brief suggested base58check, bech32 and eth-account/web3. The
  platform instead uses direct transcriptions of the published reference algorithms (BIP-173/350
  reference code, Base58Check, CashAddr) in one stdlib-only module, plus **pycryptodome** for
  Keccak-256. These are tested against the specs' official vectors. That avoids pulling in web3's
  large dependency tree just for EIP-55, and keeps validation importable without Flask so the same
  code backs the browser check and the server.
- **Rate limiting:** per your workshop decision, logins and sign-ups aren't limited per IP or in
  total. nginx has no `limit_req`.
