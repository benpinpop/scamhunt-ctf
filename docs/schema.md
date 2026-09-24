# Database schema

Authoritative DDL: [`backend/migrations/sql/0001_initial_up.sql`](../backend/migrations/sql/0001_initial_up.sql).
The first migration creates **every table for all phases**, so later phases add code, not schema churn.

```mermaid
erDiagram
    users ||--o{ submissions : submits
    users ||--o{ score_events : earns
    ctfs ||--o{ scoring_configs : "versioned rules"
    ctfs ||--o{ submissions : contains
    ctfs ||--o{ score_events : scopes
    domain_intel ||--o{ submissions : "cached enrichment"
    submissions ||--o{ submission_wallets : lists
    submissions ||--o{ score_events : "points for"
    submission_wallets ||--o{ score_events : "points for"
    scoring_configs ||--o{ score_events : "computed with"
    users ||--o{ audit_log : "acted (nullable)"
```

| Table | Purpose |
|---|---|
| `users` | Accounts. Case-insensitive unique username, argon2id hash, `is_admin`, `is_disabled` (can log in, can't submit), `must_change_password`, `session_version`, `deleted_at` (anonymized). |
| `ctfs` | Events. At most one `active` (partial unique index). Nullable `opens_at`/`closes_at` = "not scheduled". Archiving just flips status — nothing is deleted. |
| `scoring_configs` | Versioned point values per CTF: website, wallet, not-on-URLScan bonus and `new_domain_tiers` (JSONB list of `{max_age_days, bonus}`, validated by a check constraint). Edits insert a new row; the newest row is live. |
| `domain_intel` | Global enrichment cache keyed by normalized hostname: DNS, URLScan state machine (`pending → found / not_found → scan_pending → scanned / scan_failed`, or `skipped` without a key), search + full result JSON, screenshot URL, the platform's own scan, domain registration date and its source (`urlscan` / `whois`). |
| `submissions` | One site URL per row + enrichment status + the facts used for scoring (snapshot). |
| `submission_wallets` | Wallets in a submission: raw input, canonical address, dedup key, chain, validation detail. |
| `score_events` | Append-only points ledger (`component` + `cause` + `delta`). Every total and graph is derived from it. |
| `audit_log` | Admin (and security-relevant) actions with old/new JSON values and a reason. Append-only via trigger. |
| `app_settings` | Admin-editable runtime settings; secrets (URLScan key) stored encrypted. |

## Key decisions

**Per-user dedup is enforced by the database, race-free.** A partial unique index allows only one
*credit-bearing* row per `(ctf, user, domain)` and per `(ctf, user, wallet key)`. A repeat is still
accepted but flagged `domain_self_duplicate` / `self_duplicate` and scores 0 for that component —
so a user who finds a known domain now showing a *new* wallet can resubmit it and be credited for
the new wallet only. Submissions lock the user's row while they insert, so the flags are decided
in order even under double-clicks. Different users each hold their own credit; cross-user
duplicates are derived by query for the admin feed and exports.

**Wallet identity is per chain.** `address_key` is `<chain>:<canonical>`, e.g. `eth:0xabc…` (EVM
addresses lowercased for the key). The same `0x` address tagged `eth` and `bsc` is two wallets and
earns credit twice — a deliberate rule, since scammers reuse one key across networks and each
network is a separate collection point. BCH legacy addresses are converted to CashAddr before
keying. `address` keeps the display form (EIP-55 checksum etc.), `address_raw` what was typed.

**Dead domains score nothing.** When DNS doesn't resolve, the website, both bonuses *and* every
wallet in that submission score 0 — there's no way to confirm the wallets were ever displayed.
The wallets are still stored (and appear in exports unless `live=1`).

**Consistency of denormalized columns.** `submission_wallets.ctf_id/user_id` exist only so the
dedup rule can be a plain index; a composite FK to `submissions (id, ctf_id, user_id)` makes it
impossible for them to disagree with the parent.

**Ledger instead of totals.** Invalidating, editing, reinstating and rescoring all write
compensating rows (`cause` = `invalidated` / `admin_adjustment` / `reinstated` / `rescored`), so the
score-over-time graph shows what actually happened and nothing is lost. "Resetting scores" for a new
CTF needs no destructive step: totals are always `SUM(delta) WHERE ctf_id = :active`.

**Scoring changes are not retroactive by default.** Each event references the `scoring_config` that
produced it. "Rescore all" (admin action) recomputes each component against the newest config and
writes the difference. The writer is idempotent — it compares what each component *should* hold
with what the ledger says it holds — so re-running enrichment or rescoring twice changes nothing.
Admin score edits are `component = 'adjustment'` rows on top of the rule components; invalidating a
submission cancels them as well.

**New-domain bonus tiers.** `new_domain_tiers` is validated in SQL (`scamhunt_valid_tiers()`: an
array of at most 10 objects with whole-number `max_age_days ≥ 1` and `bonus ≥ 0`) and again in
Python, which also rejects duplicate age limits. A domain gets the single best tier whose limit its
age is strictly below.

**"Not on URLScan" is judged before we scan.** `domain_intel.found_on_urlscan` records whether a scan
existed *before* this platform submitted one; our own scans never flip it. Because the cache is shared,
the second finder of a fresh domain is scored on the same basis as the first.

**Domain age is stored as a registration date**, not an age, so each submission gets the age as of its
own timestamp even when the cached record is months old.

**PostgreSQL is the source of truth for background work.** `submissions.enrichment_status` and
`enrichment_next_attempt_at` drive a sweeper; Redis messages are only wake-ups. A lost message or Redis
restart delays enrichment but cannot lose a submission.

**Deletion = anonymization.** Accounts are never hard-deleted: `submissions.user_id` and
`score_events.user_id` are `ON DELETE RESTRICT`, so even a stray `DELETE FROM users` fails once
someone has submitted. "Delete" in the admin panel instead renames the user to
`deleted-user-<id>` (a reserved prefix nobody can register), replaces the password hash with an
unusable one, removes admin rights, clears every stored IP (account and submissions), bumps
`session_version` (signing them out), and sets `deleted_at`. A check constraint requires deleted accounts to be disabled and non-admin.
Their submissions and wallets stay as intel; the leaderboard and graphs hide them; the original
username can be registered again. The audit entry records the id, not the old name.

CTFs cannot be deleted once they have data (`ON DELETE RESTRICT`); archive them instead.

## Verification

`backend/tests/sql/schema_constraints.sql` exercises every rule above directly in PostgreSQL (it rolls
itself back, so it is safe to run anywhere):

```sh
# Docker
docker compose exec -T db psql -U scamhunt -d scamhunt -v ON_ERROR_STOP=1 < backend/tests/sql/schema_constraints.sql
# Bare metal
sudo -u postgres psql -d scamhunt -v ON_ERROR_STOP=1 -f /opt/scamhunt/backend/tests/sql/schema_constraints.sql
```

`tests/integration/test_migrations.py` also fails if the SQLAlchemy models drift from the SQL.
