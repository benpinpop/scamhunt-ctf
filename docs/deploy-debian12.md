# Manual install on Debian 12 (systemd + nginx)

Everything uses Debian 12's own packages: Python 3.11, PostgreSQL 15, Redis 7, nginx 1.22.
(The schema uses nothing newer than PostgreSQL 11; the Docker path runs 16.)
Commands run as root unless shown otherwise.

## 1. Packages

```sh
apt update
apt install -y python3-venv python3-pip postgresql redis-server nginx certbot python3-certbot-nginx rsync
systemctl enable --now postgresql redis-server nginx
```

Redis listens on localhost only by default on Debian — keep it that way.

## 2. Service user and code

```sh
adduser --system --group --home /opt/scamhunt --no-create-home scamhunt
mkdir -p /opt/scamhunt
# copy the project (from a git checkout or the release archive)
rsync -a --delete --exclude .env ./scamhunt-ctf/ /opt/scamhunt/
chown -R root:scamhunt /opt/scamhunt && chmod -R g+rX,o-rwx /opt/scamhunt
```

The code stays root-owned and read-only to the service; only `/var/lib/scamhunt` (created by systemd) is writable.

## 3. Python environment

```sh
python3 -m venv /opt/scamhunt/venv
/opt/scamhunt/venv/bin/pip install --upgrade pip
/opt/scamhunt/venv/bin/pip install -r /opt/scamhunt/backend/requirements.txt
/opt/scamhunt/venv/bin/pip freeze > /opt/scamhunt/backend/requirements.lock   # record exact versions
```

## 4. Database

```sh
DBPASS=$(openssl rand -hex 24); echo "$DBPASS"   # keep for the env file
sudo -u postgres psql -c "CREATE ROLE scamhunt LOGIN PASSWORD '$DBPASS';"
sudo -u postgres createdb -O scamhunt scamhunt
```

## 5. Configuration

```sh
mkdir -p /etc/scamhunt
install -m 0640 -o root -g scamhunt /opt/scamhunt/.env.example /etc/scamhunt/scamhunt.env
editor /etc/scamhunt/scamhunt.env
```

Set at least:

| Key | Value |
|---|---|
| `SECRET_KEY` | output of `openssl rand -hex 32` |
| `DATABASE_URL` | `postgresql+psycopg://scamhunt:<DBPASS>@localhost:5432/scamhunt` |
| `ADMIN_PASSWORD` | a temporary password (you'll be forced to change it at first login) |
| `DISPLAY_TIMEZONE` | e.g. `America/New_York` — CTF window dropdowns and all displayed times use it |
| `REGISTRATION_CODE` | the invite code you'll hand out (default `scamhunt-workshop` — change it) |
| `URLSCAN_API_KEY` | from urlscan.io → Profile → API key (or paste it later in Admin → Settings, stored encrypted) |

Registration mode, invite code, URLScan key/visibility and the WHOIS fallback can all be changed
later in **Admin → Settings**, which override the env file. The `POSTGRES_*` keys are only used
by Docker and can be ignored here.

**Sizing for a workshop sign-in rush.** Logins and sign-ups are deliberately not rate-limited per
IP (a room shares one NAT address). Each password hash uses 64 MiB for a fraction of a second, so
concurrency is bounded by gunicorn (defaults `GUNICORN_WORKERS=3`, `GUNICORN_THREADS=4`, i.e. at
most 12 hashes ≈ 768 MiB at once). Give the host at least 2 GB of RAM; for larger groups add CPU
and raise the workers in the env file.

**Outbound access.** The worker needs DNS plus HTTPS to `urlscan.io` and `rdap.org` (and the RDAP
servers it redirects to). It never contacts the scam sites themselves.

## 6. systemd services

```sh
install -m 0644 /opt/scamhunt/deploy/systemd/scamhunt-*.service /etc/systemd/system/
install -m 0755 /opt/scamhunt/deploy/bin/scamhunt-manage /usr/local/bin/scamhunt-manage
systemctl daemon-reload
systemctl enable --now scamhunt-web scamhunt-worker scamhunt-beat
systemctl status scamhunt-web --no-pager
curl -s http://127.0.0.1:8000/healthz     # {"status":"ok"}
```

`scamhunt-web` runs `flask db upgrade` and `flask seed` before gunicorn starts, so migrations and the
default admin/first CTF are applied automatically (both are idempotent).

## 7. nginx + TLS

```sh
install -m 0644 /opt/scamhunt/deploy/nginx/scamhunt.conf /etc/nginx/sites-available/scamhunt
sed -i 's/ctf.example.org/YOUR.HOSTNAME/g' /etc/nginx/sites-available/scamhunt
mkdir -p /var/www/certbot
# First certificate: temporarily comment out the whole `listen 443` server block, then:
ln -s /etc/nginx/sites-available/scamhunt /etc/nginx/sites-enabled/scamhunt
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx
certbot certonly --webroot -w /var/www/certbot -d YOUR.HOSTNAME
# Re-enable the 443 block:
nginx -t && systemctl reload nginx
```

nginx must be able to read the static files: `usermod -aG scamhunt www-data && systemctl restart nginx`.

The shipped config has no `limit_req`: throttling happens in the app, per account (failed logins
per username, submissions per user), so a room full of people behind one IP is never blocked.

## 8. First login

Open `https://YOUR.HOSTNAME/login`, sign in as `ADMIN_USERNAME` / `ADMIN_PASSWORD`, and choose a new
password when prompted. Then remove `ADMIN_PASSWORD` from the env file if you like — it is only read
when no admin exists.

Then, in the admin panel: **Settings** (URLScan key, invite code) → **CTF** (name and open/close
time) → **Scoring** (points and new-domain tiers). The Overview page's "System status" checks the
database, Redis and the URLScan key; to confirm the worker, submit a test site and watch it leave
"pending" within a few seconds.

## Operations

```sh
scamhunt-manage reset-password admin --generate   # locked out? temp password, forced change
scamhunt-manage create-admin alice                # extra admin
scamhunt-manage db current                        # migration revision
journalctl -u scamhunt-web -u scamhunt-worker -f  # logs
journalctl -u scamhunt-worker | grep sweeper      # sweeper re-queues (runs every 60 s)
```

Enrichment stuck? Submissions retry on their own (backoff up to 1 h, 8 attempts); failed ones are
listed under **Admin → Live feed → Failed** with a "Re-run enrichment" button. If Redis restarts,
nothing is lost — the beat sweeper re-queues everything that is due from PostgreSQL.

**Tearing down after the event:** export what you need (Admin → Exports), then
`systemctl disable --now scamhunt-web scamhunt-worker scamhunt-beat` and
`sudo -u postgres dropdb scamhunt`.

**Updating**

```sh
rsync -a --delete --exclude .env ./scamhunt-ctf/ /opt/scamhunt/
/opt/scamhunt/venv/bin/pip install -r /opt/scamhunt/backend/requirements.txt
systemctl restart scamhunt-web scamhunt-worker scamhunt-beat   # migrations run on start
```

**Backups** (daily, keep 14):

```sh
cat >/etc/cron.daily/scamhunt-backup <<'EOF'
#!/bin/sh
set -e
mkdir -p /var/backups/scamhunt
sudo -u postgres pg_dump -Fc scamhunt > /var/backups/scamhunt/scamhunt-$(date +%F).dump
find /var/backups/scamhunt -name '*.dump' -mtime +14 -delete
EOF
chmod 0755 /etc/cron.daily/scamhunt-backup
```

Restore: `sudo -u postgres pg_restore -d scamhunt --clean /var/backups/scamhunt/<file>.dump`.
