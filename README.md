# vCenter Change Audit

**See who changed which VM in vCenter, when, and exactly what the VM looked like before and after.**

A self-hosted Docker service that watches one or more VMware vCenter Servers and records every VM creation, deletion, CPU / memory / disk change and snapshot operation made by people. It reconstructs each VM's full configuration before and after the change, and gives you a searchable dashboard, scheduled email reports, and PDF / Excel / CSV exports.

[![CI](https://github.com/OWNER/vcenter-change-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/vcenter-change-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.12](https://img.shields.io/badge/python-3.12-blue)
![vCenter 7 · 8 · 9](https://img.shields.io/badge/vCenter-7%20%C2%B7%208%20%C2%B7%209-green)

> Replace `OWNER` in the badge URLs with your GitHub user or organization after you publish the repository.

---

## Features

- **What's captured**
  - VMs created, cloned, deployed from a template, registered, deleted or removed from inventory
  - CPU (vCPU, cores per socket, reservation, limit, shares, hot add)
  - Memory (size, reservation, limit, shares, hot add)
  - Hard disks added, removed or resized
  - Snapshots created, deleted, reverted or consolidated, with name, description, status and whether memory was included
- **Before → after configuration** for every change. Increases are shown in blue ▲ and decreases in red ▼.
- **Multiple vCenters**, collected in parallel, with per-vCenter status and filtering.
- **Dashboard**
  - Instant search (`vm:web user:jdoe type:snapshot`)
  - Time ranges: last 24 h, last 7 days, last month, last 3 months, last 6 months (calendar months), or a custom date and time range
  - Charts, top admins, most-changed VMs
  - Light and dark theme
- **Downloads**: PDF, Excel (3 sheets) and CSV of exactly what's on screen, or of a single vCenter.
- **Scheduled email reports**: daily, weekdays, weekly, monthly or cron, for the previous day, week or month, with PDF / Excel / CSV / HTML attachments.
- **Everything configurable in the web UI**: vCenters, credentials, SMTP, reports, retention, branding (logo and brand color), sign-in. No config files are required.
- **Sign-in**: local username and password, **SAML 2.0 SSO** (Entra ID, Okta, ADFS, Shibboleth, Google Workspace…), or a reverse-proxy header.
- **Secure by default**: read-only vCenter role, encrypted stored passwords, hashed login, CSRF protection, non-root container, 1-year local retention (configurable).
- **REST API** with token auth for automation and integrations.

## Quick start

```bash
git clone https://github.com/OWNER/vcenter-change-audit.git
cd vcenter-change-audit
docker compose up -d --build
```

Open `http://<docker-host>:8080`:
1. **First-run setup**: create the administrator account.
2. **Settings → Accounts & access**: enter the shared read-only vCenter service account.
3. **Settings → vCenters → ＋ Add vCenter**: enter the host, then **Test connection**. If the certificate isn't trusted, click **Trust vCenter certificate**. Then **Save**. Collection starts immediately.
4. **Settings → Email & reports** (optional): SMTP relay, sender, **Send test email**, scheduled reports.
5. **Settings → General**: dashboard URL, time zone, retention, logo and brand color.

The first collection looks back 30 days, which is how long vCenter keeps events by default. From then on the app keeps its own history (1 year by default).

**Try it without a vCenter:**
```bash
docker run --rm -p 8080:8080 -e DEMO_MODE=true $(docker build -q .)
```
Demo mode seeds three vCenters with synthetic activity, with sign-in disabled.

### vCenter permissions
Create a dedicated account, for example `svc-vcaudit@vsphere.local` or an AD account, and grant it the built-in **Read-only** role at the **vCenter root object** with **Propagate to children** checked. Events, tasks and the inventory are all readable with that role. The app never changes anything in vCenter.

## Configuration

Everything is configured in **Settings** (administrators only). Changes apply immediately, with no restart.

| Tab | Settings |
|---|---|
| **vCenters** | Add / edit / disable / remove, per-vCenter account or the shared account, certificate verification, **Test connection**, **Trust vCenter certificate** (downloads the vCenter's CA bundle and shows fingerprints), **Collect now** |
| **Accounts & access** | Shared vCenter service account, dashboard login, API token (generate, shown once), sign out all users |
| **Email & reports** | SMTP relay host, port, security (none / STARTTLS / SSL), sender address and name, reply-to, subject prefix, SMTP login, **Send test email**, scheduled reports |
| **Collection** | Interval, first-run look-back, overlap, parallel vCenters, include system events / non-hardware changes, users to ignore or include (wildcards) |
| **General** | Title, organization name, public dashboard URL, time zone, retention, **brand color**, **logo upload** |
| **Sign-in** | Local login / SAML / proxy header / none, session length, administrators, full SAML setup and test |

Passwords are stored encrypted (Fernet) with `AUDIT_SECRET_KEY`. If you don't set one, a key is generated in the data volume. The dashboard login is stored as a PBKDF2 hash.

### Optional files (for automated deployments)
`config/config.yaml` and `.env` are read at start-up as **starting values**; anything saved in the app takes precedence. See [`config/config.example.yaml`](config/config.example.yaml) and [`.env.example`](.env.example). The one value worth putting in `.env` is `AUDIT_SECRET_KEY`, so the encryption key isn't stored next to the database:

```bash
docker compose exec vcenter-change-audit cat /data/secret.key   # copy the generated key
echo "AUDIT_SECRET_KEY=<key>" >> .env && chmod 600 .env
docker compose up -d && docker compose exec vcenter-change-audit rm /data/secret.key
```

## Scheduled reports

**Settings → Email & reports → ＋ New report**:

| Option | Choices |
|---|---|
| How often | Every day · weekdays · weekly (day) · monthly (day 1–28) · custom cron, at a time in the app's time zone |
| Report period | Last 24 h / 7 days / 30 days · previous calendar week · previous calendar month · previous 3 calendar months |
| Recipients | To, Cc |
| vCenters | Any subset (none = all) |
| Attachments | PDF · Excel · CSV · interactive HTML dashboard |

Each report shows its next run time, and **Send now** emails it immediately.

## SAML single sign-on

1. **General**: set the **Dashboard URL** to the public HTTPS address (see *Reverse proxy* below).
2. **Sign-in → SAML, step 1**: create a SAML application in your IdP using the **SP metadata URL** `https://<host>/saml/metadata`, or the Entity ID and ACS URL (HTTP-POST) shown. The app generates its own signing certificate.
3. **Step 2**: paste the IdP **metadata URL** and click **Fetch IdP metadata**, or enter the entity ID, SSO URL and signing certificate manually.
4. **Step 3**: choose an attribute preset: **Microsoft Entra ID**, **Okta**, **ADFS**, **Shibboleth / eduPerson**, **Google Workspace**. Or type in the attribute names. An empty username uses the SAML NameID.
5. **Step 4**: set **allowed users/groups** (empty = anyone the IdP authenticates) and **administrator users/groups**.
6. **Test SAML sign-in**. A new tab shows the username, groups and every attribute the IdP released, without creating a session.
7. Switch **Sign-in method** to **SAML**.

The local dashboard login stays available as **Local administrator sign-in** (rate-limited). SAML can't be enabled until it's configured and a local login exists. Sessions are encrypted, HttpOnly, SameSite=Lax cookies (Secure over HTTPS).

> **Entra ID tip:** the groups claim contains group *object IDs*. Use those IDs in the allowed/administrator group lists, or configure the claim to emit group names.

### Reverse proxy (HTTPS)
Bind the container to localhost (`"127.0.0.1:8080:8080"` in `docker-compose.yml`) and terminate TLS in front of it, for example with nginx:

```nginx
server {
    listen 443 ssl;
    server_name vcaudit.example.com;
    ssl_certificate     /etc/ssl/vcaudit.crt;
    ssl_certificate_key /etc/ssl/vcaudit.key;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

## Dashboard

- **Search**: press `/` or `Ctrl/⌘ K`. You can combine `vc:`, `user:`, `vm:`, `type:snapshot|hardware|create|delete`, `cluster:`, `host:` and `status:` with free text.
- **vCenter filter chips**: show status (green = last collection OK, red = failing) and event counts. Ctrl/⌘-click shows only one vCenter. The selection is kept in the URL (`?vcenter=prod,dev`).
- **Row details**: click a row to compare the configuration before and after, with changed rows highlighted.
- **Download ▾**: PDF, Excel or CSV of the current view, or of one vCenter.
- **Email report**: send the current range to anyone.
- All times are shown in the configured time zone (default `America/Los_Angeles`; change it in **Settings → General**).

## API

Authenticate with `Authorization: Bearer <API token>` (generated in **Settings → Accounts & access**), or with the dashboard login using HTTP Basic auth. Interactive docs are at `/api/docs`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/events?days=7&vcenter=a,b&q=&category=Hardware,Snapshot&user=&vm=web*` | Events (or `start` / `end` ISO 8601) |
| GET | `/api/export.pdf` · `.xlsx` · `.csv` · `.html` | Downloads, with the same filters |
| GET | `/api/vcenters` | Per-vCenter status |
| POST | `/api/collect` | Collect now, optionally `{"vcenters":[...],"start","end"}` |
| POST | `/api/reports/send` | Email a report for any range |
| GET/POST/PUT/DELETE | `/api/admin/...` | Everything on the Settings page |
| GET | `/healthz` | Health check |

```bash
curl -s -H "Authorization: Bearer $TOKEN" "http://localhost:8080/api/events?days=1" | jq '.events[] | {TimeUtc, User, VM, Summary}'
curl -s -H "Authorization: Bearer $TOKEN" -OJ "http://localhost:8080/api/export.xlsx?days=30"
```

## Operations

| Task | Command |
|---|---|
| Status / logs | `docker compose ps` · `docker compose logs -f vcenter-change-audit` |
| What each collection found | `docker compose logs vcenter-change-audit \| grep "raw events"` |
| Upgrade | `git pull && docker compose up -d --build` |
| Back up the database (safe while running) | `docker compose exec vcenter-change-audit python -c "import sqlite3;s=sqlite3.connect('/data/vcaudit.db');d=sqlite3.connect('/data/backup.db');s.backup(d);d.close()" && docker compose cp vcenter-change-audit:/data/backup.db ./vcaudit-$(date +%F).db` |
| Locked out of the dashboard | `docker compose exec vcenter-change-audit python -m app.admin_cli reset-login` then `docker compose restart vcenter-change-audit` |
| Leave SAML (misconfigured IdP) | `docker compose exec vcenter-change-audit python -m app.admin_cli set-auth-mode basic` + restart |
| Other recovery commands | `python -m app.admin_cli help` (status, set-login, reset-shared-account, new-api-token, list-vcenters) |

Back up `/data/secret.key` together with the database, unless `AUDIT_SECRET_KEY` is set in `.env`. Without the key, stored passwords can't be decrypted.

### Troubleshooting

| Symptom | Fix |
|---|---|
| `CERTIFICATE_VERIFY_FAILED` | Settings → vCenters → Edit → **Trust vCenter certificate**. For a public or corporate CA, put the CA `.crt` in `certs/` and rebuild |
| `InvalidLogin` | Check the account in the vSphere Client and re-enter it in Settings |
| `0 raw events …, 0 VMs` | Grant **Read-only** at the vCenter root with *Propagate to children* |
| `N raw events -> 0 user changes` | Only untracked change types, or the user is in "Ignore these users" |
| Report never arrives | **Send test email**, check the report's next run, then **Send now** |
| SAML fails or says "not allowed" | **Test SAML sign-in** shows what the IdP sent. Fix the attribute names or group lists |
| Container restarting | `docker compose logs --tail 30 vcenter-change-audit` and read the last line |

## How it works

```
 vCenter(s) ──(pyVmomi, read-only)──▶ collector ──▶ SQLite (/data)
                                         │                │
                 Settings (web UI) ──────┘      dashboard · API · exports · email reports
```

Every collection saves each VM's current configuration. For each VM, the collector starts from its current (or last-known) configuration and walks that VM's events from newest to oldest, undoing each `configChanges` diff (`old → new`). That rebuilds the full configuration before and after every change. Collection is incremental and checkpointed per vCenter, and vCenters are polled in parallel.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
pytest                                   # uses real pyVmomi objects and a signed-SAML test IdP; no vCenter needed
DEMO_MODE=true CONFIG_FILE=/dev/null DATA_DIR=./data uvicorn app.main:app --reload --port 8080
```

```
app/
  collector.py     pyVmomi: inventory, event & task collectors
  model.py         configChanges parsing + before/after reconstruction
  service.py       incremental, parallel collection
  vcstore.py       vCenters & credentials managed in the app, encryption, trusted CAs
  appsettings.py   all Settings sections, validation, report schedules
  saml.py          SAML service provider (python3-saml)
  reports.py       email reports       exports.py   PDF / Excel / CSV
  main.py          FastAPI app, auth, scheduler      admin_cli.py   recovery commands
  templates/       dashboard.html, login.html, email.html
tests/             pytest suite
```

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Please report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Bundled fonts (Source Sans 3, Source Serif 4) are licensed under the SIL Open Font License; see `app/static/fonts/OFL-LICENSE.txt`.

*VMware and vCenter are trademarks of Broadcom Inc. This project is not affiliated with or endorsed by Broadcom.*
