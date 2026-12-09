<div align="center">

<img src="docs/img/anubis-logo.png" alt="Anubis logo" width="130" />

# 🜶 Anubis

**Self-hosted web security scanning & AI-assisted penetration testing platform.**

Anubis combines classic web vulnerability scanning (OWASP ZAP, Nikto, WhatWeb, header/TLS analysis, content discovery) with an **AI agent** that reasons over the findings and drives validation of attack vectors inside a hardened sandbox — all behind a modern React UI with a dual **Scan / Attack** workflow.

![Python](https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![Celery](https://img.shields.io/badge/Celery-workers-37814A?logo=celery&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-db-4169E1?logo=postgresql&logoColor=white)
![Firebase](https://img.shields.io/badge/Firebase-auth-FFCA28?logo=firebase&logoColor=black)

</div>

> ⚠️ **Authorized use only.** Anubis actively scans and attacks web targets. Only point it at systems you **own** or have **explicit written permission** to test. Running security tools against third parties without authorization is illegal in most jurisdictions and may violate your hosting provider's terms. You are solely responsible for how you use this software. See [Responsible use](#-responsible-use).

---

## ✨ Features

- **Dual-mode workflow** — a passive/active **Scan** mode and an **Attack** mode for AI-assisted exploitation, mirrored page-by-page.
- **Scanning engine** — OWASP ZAP (passive + staged active scan), Nikto, WhatWeb technology fingerprinting, WAF detection, HTTP security headers, TLS/certificate checks, and directory/content discovery.
- **AI pentesting agent** — reasons over findings, proposes and validates attack vectors, and writes up results. Pluggable providers: **Google Gemini, Anthropic Claude, OpenAI** (and any OpenAI-compatible endpoint, e.g. a local **Ollama**).
- **Hardened agent sandbox** — the agent's commands run as an unprivileged user inside **bubblewrap** with **nftables** egress filtering, so tooling can't reach anything outside the authorized scope.
- **Safety model** — scope **allowlist enforced in the backend** (not just the UI), explicit **signed authorization** per target, and a configurable **intrusiveness cap** for non-admin users.
- **Multi-user** — authentication via **Firebase** (email/password + mandatory email verification), **per-user AI API keys** encrypted at rest, and admin roles.
- **Reports** — Markdown and Word (`.docx`) report generation per target.
- **Scheduling** — recurring scans via Celery Beat.
- **Admin panel** — a standalone console for access management and **observability** (runs, agent command audit, blocked-command flags, authorizations).

## 🖼️ Screenshots

> _Drop the images into `docs/img/` with the filenames below and they'll show up here. (Placeholders until captured.)_

| Scan mode | Attack mode |
|---|---|
| ![Scan dashboard](docs/img/scan-dashboard.png) | ![Attack mode — AI agent](docs/img/attack-mode.png) |
| _Target list, scan modules & inline authorization._ | _AI agent reasoning over findings in the sandbox._ |

| Scan results | Admin panel |
|---|---|
| ![Scan results](docs/img/scan-results.png) | ![Admin & monitoring panel](docs/img/admin-panel.png) |
| _Findings, headers, TLS and discovered content._ | _Access management & observability (`:5174`)._ |

## 🏗️ Architecture

```
                 ┌──────────────┐         ┌──────────────────────────┐
   Browser ────► │  React (Vite)│ ──────► │  FastAPI  (REST + WS)    │
                 │  :5173       │  Bearer │  :8000                   │
                 └──────────────┘  idToken└────────────┬─────────────┘
                 ┌──────────────┐                      │
   Admin ──────► │ Admin panel  │ ──────► /admin/*      │
                 │ (static):5174│                       │
                 └──────────────┘                       │
        Firebase Auth ◄── verify idToken ───────────────┤
                                                         │
                         ┌───────────────┬───────────────┼───────────────┐
                         ▼               ▼               ▼               ▼
                    PostgreSQL        Redis         Celery workers   Celery Beat
                    (state)          (broker)      (light / heavy)   (schedules)
                                                         │
                                                         ▼
                                           AI agent in bubblewrap + nftables
                                           (unprivileged user, egress-filtered)
```

**Stack:** FastAPI · SQLAlchemy · Celery · Redis · PostgreSQL (backend) · React 19 · Vite 7 · Tailwind CSS (frontend) · Firebase Authentication · bubblewrap + nftables (agent isolation).

Deep technical documentation lives in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## 📋 Requirements

Anubis must run on **Linux** (or **WSL2** on Windows) because the agent sandbox relies on Linux kernel features (user namespaces + nftables). Containers/PaaS without privileged kernel access are **not** supported for the agent.

- Python **3.12+** (developed on 3.14)
- Node.js **20+** (developed on 22)
- **PostgreSQL** and **Redis**
- Agent sandbox: `bubblewrap`, `nftables`
- External scan tools on `PATH`: **OWASP ZAP**, **nikto**, **whatweb**, **gobuster**
- A **Firebase** project (for authentication)

## 🚀 Quick start

```bash
git clone <your-repo-url> anubis && cd anubis
```

### 1. Set up Firebase (authentication)

1. Create a project at the [Firebase console](https://console.firebase.google.com/).
2. **Authentication → Sign-in method →** enable **Email/Password**.
3. **Project settings → General →** add a **Web app** and copy its `firebaseConfig` (public).
4. **Project settings → Service accounts →** *Generate new private key* and save it as `backend/firebase-service-account.json` (kept out of git).

### 2. Configure environment

```bash
# Frontend: public Firebase web config
cp frontend/.env.example frontend/.env   # fill the VITE_FIREBASE_* values

# Backend: database, secrets, admin emails
cp backend/.env.example backend/.env      # fill DATABASE_URL, ANUBIS_SECRET_KEY, ANUBIS_ADMIN_EMAILS, ...
```

Set `ANUBIS_ADMIN_EMAILS` to the email(s) that should be promoted to admin on first login. See [Configuration](#️-configuration).

### 3. Install & run

```bash
# Creates the venv, installs backend + frontend deps, and sets up systemd --user services
./deploy/install.sh

# One-time: provision the hardened agent sandbox (bubblewrap + nftables)
sudo ./deploy/setup_agent_sandbox.sh
```

Then open **http://localhost:5173**, click **Create account**, verify your email, and sign in.

For a quick dev run without systemd, see `dev-start.sh` / `dev-stop.sh`.

## ⚙️ Configuration

Key environment variables (full list in the `.env.example` files):

| Variable | Where | Purpose |
|---|---|---|
| `DATABASE_URL` | `backend/.env` | PostgreSQL DSN, e.g. `postgresql://anubis:***@localhost:5432/anubis_db` |
| `ANUBIS_SECRET_KEY` | `backend/.env` | Fernet key used to encrypt per-user AI keys at rest |
| `ANUBIS_ADMIN_EMAILS` | `backend/.env` | Comma-separated emails auto-promoted to admin |
| `ANUBIS_FIREBASE_SERVICE_ACCOUNT` | `backend/.env` | Path to the Firebase service account JSON (default `backend/firebase-service-account.json`) |
| `ANUBIS_CORS_ORIGINS` | `backend/.env` | Allowed frontend origins (defaults include `:5173` and the admin panel `:5174`) |
| `ANUBIS_DEMO_MAX_INTRUSIVENESS` | `backend/.env` | Cap on self-granted intrusiveness for non-admins (`passive`/`active`/`exploitive`) |
| `VITE_FIREBASE_*` | `frontend/.env` | Public Firebase web config |
| `VITE_API_URL` | `frontend/.env` | Backend base URL (default `http://127.0.0.1:8000`) |

> 🔐 `backend/.env`, `frontend/.env` and the Firebase service account are **git-ignored** — never commit secrets.

## 🧭 Usage

1. **Register** an account (email + password) and verify your email.
2. **Add a target** and sign the **authorization** attesting you're allowed to test it.
3. Run scans from **Scan** mode; review findings, headers, TLS and discovered content.
4. Switch to **Attack** mode to let the **AI agent** reason over the findings and validate attack vectors in the sandbox.
5. Generate a **report** (Markdown / `.docx`).
6. Admins use the **admin panel** (`:5174`) for access management and monitoring.

AI features require each user to configure their own API key under **Settings** (keys are encrypted at rest and never returned to the UI).

## 🗂️ Project structure

```
anubis/
├── backend/            FastAPI app, Celery tasks, auth, models, config
├── frontend/           React + Vite single-page app (Scan / Attack UI)
├── admin-panel/        Standalone admin & monitoring console (static)
├── scripts/            Scan modules run across all targets
├── script_induvidual/  Per-target scan modules
├── deploy/             install.sh + agent sandbox setup (systemd, bubblewrap, nftables)
├── reports/            Generated scan/report artifacts
└── docs/               ARCHITECTURE.md and additional documentation
```

## 🛡️ Responsible use

Anubis is built for **authorized security testing, education, and portfolio/demonstration purposes**.

- Only test assets you own or are **explicitly authorized** to assess.
- The signed-authorization and scope-allowlist features are safeguards, **not** legal authorization — that's on you.
- Scanning from cloud/VPS infrastructure may violate the provider's acceptable-use policy; prefer targets like your own lab or public practice ranges (e.g. deliberately vulnerable test apps).

## 🧪 Project status

Active personal project. Recent work: migration to Firebase authentication (self-service registration + email verification), per-user AI keys, standalone admin/observability panel, and a hardened agent sandbox. See [`CHANGELOG.md`](CHANGELOG.md).

## 📄 License

No license file is included yet. Until a `LICENSE` is added, all rights are reserved by the author. _(Add a license — e.g. MIT — to allow others to reuse the code.)_
