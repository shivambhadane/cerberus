<p align="center">
  <img src="docs/design/cerberus_feature_1920x1080.png" alt="Cerberus" width="680" />
</p>

# Cerberus

External attack surface discovery and exploitability-first vulnerability prioritization.

Cerberus discovers internet-facing hosts, ports, and services for domains you own, matches them against NVD and Nuclei findings, enriches CVEs with **CISA KEV** and **FIRST EPSS**, and ranks what attackers are actually most likely to exploit — not just what has the highest CVSS score.

- **Live Landing Page:** https://cerberus-azure.vercel.app/
- **Dashboard:** https://cerberus-azure.vercel.app/platform/
- **API Health:** https://13-232-50-57.sslip.io/healthz
- **Project Report:** [CERBERUS_Project_Report.pdf](docs/project-report/CERBERUS_Project_Report.pdf)

## Screenshots

| Overview | Targets & Providers |
|---|---|
| ![Overview](docs/design/screenshots/overview.jpg) | ![Targets and Providers](docs/design/screenshots/targets-providers.jpg) |

![Ranked Findings](docs/design/screenshots/findings.jpg)

## How It Works

```
Discovery (crt.sh, subfinder, tcp_connect, nmap, http_probe, nuclei)
  -> Ingestion (per-owner asset dedupe + criticality)
  -> Enrichment (NVD CPEs, CISA KEV, FIRST EPSS)
  -> Scoring (0-100 weighted risk + plain-language reasoning)
  -> Delivery (React dashboard, REST API, CLI)
```

- **Ownership-gated scanning:** Targets require a DNS TXT challenge (`_cerberus-challenge`) or a connected Vercel, Netlify, or Cloudflare Pages account before any scan runs.
- **Safety floor:** `passive`, `safe`, and `thorough` profiles enforce non-overridable exclusions (`dos`, `fuzz`, `brute-force`, `code`, `file`) and block private/metadata IP ranges (`core/scope.py`).
- **Explainable ranking:** Risk scores blend KEV status (`35%`), EPSS probability (`25%`), asset criticality (`25%`), and exposure context (`15%`), paired with raw tool observations (`observations` table).

## Quick Start

### Docker Compose (API + PostgreSQL 16)

```bash
cp .env.example .env
# Set POSTGRES_PASSWORD, API_SECRET_KEY (>=32 chars), and PROVIDER_TOKEN_ENCRYPTION_KEY
docker compose up -d --build
docker compose exec api python scripts/refresh_enrichment.py
```

### Local Development

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python scripts/init_db.py
python scripts/refresh_enrichment.py
uvicorn api.main:app --reload --port 8000
```

Frontend (`frontend/`):

```bash
cd frontend
npm install
npm run dev
```

CLI scan (requires explicit authorization flag):

```bash
python cerberus.py scan --target example.com --authorized
```

## Documentation

| Doc | Contents |
|---|---|
| [API.md](docs/API.md) | REST endpoints, auth, and deployment provider flows |
| [DATABASE_SCHEMA.md](docs/DATABASE_SCHEMA.md) | SQLAlchemy schema and Alembic migrations (`0001`–`0010`) |
| [DEPLOYMENT.md](docs/DEPLOYMENT.md) | Docker Compose, Railway, and Cloudflare Pages setup |
| [RULES_OF_ENGAGEMENT.md](docs/RULES_OF_ENGAGEMENT.md) | Scope boundaries and scan profile safety rules |
| [ROADMAP.md](docs/ROADMAP.md) | Implemented features vs. Phase 3 backlog |
| [code.md](docs/code.md) | Directory and module map |

## Legal & License

Only scan domains and infrastructure you own or have explicit written authorization to test. Released under the [MIT License](LICENSE).
