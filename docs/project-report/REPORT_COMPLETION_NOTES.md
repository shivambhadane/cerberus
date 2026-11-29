# Cerberus Project Report — Completion Notes

## 1. Deliverables Created
- [CERBERUS_Project_Report.docx](CERBERUS_Project_Report.docx) — Editable B.Tech Computer Engineering academic report (A4, Times New Roman, built-in Word heading styles, automatic TOC field, headers/footers, styled tables, embedded high-resolution architecture diagrams, and 14 screenshot placeholders).
- [CERBERUS_Project_Report.pdf](CERBERUS_Project_Report.pdf) — Exported PDF version generated via LibreOffice Writer.
- `report_assets/` — 6 high-resolution (300 DPI) PNG diagrams derived directly from the repository:
  - `fig_4_1_system_architecture.png`
  - `fig_4_2_scan_dataflow.png`
  - `fig_4_3_discovery_enrichment_pipeline.png`
  - `fig_4_4_auth_ownership_flow.png`
  - `fig_4_5_database_erd.png`
  - `fig_4_6_deployment_architecture.png`

## 2. Repository Areas Inspected
- **API & Auth**: `api/main.py`, `api/auth.py`, `api/domains.py`, `api/providers.py`, `api/surface.py`, `api/admin.py`, `api/deps.py`, `api/schemas.py`
- **Core & Security**: `core/models.py`, `core/db.py`, `core/config.py`, `core/pipeline.py`, `core/scope.py`, `core/profiles.py`, `core/adapters.py`, `core/proc.py`, `core/security.py`, `core/crypto.py`, `core/verification.py`, `core/ownership.py`, `core/firebase_auth.py`, `core/provider_service.py`
- **Discovery, Ingestion, Enrichment, Scoring**: `discovery/runner.py`, `discovery/adapters/*.py`, `ingestion/normalize.py`, `ingestion/criticality.py`, `enrichment/sources.py`, `enrichment/cache.py`, `enrichment/matcher.py`, `scoring/engine.py`, `scoring/exploitability.py`, `scoring/explain.py`
- **Providers & Frontend**: `providers/*.py`, `frontend/src/*.tsx`, `frontend/src/components/*.tsx`, `frontend/e2e/dashboard.e2e.cjs`
- **Migrations, Config, Docs & Tests**: `migrations/versions/0001`–`0010`, `config.yaml`, `Dockerfile`, `docker-compose.yml`, `railway.toml`, `docs/*.md`, `integrations/README.md`, `tests/*.py`

## 3. Feature Classification
### Implemented and Verified
- Adapter-based discovery (`crtsh`, `subfinder`, `tcp_connect`, `nmap_scan`, `http_probe`, `nuclei`) with `core/proc.py` error handling
- Non-overridable scan profiles (`passive`, `safe`, `thorough`) and scope enforcement (`core/scope.py`, `allow_loopback_only`)
- 9-stage real-time scan progress persistence (`scans.progress`)
- Asset normalization, per-owner deduplication, and heuristic/manual criticality (`ingestion/`)
- Global CISA KEV, FIRST EPSS, and NIST NVD CPE enrichment (`enrichment/`)
- Weighted 0–100 risk scoring, 4-tier exploitability classification, and plain-language finding explanations (`scoring/`)
- Local Argon2id + JWT + rotating httpOnly refresh cookie auth, Firebase auth, DNS TXT verification, and deployment provider verification (Vercel, Netlify, Cloudflare Pages)
- Domain-grouped Attack Surface API (`GET /api/v1/surface`) and React 18 dashboard (`frontend/`)
- Read-only cross-tenant Admin views (`api/admin.py`, `scripts/grant_admin.py`) and Test Labs (`api/domains.py`)
- Docker Compose + non-root `Dockerfile` with SHA-256 pinned Nuclei v3.11.1

### Implemented / Known Minor Gaps
- `TestLabsView` has 3 documented axe-core accessibility items (contrast, heading order, and focus on command blocks per `docs/ROADMAP.md`).
- Live Google/GitHub Firebase popup round-trip against production `_headers` CSP is noted as unverified in `frontend/public/_headers`.

### Planned / Future Scope (Not Implemented)
- Slack, Jira, and webhook handlers (`integrations/README.md` stub)
- Distributed async scan queue (Redis Streams / Kafka)
- Cloud asset connectors (AWS / Azure / GCP)
- Email verification, password reset, "sign out everywhere", and continuous provider re-verification
- Multi-user organizations/teams, graph-based blast-radius analysis, and learned scoring models

## 4. Test Results Verified in This Session (2026-11-29)
- **Ruff Linter**: `.venv/bin/ruff check .` — All checks passed.
- **Backend Pytest**: `.venv/bin/pytest -q` — **785 passed, 5 skipped** (opt-in `tests/integration/test_public_targets.py`).
- **Frontend TypeScript & Build**: `tsc --noEmit` & `npm run build` — Passed (0 errors).
- **Container Build & Runtime**: `docker build` + `uvicorn` `/healthz` smoke test — Passed (`200 {"status":"ok"}`).
- **Browser E2E & Accessibility**: `npm run test:e2e` (`frontend/e2e/dashboard.e2e.cjs`) — **121/121 checks passed** (0 console errors, 0 axe violations on tested screens).

## 5. Manual Placeholders Requiring Completion
- **Cover Page, Certificate, Declaration**: Replace `[Student Name 1–4]`, `[Roll No. / PRN Placeholder]`, `[Project Guide Name]`, `[Head of Department Name]`, `[External Examiner Name]`, and `[DD/MM/YYYY]`.
- **Table of Contents**: Open `CERBERUS_Project_Report.docx` in Microsoft Word (or LibreOffice Writer) and update fields (`F9` / right-click → Update Field) if needed to refresh page numbers.
- **Screenshots (Chapter 7)**: Insert actual application screenshots into the 14 placeholders (`Figure 7.1` through `Figure 7.14`):
  - Figure 7.1: Cerberus Dashboard Overview
  - Figure 7.2: Domain and Target Management
  - Figure 7.3: Scan Creation and Scan Profile Selection
  - Figure 7.4: Live Scan Progress
  - Figure 7.5: Discovered Asset Inventory
  - Figure 7.6: Vulnerability Findings
  - Figure 7.7: Finding Details and Evidence
  - Figure 7.8: Vulnerability Intelligence Enrichment
  - Figure 7.9: Risk Prioritization and Exploitability Classification
  - Figure 7.10: Attack Surface Summary
  - Figure 7.11: Domain Ownership Verification
  - Figure 7.12: Test Lab Interface
  - Figure 7.13: Authentication Interface
  - Figure 7.14: Deployment or System Architecture
