# Tech Stack

## Core
- Language: JavaScript (ESM, Node.js 22) across backend and frontend.
- Backend: Express 5, exported as a single Vercel Function via root `app.js` (Fluid compute, zero-config Express detection).
- Database: libSQL via `@libsql/client`.
  - Local dev: embedded SQLite file (`file:data/sentinelops.db`).
  - Vercel: Turso remote libSQL (`TURSO_DATABASE_URL` + `TURSO_AUTH_TOKEN`), because Vercel's filesystem is ephemeral.
  - One SQL dialect for both environments (no dual ORM/adapters).
- Frontend: HTML/CSS/vanilla JS dashboard, 2s polling (serverless-safe; no long-lived SSE/WebSocket), served from `public/` via Vercel CDN.
- Tests/load: dependency-free Node scripts (`npm run smoke`, `npm run load`).

## Vercel deployment shape
- Root `app.js` default-exports the Express app; Vercel bundles it as one serverless function.
- No long-running in-process workers on Vercel. Processing is:
  - inline on write (critical fast path),
  - activity-triggered maintenance (dashboard poll / ingest),
  - optional `/api/v1/internal/drain` endpoint for Vercel Cron or an external scheduler.
- `vercel.json` holds cron config and function duration; static assets in `public/`.

## Reliability and scale
- Durable write-before-ack for every alert; idempotent alert IDs; retry attempts and failed-row retention (no alert deletion).
- Per-tenant isolation with fair drain scheduling; critical priority lane (SLO < 30s).
- Dedupe/correlation by fingerprint into incidents; notification cooldowns; digests; engineer notification budgets; automatic flood mode.
- Two design patterns only: Observer (domain event bus) and Strategy (notification channels: in-app / signed webhook).

## Security (Netenrich-oriented)
- Per-tenant API keys stored as SHA-256 hashes; constant-time admin token checks.
- Strict payload validation, body/batch caps, parameterized SQL.
- HMAC-SHA256 signed webhooks; audit log for incidents, delivery, and threats.
- Threat engine: IOC matching, injection payload quarantine, brute-force detection, API-abuse detection, alert-storm anomaly detection and short-term forecast, auto-blocklist, recurring-incident prevention insights and postmortems.

## Future scope
- Replace polling with SSE/WebSocket when deployed on a long-running runtime.
- Swap libSQL for Kafka/SQS + Postgres at higher ingest volumes; add real paging/email/Slack adapters as new Strategy implementations.
- RBAC/SSO for operator actions, SIEM/SOAR connectors, ML-based anomaly detection, multi-region active-active ingestion.
