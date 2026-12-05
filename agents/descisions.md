# Decisions Log

Note: 1-2 lines per decision with justification, appended as the build progresses.

## Architecture and platform
- JavaScript (ESM, Node.js 22) for backend and frontend: mandated by the team's `techstack.md` and keeps one language across the stack.
- Express 5 + a single Vercel Function via root `app.js`: zero-config Express deployment on Vercel; Fluid compute handles concurrency without a separate server.
- libSQL via `@libsql/client`, local file in dev and Turso in production: Vercel has an ephemeral filesystem, so a remote durable store is mandatory; one SQL dialect avoids dual adapters.
- Process-on-write + fair drain + activity-triggered maintenance instead of long-lived background workers: serverless functions cannot keep reliable intervals; inline critical processing preserves the 30s SLA.
- Static dashboard with 2s polling instead of SSE/WebSocket: long-lived streams are unreliable on serverless; the design can be restyled when the UI `design.md` arrives.
- Optional `/api/v1/internal/drain` + `vercel.json` cron: Vercel Cron plan limits make minutely schedules unreliable on Hobby, so correctness never depends on cron; it is an extra safety net.

## Reliability and the four requirements
- Durability first (insert raw alert before ACK, unique alert IDs, failed rows retained): guarantees "no alert lost" even if processing crashes; senders can safely retry.
- Fingerprint dedupe/correlation into incidents plus cooldowns, digests, engineer budgets, and storm flood mode: prevents on-call flooding without dropping alerts (200k burst collapses into a small number of incidents/notifications).
- Dedicated critical fast path (inline processing, critical notifications bypass filters/budgets, delivery latency recorded): satisfies the 30s critical delivery requirement; SLO is measured per notification, not assumed.
- Per-tenant intake limits and fair round-robin draining with tenant-scoped transactions (bulkhead-style isolation): one customer's burst cannot starve other tenants' queues or notifications.
- Bounded per-request processing + bounded drain budget: keeps serverless invocations inside Vercel limits while still guaranteeing progress on every request or cron tick.

## Design patterns (exactly two)
- Observer pattern via `server/patterns/eventBus.js`: ingestion, processing, notifications, threats, security abuse, and audits are decoupled; subscribers can be added without touching producers (SOLID O/D).
- Strategy pattern via `server/patterns/notificationStrategy.js`: in-app and signed-webhook channels are interchangeable, so paging/email/Slack can be added without changing notification decisions.
- Tenant isolation, durable outbox-like notification rows, and retry/backoff are treated as resilience mechanisms/architecture, not counted as extra design patterns.

## Security orientation (Netenrich)
- API keys hashed at rest, constant-time token comparisons, strict validation, parameterized SQL, signed webhooks, and audit logging: baseline for a security-oriented monitoring platform.
- IOC/injection/brute-force/API-abuse detection with auto-blocklist and SOC notifications: immediate automated response to threats observed in the alert stream.
- Storm anomaly detection, EWMA forecast, recurring-incident flagging, and generated postmortems: predict incidents before escalation and prevent repeat failures.

## UI
- `agents/design.md` is owned by the user; current dashboard is a functional placeholder whose structure is intentionally lightweight so it can be restyled without touching core logic.

## Incident walkthrough and action visibility
- Added an append-only `incident_events` timeline written by an Observer subscriber (opened, alerts coalesced, page sent, page suppressed, acknowledged, escalated, resolved): gives judges and operators a per-incident audit of what the platform actually did, without changing the core pipeline.
- Added staged walkthrough endpoints (`start`, `burst`, `spike`) that reuse one fingerprint for a single network-outage incident: demonstrates the problem statement end to end (durable ingest, dedupe, suppression, 30s critical delivery, acknowledgement, resolution, postmortem) instead of scattering the demo across many incidents.
- Acknowledge now visibly stops paging while coalescing continues; resolve generates a postmortem and prevention actions; both write to the same timeline for traceability.
- Added a demo-only reset endpoint/button to clear alert/incident data before a presentation while keeping tenants and engineers: keeps the walkthrough reproducible and avoids confusing leftover test incidents.
- Kept demo endpoints gated by `DEMO_MODE` and the timeline writes throttled (4s per incident) so a real burst does not turn observability into another write storm.
