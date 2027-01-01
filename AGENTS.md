# OpenShield — Agent notes

## Commands

- `npm run dev` — Express server (`server.ts`) + Vite frontend.
- `npm run check` — lint (`tsc --noEmit`) + `vitest` + `vite build`.
- `npm run lint` — typecheck (tsc). No ESLint; do not add unpinned config without asking.
- `npm test` — Vitest suite (`tests/`). Python companion: `python3 -m unittest discover -s node-fastapi/tests -v`.
- `npm run check:openwrt` — live OpenWrt check in QEMU (needs `qemu-system-x86_64`).
- `npm run check:opnsense` — the same for OPNsense, with real traffic (also needs `bunzip2`).
- `npm run check:mikrotik` — the same for MikroTik RouterOS, with forwarded traffic (also needs `unzip`).
- CI (`.github/workflows/ci.yml`) runs the same gates plus the Python suite.

## Repo layout

- `src/` — React frontend (views in `src/components/`, pure logic in `src/lib/`, types in `src/types/`, i18n locales in `src/i18n/locales/`).
- `server/` — backend: Express routes in `server.ts`, store in `server/openshieldStore.ts` with one layer per area in `server/store/` (each extends the one before: core, notifications, blocks, devices, events, sync, integrations, dns, incidents, workspace), adapters in `server/adapters/`, persistence (SQLite) in `server/persistence.ts`, error codes in `server/errors.ts`.
- `tests/` — Vitest unit/integration tests; `tests/helpers/` has shared fakes (`fakeGateways`, `testServer`).
- `specs/` — one directory per feature (`001-harden-security-containment/`, `002-anti-slop-branches-b-c/`); each holds spec/plan/tasks.
- `node-fastapi/` — Python companion node (`app.py` + `tests/`).
- `scripts/` — one-off verified checks (e.g. `check-openwrt.ts`).
- `docs/MANUAL.md` — installation and operation manual, in Portuguese. `scripts/check-openwrt.ts` reads the router permissions from it.
- Canonical roadmap: `PLAN.md` (live). `specs/*/plan.md` are historical feature records.

## Feature map (screens & flows, team vocabulary)

| Nav tab | Flow |
|---|---|
| Overview | incident/threat radar, security timeline, host metrics, anomaly alerts, telemetry dashboard, geo threat map |
| Gateway & Integrations | service connections (OpenWrt, OPNsense, MikroTik, Pi-hole, AdGuard, Technitium, CrowdSec…), sync, router access attempts |
| Devices & Topology | network devices, segments, topology map |
| DNS & Privacy | DNS blocks, privacy status |
| Incidents & AI | incidents, AI triage |
| Policies & Audit | policy rules, execution status, audit trail |
| Audit Logs | full event log (server-side) |
| Settings | integrations, credentials, profiles, language, theme |

## Rules for agents

- Credentials are never logged or echoed; a saved credential never follows a service to another destination.
- Additions must preserve the SQLite persistence invariant (one snapshot, one events table; no ad-hoc writes).
- Keep changes inside the layer that owns the invariant; reuse existing adapters/helpers before adding code.
- No unrequested files, no speculative dependencies.
