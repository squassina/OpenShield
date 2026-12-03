# Implementation Plan: Security and Containment Safety Hardening

**Branch**: `001-harden-security-containment` | **Date**: 2026-12-03 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/001-harden-security-containment/spec.md`

## Summary

Fix audit findings 1-12. Access fixes are small guards at the HTTP boundary. Enforcement safety needs one real change: a firewall or DNS block is saved before any external call, and stays outstanding until every gateway or DNS server that may hold it confirms removal. The existing one-second timer drives retries. Saved and environment credentials are tied to one destination. No new runtime dependency or database table is needed.

## Technical Context

**Language/Version**: TypeScript 7 run directly by Node.js 22+; Python 3.12 for the companion node

**Primary Dependencies**: Express 4, React 19, FastAPI; no additions

**Storage**: SQLite through `node:sqlite`. Blocks live in the JSON workspace snapshot, so new fields are optional and need no schema migration.

**Testing**: Vitest with temporary databases and stubbed `fetch`; Python `unittest` with FastAPI `TestClient`

**Target Platform**: Linux, directly or with Docker Compose

**Project Type**: Web application with a single Express backend and a companion FastAPI service

**Performance Goals**: Outstanding blocks removed within 60 seconds of a gateway or DNS server returning

**Constraints**: One server process; gateway calls time out after 5 seconds; removal must continue during the kill switch and simulated node outage

**Scale/Scope**: A few users, up to about 100 devices and a few gateways; 25 requirements

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

Checked against constitution v1.0.0.

| Principle | Before research | After design |
|---|---|---|
| I. Gateway Independence | Pass: no inline dependency | Pass: protected addresses; the kill switch does not wait for offline targets |
| II. Secure and Private by Default | Pass: access, secrets and private files are the feature's purpose | Pass: secrets tied to destinations; failed checks refuse access |
| III. Bounded, Reversible Enforcement | Pass after DNS blocks were added to scope | Pass: firewall and DNS blocks are saved first and tracked until removal is confirmed |
| IV. Local-First AI Without Authority | Not changed | Not changed. Audit finding 14 is an existing violation tracked outside this feature |
| V. Tested Safety and Honest State | Pass after finding 12 was added to scope | Pass: failing tests first; "verified" requires confirmation |

Workflow gates: README and `.env.example` change in the same step as the behaviour. The real router check is in the quickstart. No violation needs an exception.

## Project Structure

### Documentation (this feature)

```text
specs/001-harden-security-containment/
├── spec.md
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/http-api.md
├── contracts/configuration.md
├── checklists/requirements.md
└── tasks.md
```

### Source Code (repository root)

```text
server.ts                          # origin guard, ingest access, replies, close-block route
server/
├── errors.ts                      # NEW: error codes and HTTP status
├── requestGuards.ts               # NEW: same-origin and ingest token checks
├── credentials.ts                 # NEW: destination comparison and environment fallback
├── protectedAddresses.ts          # NEW: addresses that must not be blocked
├── auth.ts                        # setup guard
├── openshieldStore.ts             # block lifecycle, retries, maintenance guards
└── adapters/
    ├── firewallAdapter.ts         # per-gateway removal and strict confirmation
    ├── dnsAdapters.ts             # stop on failed read; confirmed temporary rules
    ├── openwrtAdapter.ts          # node token, credential fallback removed
    └── secondaryAdapters.ts       # credential fallback removed
src/
├── types/openshield.ts            # new states and fields
├── lib/executionStatus.ts         # NEW: which status label a block gets
├── lib/                           # API client, timeline, telemetry and threat map status handling
├── components/                    # PoliciesAuditView, OverviewView, OverviewSecurityTimelineCard, IntegrationsView
├── App.tsx                        # ingestion caller reloads state
└── i18n/locales/                  # en and pt-BR
node-fastapi/
├── app.py                         # token on data routes
└── tests/test_app.py
tests/
├── helpers/testServer.ts          # NEW: starts a server process
├── helpers/fakeGateways.ts        # NEW: fake gateways and DNS servers
├── fakeGateways.test.ts           # NEW: fakes match the real adapters
├── dnsSafety.test.ts              # NEW: AdGuard reads and temporary DNS rules
├── httpSecurity.test.ts           # NEW: real server process, temporary database
├── containmentSafety.test.ts      # NEW: lifecycle, lockout, maintenance
├── executionStatus.test.ts        # NEW: block status labels
├── credentialSafety.test.ts       # NEW: credential destinations
├── deploymentSafety.test.ts       # NEW: Compose variables, tracked private files
└── firewallAdapter.test.ts        # updated
docker-compose.yml, Dockerfile, .env.example, .gitignore, README.md, PLAN.md
public/assets/aistudio/            # deleted
.openshield-data/                  # removed from version control
```

**Structure Decision**: Keep the current layout. The new server modules exist because each rule has several callers. `OpenShieldStore` is not split in this feature.

## Delivery Order

Write each step's failing check first. Each step can ship alone, except that step 4 (US2 and US3 in tasks.md) is one release: the new removal needs the records made by the new apply. Step 5 belongs to the same release. Before that release, run the real device check or state in the release notes that it was not done.

| Step | Work | Requirements | Findings | Check |
|---|---|---|---|---|
| 1 | Setup guard, AdGuard read failure, Compose login, ingest and `APP_URL` variables | FR-001, 002, 003 | 1, 2, 3 | `httpSecurity`, `dnsSafety`, `deploymentSafety` |
| 2 | Remove private files and ignore runtime data | FR-020 | 10 | `deploymentSafety` |
| 3 | Same-origin guard, ingest access and replies | FR-015, 016, 017, 025 | 8, 9 | `httpSecurity` |
| 4 | Save-first firewall and DNS blocks, confirmed removal, retries, manual close, honest status, UI states | FR-004, 005, 006, 009, 010, 012, 022, 023 | 4, 5, 12 | `containmentSafety`, `firewallAdapter`, `dnsSafety`, `executionStatus` |
| 5 | Protected addresses | FR-007, 008 | 5 | `containmentSafety` |
| 6 | Maintenance guards and manual DNS change guard | FR-011, 024 | 6 | `containmentSafety` |
| 7 | Credentials tied to destinations, then Compose firewall credentials | FR-002, 013, 014 | 2, 7 | `credentialSafety`, `deploymentSafety` |
| 8 | Companion node token and local binding | FR-018, 019 | 11 | `test_app.py`, `deploymentSafety` |
| 9 | Final documentation review and [quickstart](./quickstart.md) run | All | All | Full suite |

Step 6 depends on step 4. Step 7 depends on step 6, because deleting a gateway credential must not strand a block. Step 8 depends on step 7 for safe token use. FR-021 applies to every step.

## Rollout Notes

- **Environment credentials**: setups that define a password without its matching URL must add the URL. See [configuration](./contracts/configuration.md).
- **Docker**: live blocks of private addresses are refused until `OPENSHIELD_PROTECTED_IPS` is set.
- **DNS blocks**: a temporary block no longer overrides an explicit allow rule. The server is reported as not blocking.
- **Older DNS blocks**: blocks active during the upgrade have no record of who made the rule. They stay visible until the rule is gone or an administrator closes them.
- **Companion node**: LAN senders need a token and an explicit bind address.
- **Ingestion**: clients that read `state` from the reply must call `GET /api/v1/state` with a session.
- **Rollback to an older version**: first clear all outstanding blocks. Older code does not understand the new states.
- **History**: deleting private files does not remove old commits or published copies. The owner must decide whether to rewrite history.

## Complexity Tracking

No constitution violations. The new block states are required because the current states cannot represent an uncertain or unfinished removal.
