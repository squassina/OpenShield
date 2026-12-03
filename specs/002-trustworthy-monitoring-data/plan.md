# Implementation Plan: Trustworthy Monitoring Data

**Branch**: `002-trustworthy-monitoring-data` | **Date**: 2026-12-03 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/002-trustworthy-monitoring-data/spec.md`

## Summary

Fix audit findings 1-18. Most fixes are small and local. Three need a shared change:

- **Counting once**: pulled data gets stable event IDs or a saved sync position. Messages are sent on a change, not on every event.
- **Saving once**: the events of one batch or one service sync are saved in one database transaction, with one screen update.
- **Sessions tied to the account**: the login cookie carries a version of the account, which is checked on each request.

No new runtime dependency, database table or setting is needed. Two unused packages and one lock file are removed.

## Technical Context

**Language/Version**: TypeScript 7 run directly by Node.js 22+; Python 3.12 for the companion node

**Primary Dependencies**: Express 4, React 19, FastAPI; no additions. `autoprefixer` and `esbuild` are removed as direct packages

**Storage**: SQLite through `node:sqlite`. New fields are optional and live in the JSON workspace snapshot, so no schema migration is needed

**Testing**: Vitest with temporary databases, stubbed `fetch` and a real server process; Python `unittest`

**Target Platform**: Linux, directly or with Docker Compose

**Project Type**: Web application with a single Express backend and a companion FastAPI service

**Performance Goals**: 500 events in one batch in under 250 ms; other requests answered in under 500 ms during 100 wrong logins

**Constraints**: One server process. Block records must still be saved before any external call, so that save stays immediate. Tests never contact real devices

**Scale/Scope**: A few users, about 20 services and 100 devices; 30 requirements

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

Checked against constitution v1.0.0.

| Principle | Before research | After design |
|---|---|---|
| I. Gateway Independence | Pass: nothing becomes inline | Pass: Pi-hole sessions no longer stop rule removal |
| II. Secure and Private by Default | Existing violations: findings 5, 6 and 8 | Pass: role checks, ended sessions, no redirects, untrusted input checked first |
| III. Bounded, Reversible Enforcement | Existing violation: a block can have the wrong target (finding 3) | Pass: the site comes from the alert. Immediate block saving and cleanup exceptions are kept |
| IV. Local-First AI Without Authority | Existing violation: finding 7 | Pass: cleaning at every nesting level |
| V. Tested Safety and Honest State | Existing violations: findings 2, 12 and 13 | Pass: "not checked" status, simulated data kept apart, failing tests first |

Constraints: the missing limits on stored data (finding 14) are added. README, both languages and tests change together with each behaviour. No violation needs an exception.

## Project Structure

### Documentation (this feature)

```text
specs/002-trustworthy-monitoring-data/
├── spec.md
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/http-api.md
├── checklists/requirements.md
└── tasks.md                       # created by /speckit-tasks
```

### Source Code (repository root)

```text
server.ts                          # role checks, login limit, live view checks, event results
server/
├── auth.ts                        # account version in sessions, async password check
├── loginLimiter.ts                # NEW: failed logins per address
├── eventInput.ts                  # NEW: checks one untrusted event
├── correlator.ts                  # site, source address and severity rules
├── geminiSanitizer.ts             # cleaning at every level
├── notifier.ts                    # no redirects
├── openshieldStore.ts             # batches, messages on change, DNS readings, risk, status, cleanup
├── persistence.ts                 # transaction, last-received date, deletion of old rows
└── adapters/
    ├── httpClient.ts              # one download helper, no redirects, longer limit for local AI
    ├── dnsAdapters.ts             # logout, one grouping function, block reason
    ├── openwrtAdapter.ts          # source address, sync position
    ├── secondaryAdapters.ts       # stable event IDs
    └── ollamaAdapter.ts           # 120 seconds
src/
├── types/openshield.ts            # new status and fields
├── lib/api.ts                     # handshake and unused ingest call removed
├── lib/deviceHealth.ts            # new status
├── App.tsx                        # expired live view, sample events, handshake removed
├── components/                    # IntegrationsView, NetworkHealthCard, OverviewView, OverviewTopologyMap, DnsPrivacyView, DevicesTopologyView
└── i18n/locales/                  # en and pt-BR
node-fastapi/
├── app.py                         # source address, event limit
└── tests/test_app.py
tests/
├── helpers/monitoringStore.ts     # NEW: store with two sites, restart and counters
├── dnsSafety.test.ts              # Pi-hole sessions and AdGuard Home reasons
├── deviceHealth.test.ts           # new status
├── monitoringData.test.ts         # NEW: DNS, incidents, repeated alerts, status, cleanup
├── sessionSafety.test.ts          # NEW: real server process: sessions, roles, login limit
├── cloudPrivacy.test.ts           # NEW: cleaning at every level
├── credentialSafety.test.ts       # redirects
├── httpSecurity.test.ts           # event results
├── deploymentSafety.test.ts       # lock file
└── openwrtAndSecondary.test.ts    # log parser and stable IDs
scripts/check-openwrt.ts           # also reads the router log
Dockerfile, package.json, package-lock.json, README.md, PLAN.md
bun.lock                           # deleted
```

**Structure Decision**: Keep the current layout. The two new server modules hold rules that need their own tests. `OpenShieldStore` is not split in this feature.

## Delivery Order

Write each step's failing check first. Each step can be released alone, in this order.

| Step | Work | Requirements | Findings | Check |
|---|---|---|---|---|
| 1 | Pi-hole logout, AdGuard block reason, one DNS grouping function (T010-T015) | FR-001, 002, 028 | 1, 2, 17 | `dnsSafety` |
| 2 | Shared fields, event checks, batches in one transaction (Phases 1 and 2) | FR-018, 020, 023 | 10, 14 | `httpSecurity`, `monitoringData`, `deviceHealth` |
| 3 | Simulated DNS data kept apart, then DNS readings and risk that can go down (US1) | FR-003, 004, 022 | 12, 13 | `monitoringData` |
| 4 | Redirects, sessions, roles, login limit, handshake removed, text for cloud AI (US2) | FR-005 to 010, 028 | 5, 6, 7, 8, 14, 17 | `credentialSafety`, `sessionSafety`, `cloudPrivacy` |
| 5 | Site, grouping, severity and source address rules (US3) | FR-011 to 014 | 3, 4, 11 | `monitoringData`, `openwrtAndSecondary`, `test_app.py` |
| 6 | Stable IDs, sync position, node source, messages on change, one table of sync functions (US4) | FR-015 to 019, 023, 028 | 9, 10, 17 | `monitoringData`, `openwrtAndSecondary` |
| 7 | Honest status, connection test, simulated sample events (US5) | FR-020 to 022 | 12 | `monitoringData` |
| 8 | Retention and cleanup (US6) | FR-024, 025 | 14 | `monitoringData`, `test_app.py` |
| 9 | Locked Docker install, local AI time, unused packages, `PLAN.md` (US7) | FR-026 to 029 | 15, 16, 17, 18 | `deploymentSafety`, `openwrtAndSecondary`, image build |
| 10 | [Quickstart](./quickstart.md) run | All | All | Full suite |

Steps 3, 5, 6, 7 and 8 depend on step 2. In step 3, simulated data is removed before readings are summed. Step 8 depends on step 6, because cleanup must not make old alerts count again. The local AI time in step 9 depends on the download helper in step 4. FR-029 and FR-030 apply to every step.

## Rollout Notes

- **Login**: everyone must log in again once after the upgrade.
- **Redirects**: a service or webhook whose address redirects, for example from `http` to `https`, stops working until its final address is configured. The error says so.
- **Cleanup deletes data**: the first start deletes records older than the limits in [data-model.md](./data-model.md#retention). Back up `.openshield-data` first if you need them.
- **DNS page**: automatic entries of earlier versions are removed at the first start, because their labels may be wrong. Labels set by a person stay. Press "Sync now" to fill the page again if regular sync is off.
- **Open incidents**: those without a new alert for 90 days, or over the limit of 1,000, are closed automatically with a reason.
- **Old incidents**: incidents that already mix addresses are kept. Check the target address before blocking from one, or close it.
- **First sync**: each alert and log line still returned by a source may count one last time.
- **Event senders**: an event with missing or invalid fields is now refused with a reason. See [http-api.md](./contracts/http-api.md).
- **Removed action**: the Handshake button and its route are removed. Use "Sync now".
- **Auditors**: they can no longer switch the active site, because it is shared by all users.
- **Going back to an older version**: older code does not know the "not checked" status. Sync every service before going back.

## Complexity Tracking

No constitution violations.
