---

description: "Task list for security and containment safety hardening"
---

# Tasks: Security and Containment Safety Hardening

**Input**: Design documents from `/specs/001-harden-security-containment/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md

**Tests**: Required by FR-021 and constitution principle V. Write each test first and confirm that it fails for the expected reason.

**Organization**: Tasks are grouped by user story so each story can be tested and delivered separately.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependency on an unfinished task)
- **[Story]**: User story from spec.md

## Phase 1: Setup

**Purpose**: Prepare test helpers

- [X] T001 [P] Create `tests/helpers/testServer.ts` to start `node server.ts` with a clean environment, temporary database and unused port, wait for `/api/health`, and stop it after each suite
- [X] T002 [P] Create `tests/helpers/fakeGateways.ts` with stubbed `fetch` behaviour for OpenWrt, OPNsense, Pi-hole, AdGuard Home and Technitium: online, offline, timeout after apply, missing table, and rule listing. It must never contact a real network

---

## Phase 2: Foundational

**Purpose**: Shared block states used by US2, US3 and US4

**⚠️ CRITICAL**: US2, US3 and US4 cannot start before this phase is complete. US1 can.

- [X] T003 Extend types in `src/types/openshield.ts` according to `data-model.md` for `ActionExecution.status`, `ActionExecution.removalReason`, `ActionExecution.removalAttempts`, `ActionExecution.nextRemovalAt`, `ActionExecution.manuallyClosedBy`, `GatewayEnforcementDetail.status` and `GatewayEnforcementDetail.ruleCreated`
- [X] T004 Add an `OpenShieldError` class with `code`, HTTP status and optional `blockIds` in `server/errors.ts`, and one helper in `server.ts` that maps it to the replies in `contracts/http-api.md`. Keep existing error handling for other errors
- [X] T005 Add shared helpers in `server/openshieldStore.ts` to list outstanding live firewall and DNS blocks, optionally by service, normalised address or domain, using the outstanding block definition in `data-model.md`
- [X] T006 Add failing tests in `tests/dnsSafety.test.ts` for AdGuard read timeout, HTTP error and malformed list. Each must fail without calling `set_rules`; an empty but valid list must still work (FR-003, SC-006)
- [X] T007 Throw before writing when the current AdGuard rules cannot be read or are not a list in `server/adapters/dnsAdapters.ts` (FR-003)

**Checkpoint**: Types compile, existing tests pass unchanged, and a failed AdGuard read cannot erase rules

---

## Phase 3: User Story 1 - Only authorised people control OpenShield (Priority: P1) 🎯 MVP

**Goal**: Login settings work in every deployment, and anonymous or cross-site requests cannot take control or read the workspace.

**Independent Test**: Run `tests/httpSecurity.test.ts` and the US1 part of `tests/deploymentSafety.test.ts`.

### Tests for User Story 1

- [X] T008 [P] [US1] Add failing tests in `tests/httpSecurity.test.ts` for setup with an environment admin, setup with a database admin, every row of the ingestion access table, ingestion replies without `state`, and allowed, missing, `null` and foreign `Origin` headers, as defined in `contracts/http-api.md`. Include an auditor session, which must not ingest, and paths with different letter case (FR-025)
- [X] T009 [P] [US1] Add a failing test in `tests/deploymentSafety.test.ts` that checks `docker-compose.yml` passes the existing login, session, ingest and `APP_URL` variables listed in `contracts/configuration.md` to the main service (FR-002)

### Implementation for User Story 1

- [X] T010 [P] [US1] Refuse initial setup when `isAuthConfigured()` is true in `server/auth.ts` (FR-001)
- [X] T011 [P] [US1] Pass the existing login, session, ingest and `APP_URL` variables to the main service in `docker-compose.yml`. Do not add the OPNsense and CrowdSec credentials yet; T050 does that. Document them in `README.md` in the same change (FR-002)
- [X] T012 [US1] Create `server/requestGuards.ts` with the same-origin check and ingest token check from `contracts/http-api.md`. Treat the `.env.example` placeholder value of `APP_URL` as unset (FR-016, FR-017)
- [X] T013 [US1] In `server.ts`, install the same-origin guard before body parsing, apply the ingestion access table, ignore letter case in access checks, run session ingestion with the signed-in user, and remove `state` from both ingestion replies (FR-015, FR-016, FR-017, FR-025)
- [X] T014 [US1] Update ingestion reply types in `src/lib/api.ts`, and load state with `api.getState()` after `api.ingestLanEvents` in `src/App.tsx`. Document the new ingestion rules in `README.md` in the same change (FR-015)

**Checkpoint**: US1 works alone and can be released as the MVP

---

## Phase 4: User Story 2 - Temporary blocks are always removed (Priority: P1)

**Goal**: A firewall or DNS block stays visible and is retried until every gateway or DNS server confirms removal, or an administrator closes it.

**Independent Test**: Seed active blocks in `tests/containmentSafety.test.ts`, take a fake gateway offline, end the blocks, then bring it back.

### Tests for User Story 2

- [X] T015 [P] [US2] Add failing tests in `tests/containmentSafety.test.ts` for firewall and DNS blocks: offline expiry, rollback and kill switch, one of two confirmations, retry after restart, rollback of a DNS block while the owner has the same rule (the list status stays blocked), retry during kill switch and simulated node outage, and completion within 60 seconds using fake time (FR-004, FR-005, SC-002). Also test every conversion in "Blocks from older versions" in `data-model.md`, including that an older DNS block never causes a write, and that a simulated block stays simulated after a DNS server is added and OpenShield restarts (FR-023). Test that a rollback request in `removal_pending` starts an immediate retry. Test every close-block result in `contracts/http-api.md` (FR-012), and check its status codes through the real route in `tests/httpSecurity.test.ts`
- [X] T016 [US2] In `tests/helpers/fakeGateways.ts`, pass the method and body to `override`, so that one command or delete can fail after a successful read. Then add failing tests in `tests/firewallAdapter.test.ts` for strict confirmation: a missing OpenWrt table confirms removal; command errors, missing credentials and timeouts do not; UCI rules and OPNsense alias entries must be absent; unrecorded gateways are never contacted; a block that ends while a gateway resync re-applies it is removed again; a resync never adds a rule for a `pending` result (FR-004)
- [X] T017 [US2] After T016, add failing tests in `tests/dnsSafety.test.ts` for Pi-hole, AdGuard Home and Technitium: existing block and allow rules are kept, only a rule created by OpenShield is removed, delete errors and Technitium error replies are not confirmation, an already absent rule is, and two simultaneous removals on one AdGuard server both succeed, and so do a manual and a temporary change made together (FR-004, FR-023, SC-006)

### Implementation for User Story 2

- [X] T018 [US2] Implement strict removal in `server/adapters/firewallAdapter.ts` as described in section 2 of `research.md`. Return one result per recorded gateway, skip confirmed gateways, and do not throw when only some fail. Set `GatewayEnforcementDetail.status` and `GatewayEnforcementDetail.detail` according to `data-model.md` (FR-004)
- [X] T019 [US2] Add temporary rule functions in `server/adapters/dnsAdapters.ts` to read, add, remove and confirm a domain block for Pi-hole, AdGuard Home and Technitium, following section 2a of `research.md`, with all rule changes run through one queue per server. Return one result per server using `GatewayEnforcementDetail.status` and `GatewayEnforcementDetail.ruleCreated` as defined in `data-model.md`. Let the caller save `ruleCreated` before the write. Keep manual list changes in `pushDnsRuleLive`, but run them through the same queue (FR-004, FR-023)
- [X] T020 [US2] Add shared `beginRemoval` and `attemptRemoval` methods in `server/openshieldStore.ts`. Follow `data-model.md` for `ActionExecution.status`, `ActionExecution.removalReason`, `ActionExecution.removalAttempts`, `ActionExecution.nextRemovalAt` and `ActionExecution.rollbackAvailable`. Choose firewall or DNS removal by action type, and skip DNS results that need no removal, and only read the server when `GatewayEnforcementDetail.ruleCreated` is missing, as defined in `data-model.md`. Allow one attempt in flight per block, and release the device, incident, router attempt and displayed DNS list status only at the final status, with the list status rule in `data-model.md` (FR-004, FR-005)
- [X] T021 [US2] Convert blocks from older versions in the `server/openshieldStore.ts` constructor, following "Blocks from older versions" in `data-model.md` for `ActionExecution.status` and `GatewayEnforcementDetail.status` (FR-004, FR-023)
- [X] T022 [US2] Use the shared methods for expiry, `rollbackExecution` and `triggerKillSwitch` in `server/openshieldStore.ts` for firewall and DNS blocks, delete `revertLiveDnsOnExpiry` and `revertLiveFirewallOnExpiry`, start due retries from `tickTimers` before any node availability check, and write audit text that does not claim unconfirmed removal. A rollback request in `removal_pending` starts an immediate retry. The kill switch must not wait for offline targets (FR-004, FR-005)
- [X] T023 [US2] In `reconcileGatewayFirewallRulesLive` in `server/adapters/firewallAdapter.ts`, skip gateways whose result is `pending`, and check that the block is still active immediately before and after re-applying it. If it ended meanwhile, mark that gateway as unconfirmed so it is removed again (FR-004)
- [X] T024 [P] [US2] Create `src/lib/executionStatus.ts`, a function that chooses the status label of a block from its status and enforcement mode: `applying`, `active` as not confirmed, `removal_pending`, "simulated" instead of "verified" for simulated blocks, and the existing labels. Write failing cases first in `tests/executionStatus.test.ts`. Use it in `src/components/PoliciesAuditView.tsx`, and show there each unconfirmed gateway or DNS server, its last error, and a retry button, with text in `src/i18n/locales/en.ts` and `src/i18n/locales/pt-BR.ts`. Describe the new states in `README.md` in the same change (FR-006, FR-022)
- [X] T025 [US2] Treat `applying`, `active` and `removal_pending` as outstanding but not verified in `src/lib/securityTimeline.ts`, `src/lib/geoThreatAnalytics.ts`, `src/lib/telemetryAnalytics.ts`, `src/components/OverviewView.tsx` and `src/components/OverviewSecurityTimelineCard.tsx`. Use `src/lib/executionStatus.ts` from T024. Show a simulated block as simulated, never as verified, and do not count it as an active firewall rule. Write failing cases first in `tests/securityTimeline.test.ts`, `tests/geoThreatAnalytics.test.ts` and `tests/telemetryAnalytics.test.ts`. Put new text in `src/i18n/locales/en.ts` and `src/i18n/locales/pt-BR.ts` after T024 (FR-006, FR-022)
- [X] T026 [US2] Add administrator-only manual close in `server/openshieldStore.ts`, setting `ActionExecution.manuallyClosedBy` and the final `ActionExecution.status` as defined in `data-model.md`, with an audit entry that says cleanup was confirmed by a person (FR-012)
- [X] T027 [US2] Add `POST /api/v1/actions/:id/close` in `server.ts` as defined in `contracts/http-api.md` (FR-012)
- [X] T028 [US2] Add the close call to `src/lib/api.ts`, and a confirmation control for administrators in `src/components/PoliciesAuditView.tsx`, wired in `src/App.tsx`, with text in `src/i18n/locales/en.ts` and `src/i18n/locales/pt-BR.ts`. Document manual close in `README.md` in the same change (FR-012)

**Checkpoint**: US2 passes its tests with seeded blocks. Do not release it without US3, because only the new apply code records DNS servers

---

## Phase 5: User Story 3 - Blocking cannot lock OpenShield out (Priority: P1)

**Goal**: Protected addresses are refused, every possible rule has a saved record before an external call, and only confirmed blocks are shown as verified.

**Independent Test**: In `tests/containmentSafety.test.ts`, block protected addresses and interrupt a valid apply.

**Depends on**: US2 removal methods (T018-T022)

### Tests for User Story 3

- [ ] T029 [US3] Add failing tests in `tests/containmentSafety.test.ts` for every protected address source, an unresolvable selected gateway (refused) and unselected gateway (allowed), private addresses in a container without configuration, duplicate blocks, two simultaneous requests for one address, timeout after apply, restart while applying, and rollback, expiry and kill switch while applying. Test that an invalid `OPENSHIELD_PROTECTED_IPS` entry stops startup. Check that refused requests make zero gateway calls (FR-007 to FR-010, SC-003, SC-004). For DNS, through both propose and approve, test all servers failing, one of two failing, no live server, and a duplicate domain (FR-022, SC-009). Test that a refused L3 approval stays in `awaiting_approval`. Check the block error codes through the real routes in `tests/httpSecurity.test.ts`

### Implementation for User Story 3

- [ ] T030 [P] [US3] Create `server/protectedAddresses.ts` using section 4 of `research.md` and `contracts/configuration.md`. Normalise IPv4-mapped IPv6 and reject invalid `OPENSHIELD_PROTECTED_IPS` entries at startup (FR-007, FR-008)
- [ ] T031 [P] [US3] Add `OPENSHIELD_PROTECTED_IPS` to `docker-compose.yml` and `.env.example`, and check it in `tests/deploymentSafety.test.ts`. Document it in `README.md` in the same change (FR-007)
- [ ] T032 [US3] Add one shared live-block method in `server/openshieldStore.ts` for firewall and DNS blocks that checks protected addresses for firewall blocks, rejects a second outstanding block for `ActionExecution.targetIp` or `ActionExecution.targetDomain` as defined in `data-model.md`, saves `ActionExecution.status`, `ActionExecution.rollbackAvailable` and each `GatewayEnforcementDetail.status` before any external call as defined in `data-model.md`, then applies the rule. For DNS, save `GatewayEnforcementDetail.ruleCreated` before each write as defined in `data-model.md`. Reserve the address or domain before the first `await` so simultaneous requests cannot both pass (FR-007 to FR-010, FR-023)
- [ ] T033 [US3] Use the shared method in `blockRouterAccessAttempt`, `proposePolicyAction` and `approveL3Execution` in `server/openshieldStore.ts`, including their DNS branches, and delete `applyDnsRuleToLiveAdapters`. A refused L3 approval stays in `awaiting_approval`. After applying, re-read the block and start removal if it is no longer `applying` or no target confirmed it. For live blocks, set the incident to contained, the block to verified and the displayed DNS list status to blocked only after confirmation. Label a block with no live target as simulated and save its `gatewayResults` as an empty list, and name partial failures (FR-009, FR-022)
- [ ] T034 [US3] On startup, move saved `applying` blocks to removal in the `server/openshieldStore.ts` constructor, following `ActionExecution.status` and `ActionExecution.removalReason` in `data-model.md` (FR-005, FR-009)
- [ ] T035 [US3] Return the block error codes from `contracts/http-api.md` in the propose, approve and router block routes in `server.ts`, and stop the server with a clear message for an invalid protected address (FR-007, FR-008, FR-010)
- [ ] T056 [US3] Before releasing US2 and US3, run the real device check in `specs/001-harden-security-containment/quickstart.md` on a spare router and DNS server. If none is available, state in the release notes in `README.md` that it was not done

**Checkpoint**: No tested apply failure leaves a possible rule without a record or a false "verified"

---

## Phase 6: User Story 4 - Maintenance does not abandon blocks or rules (Priority: P2)

**Goal**: Maintenance and manual DNS changes cannot hide or conflict with active blocks.

**Independent Test**: Run each maintenance action with reachable and unreachable fake gateways and DNS servers. The failed AdGuard read from this story is covered by T006 and T007, and manual close by T026 to T028.

**Depends on**: US2 removal methods

### Tests for User Story 4

- [ ] T036 [P] [US4] Add failing tests in `tests/containmentSafety.test.ts` for reset, demo load, restore, gateway and DNS server removal, switch to mock, credential clearing and destination change with outstanding blocks, a new block requested during maintenance, and every manual DNS change result in `contracts/http-api.md` (FR-011, FR-024)

### Implementation for User Story 4

- [ ] T037 [US4] Add a shared maintenance guard in `server/openshieldStore.ts` that checks permissions and input first, tries to remove affected blocks, and throws with their IDs if any remain. Prevent new blocks on affected gateways and DNS servers until the maintenance action finishes (FR-011)
- [ ] T038 [US4] Call the guard before any change in `resetWorkspace`, `loadDemoScenario`, `restoreSanitizedBackup`, `removeIntegration`, `updateIntegrationConfig` and `testAndSwitchIntegrationMode` in `server/openshieldStore.ts`. Make the methods and their tests asynchronous where needed (FR-011)
- [ ] T039 [US4] In `addDnsInsight` and `updateDnsListStatus` in `server/openshieldStore.ts`, refuse a domain with an outstanding block and refuse new blocks while the kill switch is active, before any DNS call, and return the results from `contracts/http-api.md` in `server.ts` (FR-024)
- [ ] T040 [US4] Await the changed methods and return maintenance errors in `server.ts` as defined in `contracts/http-api.md`. Document the maintenance rules in `README.md` in the same change (FR-011)

**Checkpoint**: Every maintenance path either removes blocks or changes nothing

---

## Phase 7: User Story 5 - Secrets and private network data stay private (Priority: P2)

**Goal**: Secrets go only to their configured destination, the companion node is protected, and private files are not published.

**Independent Test**: Run `tests/credentialSafety.test.ts`, `tests/deploymentSafety.test.ts` and `node-fastapi/tests/test_app.py`.

**Depends on**: US4 maintenance guard for T047. Other tasks are independent of US2-US4.

### Tests for User Story 5

- [ ] T041 [P] [US5] Add failing tests in `tests/credentialSafety.test.ts` for changed protocol, host and port, webhook and SMTP changes, restore, a new secret in the same request, a Telegram chat change, and every environment credential in `contracts/configuration.md` (FR-013, FR-014, SC-005)
- [ ] T042 [P] [US5] Add failing tests in `node-fastapi/tests/test_app.py` for every companion node result in `contracts/http-api.md`, on every `/api/v1` route, and update existing requests to send a test token (FR-018)
- [ ] T043 [P] [US5] Add failing tests in `tests/deploymentSafety.test.ts` for local node binding, the shared token, and the OPNsense and CrowdSec credentials with their URL variables in the main service (FR-002, FR-014, FR-019)
- [X] T044 [US5] Add failing tests in `tests/deploymentSafety.test.ts` for no tracked files under `public/assets/aistudio/` or `.openshield-data/`, and for the ignore rule (FR-020)

### Implementation for User Story 5

- [ ] T045 [US5] Create `server/credentials.ts` with destination comparison and the environment credential table from `contracts/configuration.md` (FR-013, FR-014)
- [ ] T046 [US5] Use `server/credentials.ts` for every credential lookup in `server/openshieldStore.ts`, including the credential status shown to users, and remove direct environment credential fallback from `server/adapters/openwrtAdapter.ts`, `server/adapters/firewallAdapter.ts`, `server/adapters/dnsAdapters.ts` and `server/adapters/secondaryAdapters.ts` (FR-014)
- [ ] T047 [US5] Apply the service credential rules in `data-model.md` to service updates, live tests, alert destination updates and restore in `server/openshieldStore.ts`, after the maintenance guard succeeds (FR-013)
- [ ] T048 [P] [US5] Require the token on every `/api/v1` route with a constant-time comparison, and remove the database path from health replies in `node-fastapi/app.py` (FR-018)
- [ ] T049 [US5] Send the ingest token to the companion node from `server/adapters/openwrtAdapter.ts` only when its URL matches `OPENSHIELD_NODE_URL` (FR-014, FR-018)
- [ ] T050 [US5] After T045 and T046, add the OPNsense and CrowdSec credentials and URL variables, shared node token and `OPENSHIELD_NODE_BIND` to `docker-compose.yml` and `.env.example`. Document them, the upgrade steps and node access in `README.md` in the same change (FR-002, FR-014, FR-018, FR-019)
- [X] T051 [P] [US5] After T044, delete `public/assets/aistudio/`, untrack `.openshield-data/openshield.sqlite3-wal` without deleting the local file, and add `.openshield-data/` to `.gitignore`. Do not rewrite git history (FR-020)

**Checkpoint**: All user stories work

---

## Phase 8: Polish & Cross-Cutting Concerns

- [ ] T052 [P] Review `README.md` as a whole, and add the upgrade and rollback notes from `plan.md` that no earlier task covered
- [ ] T053 [P] Update `PLAN.md` to remove completed or outdated items, and track the known constitution violations left out of this feature, including audit findings 13-19
- [ ] T054 Run every automated, access and private file check in `specs/001-harden-security-containment/quickstart.md`, including `npm run lint`, `npm test`, `npm run build` and the Python tests (SC-001, SC-007, SC-008)
- [ ] T055 Before the full release, repeat the real device check in `specs/001-harden-security-containment/quickstart.md` on a spare router and DNS server. If none is available, state in the release notes in `README.md` that it was not done

---

## Dependencies & Execution Order

### Phase Dependencies

```text
T001 ──> US1
T002 ──> Phase 2 ──> US2 ──> US3
                      └────> US4 ──> T047 in US5
US1 and most of US5 do not depend on US2-US4
All stories ──> Polish
```

### Requirement Coverage

| Story | Requirements |
|---|---|
| US1 | FR-001, 002 (login and ingest settings), 015, 016, 017, 025 |
| Foundational | FR-003 |
| US2 | FR-004, 005, 006, 012, 023 |
| US3 | FR-007, 008, 009, 010, 022 |
| US4 | FR-011, 024 |
| US5 | FR-002 (firewall credentials), 013, 014, 018, 019, 020 |
| All | FR-021 |

### Within Each User Story

- Tests first, and they must fail for the expected reason
- Server rules before routes, and routes before interface changes
- Tasks that edit `server/openshieldStore.ts`, `server.ts` or the same test file run one at a time

## Parallel Examples

```text
Setup: T001, T002
US1:   T008, T009; then T010, T011
US2:   T015, T016; T017 after T016; then T024, followed by T025, alongside the server work; T028 after T025 and T027
US3:   T030, T031 after T029
US5:   T041, T042, T043; T044 after T043; then T048, T051
Polish: T052, T053
```

## Implementation Strategy

### MVP First

1. Complete T001.
2. Complete US1 (T008-T014) and release it. It stops admin takeover and workspace disclosure.

### Incremental Delivery

1. Do T002, T006, T007, T044 and T051 next, in that order. They are small and stop rule loss and publication of private files.
2. Complete Phase 2, US2 and US3, including the device check in T056, and release them together. Do not use live blocking until both are done.
3. Complete US4, then US5.
4. Finish Phase 8 before a full release.

## Notes

- T056 was added after work began. It keeps its number, because commits already refer to the other task IDs. Follow the order in this file.
- Commit after each task or small group, and never commit a real address, device name or secret.
- Tests must not contact real gateways or DNS servers.
