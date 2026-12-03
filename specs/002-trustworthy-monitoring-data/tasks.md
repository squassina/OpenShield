---

description: "Task list for trustworthy monitoring data"
---

# Tasks: Trustworthy Monitoring Data

**Input**: Design documents from `/specs/002-trustworthy-monitoring-data/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/http-api.md, quickstart.md

**Tests**: Required by FR-030 and constitution principle V. Write each test first and confirm that it fails for the expected reason.

**Organization**: Tasks are grouped by user story so each story can be tested and delivered separately.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependency on an unfinished task)
- **[Story]**: User story from spec.md

Tests use temporary databases, stubbed `fetch` and documentation addresses. They never contact real devices. Any task that changes interface text updates `src/i18n/locales/en.ts` and `src/i18n/locales/pt-BR.ts` together.

## Phase 1: Setup

**Purpose**: Prepare shared test code

- [X] T001 Create `tests/helpers/monitoringStore.ts` to build an `OpenShieldStore` with a temporary database, two sites, one gateway per site and chosen services, to reopen it as after a restart, and to count workspace saves, screen updates and alert messages

---

## Phase 2: Foundational

**Purpose**: Shared fields, event checks and batch saving

**⚠️ CRITICAL**: US3, US4, US5 and US6 cannot start before this phase is complete. US2 and US7 can. In US1, T010-T015 can.

- [X] T057 [P] Add a failing test in `tests/deviceHealth.test.ts` that `unchecked` is shown neither as healthy nor as offline. Do this before T002 (FR-020)
- [X] T002 Add the new optional fields and status in `src/types/openshield.ts` as defined in `data-model.md` for `Integration.status`, `Integration.syncPosition`, `Device.dnsReadings`, `DNS entry.dataSource`, `DNS entry.readings` and `DNS entry.manualStatus`. Show `unchecked` as a neutral state wherever a status is displayed: `src/lib/deviceHealth.ts`, `src/components/OverviewView.tsx`, `src/components/NetworkHealthCard.tsx`, `src/components/IntegrationsView.tsx`, `src/components/OverviewTopologyMap.tsx` and both locale files (FR-020)
- [X] T003 [P] Add failing tests in `tests/httpSecurity.test.ts` for mixed, invalid, duplicate and unknown-source batches on `POST /api/v1/ingest/events`, covering every row of the batch result table in `contracts/http-api.md`. Include sending a corrected event again with the same ID (FR-018)
- [X] T004 Add failing tests in `tests/monitoringData.test.ts`: a batch of 500 events causes one workspace save and one screen update, and a database error in the middle leaves neither events nor incident changes. With a message destination configured, the batch still has one workspace save before any message is sent, and a failed batch sends none (FR-016, FR-023)
- [X] T005 Create `server/eventInput.ts` with one function that returns a clean event or a reason, following `data-model.md` for `Event.eventId`, `Event.schemaVersion`, `Event.sourceIntegrationId`, `Event.eventType`, `Event.severity`, `Event.summary`, `Event.occurredAt`, `Event.deviceId`, `Event.payload` and `Event.dataSource`. Add a separate repair step for alerts that OpenShield reads from a service, by the repair rule in the same section, and test it in `tests/monitoringData.test.ts` (FR-018)
- [X] T006 Add a transaction helper in `server/persistence.ts`. A nested call joins the open transaction (FR-023)
- [X] T007 Add one synchronous batch function in `server/openshieldStore.ts` that processes events in the transaction, saves the workspace once, commits, then updates the screen once. On an error, roll back and restore the lists that events change from the saved workspace, and each `Integration.syncPosition` as defined in `data-model.md`, but never `executions`. Collect messages during the batch, send them only after the commit, and drop them on an error. Save the results of all messages of one batch together. Stop returning a workspace copy from `ingestEvent` and update its callers and tests. Never wait for an external call or save a block record inside a batch (FR-016, FR-023)
- [X] T008 Use the event check and the batch function in `POST /api/v1/ingest/events` in `server.ts`, with the results in `contracts/http-api.md`, and describe the new `rejected` result in `README.md` (FR-018, FR-023, FR-029)
- [X] T009 Use the batch function in `ingestRouterLogs` in `server/openshieldStore.ts` (FR-023)

**Checkpoint**: T003 and T004 pass, and the existing suite passes

---

## Phase 3: User Story 1 - DNS services keep working and show correct numbers (Priority: P1) 🎯 MVP

**Goal**: Sync no longer locks the owner out of Pi-hole, and DNS numbers match what the servers report.

**Independent Test**: Run `npx vitest run tests/dnsSafety.test.ts tests/monitoringData.test.ts -t US1` and the Pi-hole and AdGuard Home checks in `quickstart.md`.

### Tests for User Story 1

- [X] T010 [P] [US1] Add failing tests named `US1 ...` in `tests/dnsSafety.test.ts` with a fake Pi-hole that allows 16 sessions: 50 syncs succeed, and sessions close after success, a failed read and a manual rule change. A failed logout does not change the result, and a refused login reports its own error (FR-001)
- [X] T011 [US1] Add failing tests named `US1 ...` in `tests/dnsSafety.test.ts` for AdGuard Home reasons `NotFilteredNotFound`, `NotFilteredWhiteList`, `Rewrite`, `FilteredBlackList` and `FilteredSafeBrowsing` (FR-002)

### Implementation for User Story 1

- [X] T012 [US1] Run Pi-hole sync, manual rules and temporary blocks through one function in `server/adapters/dnsAdapters.ts` that logs in, does the work and logs out in `finally`. Use the password as a session ID only when the login route returns `404` (FR-001)
- [X] T013 [US1] Treat an AdGuard Home query as blocked only if its reason starts with `Filtered` in `server/adapters/dnsAdapters.ts` (FR-002)
- [X] T014 [US1] Merge the three DNS grouping loops into one function in `server/adapters/dnsAdapters.ts` without changing their results (FR-028)
- [X] T015 [US1] Run the Pi-hole and AdGuard Home checks in `specs/002-trustworthy-monitoring-data/quickstart.md` with disposable containers, and record the result in that file

**Checkpoint**: The two urgent fixes can be released here, without Phase 2

- [ ] T016 [US1] Add failing tests named `US1 ...` in `tests/monitoringData.test.ts`: counters fall from 400 to 3, two servers are summed, readings older than 24 hours and readings of a removed service do not count, a device missing from the next sync falls to 0, and demo values stay until the first reading. Risk falls with DNS readings and closed incidents, a status set by a person at low risk stays, and `isolated` never changes. A simulated DNS sync changes no real device. A domain that was blocked and is now allowed becomes `monitored` with lower counts, two servers with different results keep it `blocked` in any sync order, and labels set by a person or by an unfinished temporary block stay. The first start removes old automatic entries, but keeps labels set by a person (FR-002, FR-003, FR-004, FR-022)
- [ ] T017 [US1] Make simulated DNS sync in `server/openshieldStore.ts` use one invented client that is not in the device list, set `DNS entry.dataSource` as defined in `data-model.md`, and remove stored entries whose ID starts with `dns-mock-` at start (FR-022)
- [ ] T018 [US1] Store readings and calculate counters in `server/openshieldStore.ts` according to `data-model.md` for `Device.dnsReadings`, `Device.dnsQueries24h` and `Device.blockedQueries24h`. Replace both the highest-value rule and the additions in `ingestEvent`. Do the same for domains in `upsertDnsInsights`, according to `data-model.md` for `DNS entry.readings`, `DNS entry.manualStatus`, `DNS entry.queriesCount`, `DNS entry.blockedCount`, `DNS entry.listStatus`, `DNS entry.classification` and `DNS entry.category`. Set `manualStatus` in `addDnsInsight` and `updateDnsListStatus`, and clean up old entries at the first start as described there. Describe the cleanup in `README.md` (FR-002, FR-003, FR-029)
- [ ] T019 [US1] Calculate risk and status in one function in `server/openshieldStore.ts` according to `data-model.md` for `Device.riskScore` and `Device.status`. Call it after a sync, an event, an incident status change and a service removal (FR-004)
- [ ] T020 [P] [US1] Change the counter labels from "24h" to "recent" in `src/i18n/locales/en.ts` and `src/i18n/locales/pt-BR.ts`, and show the simulated label on DNS entries in `src/components/DnsPrivacyView.tsx` (FR-003, FR-022, FR-029)

**Checkpoint**: US1 is complete and can be tested alone

---

## Phase 4: User Story 2 - Only the right people and servers get access (Priority: P1)

**Goal**: Access ends at once, read-only users only read, and secrets stay with their own destination.

**Independent Test**: Run `npx vitest run tests/sessionSafety.test.ts tests/cloudPrivacy.test.ts tests/credentialSafety.test.ts`.

### Tests for User Story 2

- [ ] T021 [P] [US2] Add failing tests in `tests/credentialSafety.test.ts` with two local servers: `301`, `302`, `307` and `308` replies to JSON, text, webhook and Telegram requests send nothing to the second server. The error names only the protocol, host and port of the new address (FR-008)
- [ ] T022 [P] [US2] Add failing tests in `tests/sessionSafety.test.ts` with a real server process: deletion, role change, password change and re-creation end a session, its live view closes within 15 seconds, an administrator who edits their own account stays logged in, and a changed environment password ends that session (FR-007)
- [ ] T023 [US2] Add failing tests in `tests/sessionSafety.test.ts`: an auditor cannot change the profile, active site or sample events. A settings change with one refused part or an unknown site changes nothing. The handshake route returns `404` (FR-005, FR-006)
- [ ] T024 [US2] Add failing tests in `tests/sessionSafety.test.ts`: the 11th login in 5 minutes gets `429` with `Retry-After`, also when attempts are parallel. A success clears the count, `X-Forwarded-For` does not change the address, other requests are answered during 100 wrong logins, and two parallel setup requests create only one administrator (FR-010)
- [ ] T025 [P] [US2] Add failing tests in `tests/cloudPrivacy.test.ts` for private IPv4 and IPv6 addresses, hardware addresses, known device, service and site names, URL secrets and secret keys. Place each in a nested list, a nested object and an object key, and test data deeper than 6 levels. The preview must equal the text sent (FR-009)

### Implementation for User Story 2

- [ ] T026 [P] [US2] Merge the two download helpers in `server/adapters/httpClient.ts`, with `redirect: 'manual'` and an error that asks for the final address. Keep the size and time limits (FR-008, FR-028)
- [ ] T027 [US2] Apply the same redirect rule to webhook and Telegram requests in `server/notifier.ts`, and describe the change for redirecting services in `README.md` (FR-008, FR-029)
- [ ] T028 [US2] Add the account version to the cookie and check the account on every request in `server/auth.ts`, following `data-model.md` for `Session cookie.version`. Use the role from the account (FR-007)
- [ ] T029 [US2] Send a new cookie when administrators change their own account, and check the session before each live view update and on its 15-second signal in `server.ts`. Request the state again when the live view fails in `src/App.tsx`, so that the login screen appears. Note the single new login in `README.md` (FR-007, FR-029)
- [ ] T030 [P] [US2] Create `server/loginLimiter.ts`, following `Login attempts` in `data-model.md`. Count each attempt before the password check, and remove expired entries on use (FR-010)
- [ ] T031 [US2] Use asynchronous `scrypt` in `server/auth.ts`. In setup, check again after hashing that no administrator exists (FR-010)
- [ ] T032 [US2] Use the limiter in `POST /api/v1/auth/login` in `server.ts` with the replies in `contracts/http-api.md`. Write failed logins to the audit table without a workspace save or screen update, and write one record when an address reaches the limit (FR-010)
- [ ] T033 [US2] Check every part of a settings change before applying any in `updateContext` in `server/openshieldStore.ts`, and require operator for `profile` and `activeSiteId`. Require operator for `POST /api/v1/simulator/ingest-event` in `server.ts`. State in `README.md` that auditors cannot switch the shared site or profile (FR-005, FR-029)
- [ ] T034 [US2] Remove the handshake from `server.ts`, `server/openshieldStore.ts`, `src/lib/api.ts`, `src/App.tsx`, `src/components/IntegrationsView.tsx` and both locale files. Count successful real gateway syncs in the two gateway metrics instead (FR-006)
- [ ] T035 [US2] Clean values and keys at every level in `server/geminiSanitizer.ts` by the rules in section 8 of `research.md`, and pass it the known device, service and site names from every caller: `server/openshieldStore.ts`, `server/correlator.ts` and `server/adapters/ollamaAdapter.ts`. Update the description of cloud AI in `README.md` if it no longer matches (FR-009, FR-029)

**Checkpoint**: US2 is complete and can be tested alone

---

## Phase 5: User Story 3 - Each incident names the right attacker and router (Priority: P1)

**Goal**: One incident per attacker and site, and a block goes to the right gateway.

**Independent Test**: Run `npx vitest run tests/monitoringData.test.ts tests/openwrtAndSecondary.test.ts -t US3` and the Python tests.

### Tests for User Story 3

- [ ] T036 [US3] Add failing tests named `US3 ...` in `tests/monitoringData.test.ts`: with site A on screen, a block for an attack at site B contacts only the gateway of site B. Five addresses create five incidents, `203.0.113.1` does not join `203.0.113.10`, and the same private address at two sites stays separate. Real and simulated alerts stay separate, alerts without an address group by service, old mixed incidents get no new addresses, and severity rises. Blocking the access attempt of `203.0.113.1` does not use or contain the incident of `203.0.113.10` (FR-011, FR-012, FR-014)
- [ ] T037 [P] [US3] Add failing tests named `US3 ...` in `tests/openwrtAndSecondary.test.ts` for log lines whose user name contains `from 198.51.100.1` or `client=198.51.100.1`, for SSH, web and ubus (FR-013)
- [ ] T038 [P] [US3] Add the same failing log line tests in `node-fastapi/tests/test_app.py` (FR-013)

### Implementation for User Story 3

- [ ] T039 [US3] Choose the site, device ID, matching incident and severity in `server/correlator.ts` according to `data-model.md` for `Incident.siteId`, `Incident.deviceId` and `Incident.severity`, and pass the sending service from `server/openshieldStore.ts`. Remove the text search and the active site (FR-011, FR-012, FR-014)
- [ ] T040 [US3] Check that `resolveIncidentTargetIp` and `proposePolicyAction` in `server/openshieldStore.ts` use the incident's own address and site for `src-<address>` and `unknown-<service ID>`, and fix them if they do not. Replace the text search in `blockRouterAccessAttempt` with the matching rule of `server/correlator.ts`, as one shared function (FR-011, FR-012)
- [ ] T041 [P] [US3] Use the last source address in each line in `server/adapters/openwrtAdapter.ts` (FR-013)
- [ ] T042 [P] [US3] Use the last source address in each line in `node-fastapi/app.py` (FR-013)

**Checkpoint**: US3 is complete and can be tested alone

---

## Phase 6: User Story 4 - Each alert counts once, and none is lost (Priority: P2)

**Goal**: Old data is not counted again, messages are sent only on a change, and one bad event stops nothing.

**Independent Test**: Run `npx vitest run tests/monitoringData.test.ts tests/openwrtAndSecondary.test.ts -t US4`.

### Tests for User Story 4

- [ ] T043 [US4] Extend `scripts/check-openwrt.ts` to make a failed login on the VM and print the fields that `log read` returns. Confirm the log number, time and text. If one is missing, correct section 11 of `specs/002-trustworthy-monitoring-data/research.md` before T049
- [ ] T044 [P] [US4] Add failing tests named `US4 ...` in `tests/openwrtAndSecondary.test.ts`: the same Suricata, Wazuh and CrowdSec data gives the same event IDs, and different records or services give different IDs. Only log lines after the saved position are new, and all lines are new if the position is missing (FR-015)
- [ ] T045 [US4] Add failing tests named `US4 ...` in `tests/monitoringData.test.ts`: ten syncs of unchanged data, with a restart in the middle, give one event, one message and an unchanged risk. New lines of a continuing attack join its incident, and a message follows only a higher severity or the first critical risk. Offline services and Uptime Kuma monitors give one message per failure, in manual and regular sync. Sending the same router log text again adds nothing (FR-015, FR-016, FR-017)
- [ ] T046 [US4] Add failing tests named `US4 ...` in `tests/monitoringData.test.ts` for a node sync with one unknown source ID and one invalid event, for a real alert with a 5,000-character text and an invalid date that is kept, and for events held during the simulated outage that create an incident and one message when it ends (FR-018, FR-019)

### Implementation for User Story 4

- [ ] T047 [US4] Build event IDs for Suricata, Wazuh and CrowdSec in `server/adapters/secondaryAdapters.ts` by the table in section 11 of `research.md` (FR-015)
- [ ] T048 [US4] Update the last-received date of a known event in `server/persistence.ts`, using the `occurred_at` column as described under Event in `data-model.md`. `persistEvent` must still report whether the event is new (FR-015)
- [ ] T049 [US4] Return only new log lines from `server/adapters/openwrtAdapter.ts`, and save or clear the position in `server/openshieldStore.ts` according to `data-model.md` for `Integration.syncPosition`. Test in `tests/monitoringData.test.ts` that a sync after a failed save still finds the same lines. Save it in the same batch as its events, and leave it out of backups (FR-015)
- [ ] T050 [US4] Create Uptime Kuma events in `server/adapters/secondaryAdapters.ts` only when the list of offline monitors changes, using `Integration.syncPosition` from `data-model.md` (FR-015)
- [ ] T051 [US4] Give uploaded router logs stable IDs, and count an access attempt only if its event is new, in `server/openshieldStore.ts`. Take severity from the total attempts (FR-015)
- [ ] T052 [US4] Use the event check for node events in `server/openshieldStore.ts`, set `Event.sourceIntegrationId` and `payload.nodeSourceId` as defined in `data-model.md`, and report skipped events in the sync message. Process held events through the batch function when the simulated outage ends in `toggleNodeOutage`, clear them in the same transaction, and create simulated heartbeats only if a gateway exists (FR-018, FR-019)
- [ ] T053 [US4] Replace the sync branches that only call a function and store its events with one table in `server/openshieldStore.ts`, repair their alerts with the step from T005, and store each service sync as one batch. Keep the OpenWrt and OPNsense branches (FR-023, FR-028)
- [ ] T054 [US4] Send messages only on the changes in section 12 of `research.md`, from one place for manual and regular sync in `server/openshieldStore.ts`. Remove the extra message in `ingestRouterLogs` in `server/openshieldStore.ts`, and describe when messages are sent in `README.md` (FR-016, FR-017, FR-029)
- [ ] T055 [US4] Complete the check in `scripts/check-openwrt.ts`: two syncs after one failed login find exactly one new attempt. Run `npm run check:openwrt` (FR-015)

**Checkpoint**: US4 is complete and can be tested alone

---

## Phase 7: User Story 5 - The screen shows only what was checked (Priority: P2)

**Goal**: A status always comes from a real contact, and simulated data is labelled.

**Independent Test**: Run `npx vitest run tests/monitoringData.test.ts -t US5`.

### Tests for User Story 5

- [ ] T056 [US5] Add failing tests named `US5 ...` in `tests/monitoringData.test.ts`: status is `unchecked` for a new real service, after an address change, after a restore and after the simulated outage. The connection test succeeds for Pi-hole, AdGuard Home, OpenWrt and Ollama, and for a general service that answers with text. Sample events are always simulated and change no real device (FR-020, FR-021, FR-022)

### Implementation for User Story 5

- [ ] T058 [US5] Set the status in `server/openshieldStore.ts` by the status changes in `data-model.md` for `Integration.status`, and explain "not checked" in `README.md` (FR-020, FR-029)
- [ ] T059 [US5] Make `testAndSwitchIntegrationMode` in `server/openshieldStore.ts` run the normal sync, and accept a successful non-JSON answer for services without their own sync function (FR-021)
- [ ] T060 [US5] Always store events from `POST /api/v1/simulator/ingest-event` in `server.ts` with `Event.dataSource` as defined in `data-model.md`, without a real device ID. Use that route for both sample buttons in `src/App.tsx`, and remove the unused ingest call from `src/lib/api.ts` (FR-022)

**Checkpoint**: US5 is complete and can be tested alone

---

## Phase 8: User Story 6 - The server stays responsive and its data stays bounded (Priority: P2)

**Goal**: Stored data has limits. The batch and login parts of this story are in T004-T009 and T030-T032.

**Independent Test**: Run `npx vitest run tests/monitoringData.test.ts -t US6` and the Python tests.

### Tests for User Story 6

- [ ] T061 [US6] Add failing tests named `US6 ...` in `tests/monitoringData.test.ts` for every row of the retention table in `data-model.md`, by age and by count. Unfinished blocks, recent open incidents and incidents of unfinished blocks must stay. Creating incident 1,001 closes the open one with the lowest risk and records why, also between two cleanups. Open incidents without a new alert for 90 days are closed. Refused event sources do not push out login or block records. An old alert that a source still returns must not be counted again after cleanup (FR-024, FR-025)
- [ ] T062 [P] [US6] Add a failing test in `node-fastapi/tests/test_app.py` for the event limit, using a small limit set by the test (FR-024)

### Implementation for User Story 6

- [ ] T063 [US6] Add deletion of old events and audit records in groups in `server/persistence.ts`, by the retention table in `data-model.md` (FR-024)
- [ ] T064 [US6] Run cleanup at start and once a day from `tickTimers` in `server/openshieldStore.ts`. Close open incidents over the limits, and check their count when the correlator or a block creates one. Limit closed incidents, finished blocks, `Incident.eventIds` and `Incident.timeline` as defined in `data-model.md`, with its exceptions (FR-024, FR-025)
- [ ] T065 [P] [US6] Keep only the newest events after each write in `node-fastapi/app.py`, by the retention table in `data-model.md` (FR-024)
- [ ] T066 [US6] Document the limits in `README.md`, with a warning that the first start deletes older data and closes old open incidents, and how to back up `.openshield-data` first (FR-029)

**Checkpoint**: US6 is complete and can be tested alone

---

## Phase 9: User Story 7 - Installs are repeatable and the code is easier to maintain (Priority: P3)

**Goal**: Docker uses the tested versions, and local AI works on small servers.

**Independent Test**: Run `npx vitest run tests/deploymentSafety.test.ts -t US7` and the Docker version check in `quickstart.md`.

### Tests for User Story 7

- [ ] T067 [P] [US7] Add failing tests named `US7 ...` in `tests/deploymentSafety.test.ts`: both Docker stages copy `package-lock.json` and use `npm ci`, only one lock file exists, and `autoprefixer` and `esbuild` are not direct packages (FR-026, FR-028)
- [ ] T068 [P] [US7] Add a failing test named `US7 ...` in `tests/openwrtAndSecondary.test.ts`, with fake timers, that a local AI answer after 60 seconds is accepted while other requests keep the 15-second limit (FR-027)

### Implementation for User Story 7

- [ ] T069 [P] [US7] Use `npm ci` with the lock file in both stages of `Dockerfile`, delete `bun.lock` and its line in `.dockerignore`, and remove bun from `README.md` (FR-026, FR-029)
- [ ] T070 [P] [US7] Remove `autoprefixer` and `esbuild` from `package.json` and `package-lock.json` with `npm uninstall` (FR-028)
- [ ] T071 [US7] Allow 120 seconds for the local AI call in `server/adapters/ollamaAdapter.ts` through an explicit longer limit in `server/adapters/httpClient.ts` (FR-027)
- [ ] T072 [P] [US7] Remove finished items from `PLAN.md` and add the open items under "Out of Scope" in `spec.md`. Then mark T053 as done in `specs/001-harden-security-containment/tasks.md` (FR-029)

**Checkpoint**: US7 is complete and can be tested alone

---

## Phase 10: Polish & Cross-Cutting Concerns

- [ ] T073 Review `README.md` against every item in the Rollout Notes of `specs/002-trustworthy-monitoring-data/plan.md`, and add what is missing (FR-029)
- [ ] T074 Run every check in `specs/002-trustworthy-monitoring-data/quickstart.md`, including the dashboard checks in two browsers, and confirm that findings 1-17 each have a check (FR-030, SC-001 to SC-006, SC-008)
- [ ] T075 Measure a batch of 500 events and the response time during 100 wrong logins on the audit machine, and record both in `specs/002-trustworthy-monitoring-data/quickstart.md`. Automated tests check the number of saves instead, because CI speed varies (SC-007)

---

## Dependencies & Execution Order

```text
Setup (T001) ──> Foundational (T057, T002-T009) ──> US1 second part, US3, US4, US5, US6
US1 first part (T010-T015), US2 and US7 need no earlier phase
US4 (T048) ──> US6 (T063)
US2 (T026) ──> US7 (T071)
All stories ──> Polish
```

- **US1**: T010-T015 can start at once. T016-T020 need Phase 2. T017 comes before T018, so that simulated data is never summed.
- **US2**: T026 before T027. T028 before T029. T030 and T031 before T032.
- **US3**: Needs Phase 2. T039 before T040.
- **US4**: Needs Phase 2. T043 before T049. T047-T052 before T053. Release it after US3, because stable IDs do not repair wrong grouping.
- **US5**: Needs Phase 2. T058 before T059. T060 also needs T033, which changes the same route.
- **US6**: T063 needs T048. Otherwise cleanup makes old alerts count again.
- **US7**: T071 needs T026.
- Within each story, tests come first and must fail before the implementation.

Most store tasks change `server/openshieldStore.ts`. Do those one after another, even in different stories. The same applies to `tests/monitoringData.test.ts`, `server.ts` and `README.md`.

T057 was moved to Phase 2 after the IDs were assigned and keeps its number. Follow the order in this file.

## Parallel Examples

```text
Foundational: T003, T004 and T057
US1: T020 with T018
US2: T021, T022 and T025; then T026, T028 and T030
US3: T036, T037 and T038; then T039, T041 and T042
US4: T044 with T045
US6: T061 with T062; then T063 with T065
US7: T067 with T068; then T069, T070 and T072
```

## Implementation Strategy

1. **Urgent release**: T010-T015. They are small, and they stop the Pi-hole lockout and the wrong AdGuard Home numbers.
2. **MVP**: Phase 1, Phase 2 and the rest of US1.
3. **Security**: US2, then US3. Keep cloud AI off until T035 is done. With two sites, check the gateway of each block until T039 is done.
4. **Reliable alerts**: US4, US5 and US6, in that order.
5. **Maintenance**: US7 and Polish.

Run `npm run lint`, `npm test` and `npm run build` at each checkpoint. Run the Python tests after changes in `node-fastapi/`.
