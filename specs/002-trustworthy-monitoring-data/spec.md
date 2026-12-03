# Feature Specification: Trustworthy Monitoring Data

**Feature Branch**: `002-trustworthy-monitoring-data`

**Created**: 2026-12-03

**Status**: Draft

**Input**: User description: "using the report" (the repository audit of 2026-12-03, made after feature 001 was merged, findings 1-18). Extended on the same day with the new findings of the second audit (19-28).

## Audit Findings Covered

| # | Finding | Story |
|---|---|---|
| 1 | Regular sync uses up all Pi-hole sessions and locks the owner out | US1 |
| 2 | AdGuard Home shows every allowed site as blocked | US1 |
| 3 | A block can go to the router of the wrong site | US3 |
| 4 | Different attackers become one incident | US3 |
| 5 | Read-only users can change data | US2 |
| 6 | Removed users keep access for up to 24 hours | US2 |
| 7 | Private data can reach the cloud AI | US2 |
| 8 | Redirects can carry passwords to another server | US2 |
| 9 | Old alerts repeat forever | US4 |
| 10 | One bad event breaks event intake | US4 |
| 11 | An attacker can choose which address is blamed | US3 |
| 12 | The screen shows states that are not true | US5 |
| 13 | Device counters and risk never go down | US1 |
| 14 | Bursts freeze the server, logins are unlimited, and data only grows | US2 (logins), US6 |
| 15 | Docker does not use the tested package versions | US7 |
| 16 | Local AI gets only 12 seconds | US7 |
| 17 | Repeated code and unused packages | US7 |
| 18 | `PLAN.md` is out of date | US7 |
| 19 | A block goes to another site's router when its own site has none | US3 |
| 20 | A broken backup file can stop OpenShield from starting | US8 |
| 21 | One click deletes the whole setup | US8 |
| 22 | The active site can be one that does not exist, and a removed site hides its services | US8 |
| 23 | The traffic chart shows invented numbers | US5 |
| 24 | The attack map guesses countries | US5 |
| 25 | A healthy device is shown as offline because its address is part of another one | US5 |
| 26 | An alert can open the incident of another attacker | US5 |
| 27 | Two AI settings have no effect | US5 |
| 28 | The Docker image contains packages that the server does not use | US7 |

The second audit also repeated findings 1-18 that are still open. They keep their numbers here.

**Correction to finding 5**: the report said that the interface never uses the "handshake" action. It does: each service has a Handshake button. The button must be removed together with the action.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - DNS services keep working and show correct numbers (Priority: P1)

The owner connects Pi-hole or AdGuard Home and leaves regular sync on. They can still log in to the DNS server, and the numbers in OpenShield match what the server reports.

**Why this priority**: Sync can lock the owner out of Pi-hole and stop OpenShield from removing its own DNS blocks. AdGuard numbers are always wrong.

**Independent Test**: Sync a Pi-hole that allows 16 sessions 50 times, then log in to it. Sync an AdGuard Home with one allowed and one blocked query.

**Acceptance Scenarios**:

1. **Given** a Pi-hole that allows 16 sessions, **When** OpenShield syncs 50 times, **Then** every sync succeeds and the owner can still log in.
2. **Given** a sync or manual rule change that fails halfway, **When** it ends, **Then** its session is closed.
3. **Given** an AdGuard Home query that was allowed, **When** OpenShield syncs, **Then** the domain is shown as allowed traffic, not as a blocked tracker.
4. **Given** a device with many queries in the last sync, **When** the next sync reports few, **Then** its counters and the risk based on them go down.
5. **Given** two DNS servers that both served a device, **When** both are synced, **Then** the device shows the sum of their latest readings.
6. **Given** a domain that was shown as blocked, **When** the DNS server no longer reports it as blocked, **Then** the next sync shows it as monitored, unless a person set the label or a temporary block is active.

---

### User Story 2 - Only the right people and servers get access (Priority: P1)

An administrator can remove access at once. Read-only users only read. Passwords and private data stay where they belong.

**Why this priority**: A deleted administrator could create a new administrator account. Passwords could follow a redirect to another server.

**Independent Test**: On a test server, delete a logged-in user, use every changing action as an auditor, and connect a service that redirects.

**Acceptance Scenarios**:

1. **Given** a logged-in user, **When** an administrator deletes them, changes their role or changes their password, **Then** their next request needs a new login, and their open live view closes within 15 seconds.
2. **Given** an auditor, **When** they try any action that changes shared data, **Then** it is refused and nothing changes.
3. **Given** a settings change with one part the user may not change, **When** they send it, **Then** no part of it is applied.
4. **Given** a service that redirects to another address, **When** OpenShield contacts it, **Then** nothing is sent to the new address, and the user is told to configure the final address.
5. **Given** an incident whose evidence has private data inside nested lists, **When** cloud analysis is requested, **Then** the text to be sent contains no private address, known device or service name, hardware address or secret.
6. **Given** 10 failed logins from one address within 5 minutes, **When** another login is tried from there, **Then** it is refused without checking the password, and the reply says how long to wait.

---

### User Story 3 - Each incident names the right attacker and router (Priority: P1)

When an alert arrives, the operator sees one incident per attacker, at the site where it happened. A block goes to that site's router.

**Why this priority**: Today a block can be applied at the wrong site while the attacked router stays open.

**Independent Test**: Use two sites with one gateway each. Send alerts from several addresses to the site that is not on screen, then block one.

**Acceptance Scenarios**:

1. **Given** site A is on screen, **When** the gateway of site B reports an attack and the operator blocks it, **Then** only the gateway of site B is contacted.
2. **Given** five unknown addresses, **When** each causes an alert, **Then** there are five incidents.
3. **Given** an incident for `203.0.113.10`, **When** an alert arrives for `203.0.113.1`, **Then** it becomes a separate incident.
4. **Given** the same private address at two sites, **When** both cause alerts, **Then** there are two incidents.
5. **Given** a login attempt whose user name contains `from 198.51.100.1`, **When** the log is read, **Then** the real source address is recorded, not `198.51.100.1`.
6. **Given** an incident at a site without a real gateway, and a real gateway at another site, **When** the operator blocks the attacker, **Then** the block is refused with the reason, no gateway is contacted, and the incident is not shown as contained.

---

### User Story 4 - Each alert counts once, and none is lost (Priority: P2)

The owner gets one message for a new problem. Other devices can send events without one bad event stopping the rest.

**Why this priority**: Hundreds of repeated messages train the owner to ignore them. Lost events hide real attacks.

**Independent Test**: Sync unchanged sources 10 times and count events and messages. Send a batch with one bad event.

**Acceptance Scenarios**:

1. **Given** a sensor that returns the same alert, **When** it is synced 10 times, **Then** there is one event, one message, and an unchanged risk score.
2. **Given** a router log with old failed logins, **When** it is read again after hours or after an OpenShield restart, **Then** no new attempt is counted.
3. **Given** an attack that continues, **When** new log lines arrive, **Then** they are added to the same incident, and a message is sent only if its severity rises.
4. **Given** a service that stays offline, **When** 10 syncs run, **Then** one message is sent. If it recovers and fails again, another is sent.
5. **Given** a batch with one invalid event, **When** it is sent, **Then** the valid events are stored, the invalid one is reported, and it can be sent again after correction.
6. **Given** the companion node holds an event with an unknown source ID, **When** it is synced, **Then** the event is accepted as coming from that node.
7. **Given** events that arrived during the simulated outage, **When** the outage ends, **Then** they create incidents and messages like any other event.

---

### User Story 5 - The screen shows only what was checked (Priority: P2)

The owner can trust a status. Simulated data is never mixed with real devices.

**Why this priority**: In a security product, a false "connected" makes people stop looking.

**Independent Test**: Add a real service and read its status before and after a check. Sync a simulated service next to real devices.

**Acceptance Scenarios**:

1. **Given** a new real service, **When** it has not been contacted, **Then** it is shown as "not checked".
2. **Given** a working Pi-hole, AdGuard Home, OpenWrt or Ollama, **When** the owner tests the connection, **Then** the result is "connected".
3. **Given** a simulated service, **When** it is synced, **Then** no real device, counter or risk score changes.
4. **Given** a sample event sent from the interface, **When** it is stored, **Then** it is labelled as simulated.
5. **Given** the overview, **When** it is opened, **Then** it shows no traffic volume and no country that OpenShield would have to guess.
6. **Given** an offline service at `192.168.1.10`, **When** the device `192.168.1.1` is shown, **Then** its status does not depend on that service.
7. **Given** an incident for `203.0.113.10`, **When** an alert from `203.0.113.1` is opened, **Then** it does not lead to that incident.
8. **Given** the AI sensitivity settings, **When** they are opened, **Then** every setting shown changes what OpenShield detects.

---

### User Story 6 - The server stays responsive and its data stays bounded (Priority: P2)

A noisy sensor does not freeze the dashboard, and the disk does not fill over months.

**Why this priority**: 500 events block the server for about 1.5 seconds today, and several lists have no limit.

**Independent Test**: Send 500 events in one batch while another request runs. Run the cleanup on a database with old data.

**Acceptance Scenarios**:

1. **Given** an open dashboard, **When** a batch of 500 events arrives, **Then** it is processed in under 250 ms on the test machine, with one screen update.
2. **Given** 100 simultaneous wrong logins, **When** another user makes a request, **Then** it is answered in under 500 ms.
3. **Given** data older than the retention limits, **When** the daily cleanup runs, **Then** it is deleted, and active blocks, recent open incidents and recent records remain.
4. **Given** a scan from thousands of addresses, **When** the limit for open incidents is reached, **Then** the ones with the lowest risk are closed with a visible reason, and none with an unfinished block is closed.

---

### User Story 7 - Installs are repeatable and the code is easier to maintain (Priority: P3)

The owner gets the tested package versions in Docker, and can use local AI on a small server.

**Why this priority**: These problems cause inconvenience and future risk, not immediate harm.

**Independent Test**: Build the images, compare package versions, and run a local AI answer that takes 60 seconds.

**Acceptance Scenarios**:

1. **Given** the repository, **When** the Docker image is built, **Then** its package versions match the lock file tested by CI.
2. **Given** a local AI that answers in 60 seconds, **When** an incident is analysed, **Then** the answer is shown.
3. **Given** `PLAN.md`, **When** someone reads it, **Then** it lists only open work.
4. **Given** the finished Docker image, **When** its packages are listed, **Then** it contains only those that the running server uses.

---

### User Story 8 - Changing the setup cannot break or lose it (Priority: P1)

An administrator can restore a backup, reset the setup and change sites without a broken start, an accidental loss or hidden services.

**Why this priority**: A damaged backup file can stop OpenShield at every start, and needs a manual database repair. The code for this start check is new in this feature, so it must be fixed before release.

**Independent Test**: Restore backups with one broken entry each, and restart. Cancel each deleting action. Switch the profile with custom sites.

**Acceptance Scenarios**:

1. **Given** a backup with one broken service, device, DNS entry, policy or site, **When** it is restored, **Then** it is refused, the message names the entry, nothing changes, and active blocks stay.
2. **Given** a backup exported by this or an earlier version, **When** it is restored and OpenShield restarts, **Then** it starts normally.
3. **Given** the buttons for demo load, reset, restore and service removal, **When** one is pressed, **Then** a question says what will be lost, and nothing happens if the user cancels.
4. **Given** sites other than the built-in ones, **When** the profile is switched, or the setup is reset, **Then** the active site is one that exists.
5. **Given** a site that still has services or devices, **When** someone removes it, **Then** it is refused, and the message says how many remain.
6. **Given** services of a site that an earlier version removed, **When** OpenShield starts, **Then** that site is listed again, so that they are visible.

### Edge Cases

- A DNS server refuses the logout: the sync result stays valid, and the session expires by itself.
- The Pi-hole password is wrong, or Pi-hole has no password: no session exists, so there is nothing to close.
- A router restarts, or its log rotates completely between syncs: all lines in the new log count as new.
- An alert has no address and no known device: it is grouped by the service that sent it.
- One sensor watches two sites: a device named by the sensor decides the site. Otherwise, the sensor's own site is used.
- Incidents created before the upgrade may already mix addresses. They are kept, but new alerts with an address do not join them.
- The environment administrator has no stored user. Their session ends when the environment password changes or is removed.
- Users behind one reverse proxy share an address, so one person's failed logins can delay others. Existing sessions are not affected.
- A site without a real gateway, while no other site has one either: the block is simulated and labelled as such, as today.
- The incident of a block that waits for approval no longer exists: the approval is refused, because the site is unknown.
- No site has the chosen profile: the profile changes, and the active site stays.
- An event has a date in the far future or an invalid date: it is refused as invalid.
- The owner's service redirects from `http` to `https`: it stops working until the final address is configured.

## Requirements *(mandatory)*

### Functional Requirements

**DNS services**

- **FR-001**: The system MUST end every DNS server session that it opens, including after an error.
- **FR-002**: The system MUST classify a DNS query as blocked only if the DNS server reports that it was blocked. Each sync MUST update the label and counts of the domains it reads. Labels set by a person, and labels of active temporary blocks, MUST stay. Wrong labels stored by earlier versions MUST be removed.
- **FR-003**: Device DNS counters MUST show the sum of the latest reading from each DNS service, and MUST be able to go down. Readings older than 24 hours MUST NOT count. Labels MUST describe them as recent queries, not as a 24-hour total.
- **FR-004**: A device's risk MUST be based on its current DNS readings and its incidents that are not closed. It MUST go down when they do.

**Access and secrets**

- **FR-005**: Every action that changes shared data MUST check the user's role. This includes profile, active site and sample events. A refused settings change MUST NOT be applied in part.
- **FR-006**: The system MUST NOT offer an action that marks a service as connected without contacting it.
- **FR-007**: Deleting a user, or changing their role or password, MUST end their existing sessions, including open live views.
- **FR-008**: Requests to services and alert destinations MUST NOT follow redirects. The error MUST ask for the final address.
- **FR-009**: Text prepared for cloud AI MUST have private addresses, hardware addresses, known device and service names, and secrets removed at every nesting level.
- **FR-010**: The system MUST limit failed logins to 10 per client address in 5 minutes. Checking passwords MUST NOT stop other requests.

**Incidents**

- **FR-011**: An incident MUST belong to the site of the known device named in the alert, or otherwise to the site of the service that sent it. The site on screen MUST NOT matter.
- **FR-012**: Alerts MUST be grouped only when they have the same site, the same known device or exactly the same source address, and are both real or both simulated.
- **FR-013**: The source address in a router log MUST be the one written by the logging service, not one that a remote user can insert.
- **FR-014**: An incident's severity MUST rise when a more severe alert joins it.

- **FR-031**: A block of an address MUST contact only real gateways of the incident's site. If that site has none but another site does, the block MUST be refused with a reason, and nothing MUST be recorded as blocked or contained.

**Alerts and events**

- **FR-015**: Reading the same source data again MUST NOT create another event, attempt, risk increase or message. This MUST hold after a restart.
- **FR-016**: A message about an incident MUST be sent only after the incident is saved, and only when it is created, when its severity rises, or when its risk first reaches the critical level.
- **FR-017**: A message about an offline service MUST be sent only when the service becomes unavailable.
- **FR-018**: The system MUST check all event fields before storing anything. In a batch, each event MUST get its own result, and one invalid event MUST NOT stop the others. Events held during the simulated outage MUST be processed like any other when it ends.
- **FR-019**: Events read from the companion node MUST be accepted with the node as their source. The original source ID MUST be kept as information.

**Honest state**

- **FR-020**: A real service MUST be shown as "not checked" until the first contact, and again after its address changes or a backup is restored.
- **FR-021**: The connection test MUST use the same request as a normal sync of that service type.
- **FR-022**: Simulated syncs and sample events MUST be labelled as simulated and MUST NOT change real devices. Simulated DNS entries already stored by earlier versions MUST be removed.

- **FR-032**: The overview MUST NOT show traffic volumes or countries that no source reported. The traffic part of the telemetry card and the attack map MUST be removed. The rest of the card MUST say that it uses only the latest stored events.
- **FR-033**: A device's status MUST depend on a service only if both have exactly the same address or host name. An alert MUST lead only to an incident that contains it, or that has the same site and the same device or exactly the same source address.
- **FR-034**: Settings that change nothing MUST be removed. This applies to the DNS burst limit and the latency spike limit.

**Load and storage**

- **FR-023**: A batch of events MUST be saved and shown once, as one unit.
- **FR-024**: Stored events, audit records, incidents, incident timelines and finished blocks MUST have the limits in [data-model.md](./data-model.md#retention). The companion node's events MUST also have a limit.
- **FR-025**: Cleanup MUST NOT delete unfinished blocks or incidents that are not closed. Open incidents MUST also have a limit. The system MUST close those over the limit with a recorded reason before they can be deleted, and MUST NOT close one that has an unfinished block.

**Setup changes**

- **FR-035**: A backup MUST be checked completely before anything changes, including active blocks. One invalid entry MUST refuse the whole file, with a message that names the entry. Backups exported by earlier versions MUST stay valid.
- **FR-036**: Demo load, reset, restore and service removal MUST ask for confirmation first, and say what will be lost.
- **FR-037**: The active site MUST always be in the site list. A site that still has services or devices MUST NOT be removed. Sites that are missing from the list but still used MUST be listed again.

**Delivery and maintenance**

- **FR-026**: Docker builds MUST install exactly the package versions in the tested lock file. The repository MUST have one lock file. The finished image MUST contain only the packages that the running server uses.
- **FR-027**: A local AI answer MUST be allowed at least 120 seconds.
- **FR-028**: Rules changed by this feature MUST exist in one place in the main server. Unused direct packages MUST be removed.
- **FR-029**: `README.md` and `PLAN.md` MUST match the new behaviour. New interface text MUST exist in English and Brazilian Portuguese.
- **FR-030**: Every finding MUST have an automated check that fails without its fix. Documentation-only finding 18 is checked by review.

### Key Entities

- **DNS reading**: the latest query and block counts of one device from one DNS service.
- **Sync position**: what OpenShield last read from a source that repeats old data.
- **Event**: one checked alert or observation, with a source and a stable ID.
- **Incident**: related alerts for one device or source address at one site.
- **Session**: a login tied to the current version of a user account.
- **Service status**: not checked, connected, stale or unavailable.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: After 50 syncs in a row, the owner can still log in to a Pi-hole with default limits.
- **SC-002**: 100% of allowed AdGuard Home queries in the test data are shown as not blocked.
- **SC-003**: In two-site tests, every block contacts only gateways of the site that reported the attack.
- **SC-004**: Ten syncs of unchanged data create one event and at most one message for each problem.
- **SC-005**: A deleted user's next request is refused, and their open live view closes within 15 seconds.
- **SC-006**: No secret reaches a second server in any redirect test.
- **SC-007**: A batch of 500 events takes under 250 ms, and other requests are answered in under 500 ms during 100 wrong logins, on the machine used for the audit.
- **SC-008**: All existing checks pass, and findings 1-17 and 19-28 each have at least one new check.
- **SC-009**: 100% of the broken backups in the tests are refused without any change, and OpenShield starts after each attempt.
- **SC-010**: Every number on the overview comes from stored data. None is estimated from another number.

## Assumptions

- The report's findings are all in scope, because the owner asked for a plan "using the report".
- The supported size is unchanged: one server process, a few users, about 20 services and 100 devices.
- The active site stays shared by all users. Auditors therefore cannot switch it. A site selection per user is a separate feature.
- The owner decided on 2026-12-03 to remove the attack map and the traffic chart. None of the built-in sources reports countries or traffic volumes, so both would stay empty with real data only.
- Retention limits are fixed values, not settings. They can become settings if someone needs that.
- Sessions from before the upgrade need one new login.
- Open tasks T052, T054 and T055 of feature 001 stay there. Finding 18 completes T053.

## Out of Scope

- The smaller findings that the reports left out, including the old public branch `fix/vite-base`, which still contains the removed database file. The owner can delete that branch.
- Merging the five copies of the site filter in the overview code. They agree today, and this feature does not change them. Removing the map deletes one copy.
- A country database or traffic measurement. Each would be a new feature.
- Choosing DNS servers by site. A domain block still goes to every real DNS server.
- More than 25 node events between two syncs. The node returns only the newest 25, as today.
- Detecting the home network's public address in text prepared for cloud AI.
- A separate limit for logins behind a reverse proxy.
- Rewriting git history.
