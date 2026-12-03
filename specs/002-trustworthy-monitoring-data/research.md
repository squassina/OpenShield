# Research: Trustworthy Monitoring Data

Facts marked **measured** were reproduced on 2026-12-03 with temporary databases, fake services or disposable containers. The others come from reading the code.

## 1. Pi-hole sessions

**Decision**: Run every Pi-hole operation through one function that logs in, does the work, and logs out in a `finally`. A failed logout does not change the result. Use it for sync, manual rules and temporary blocks. If login is refused, report that error. Do not send the password as a session ID, except when the login route does not exist (`404`).

**Rationale**: **Measured** on a real Pi-hole: default limits are 16 sessions of 30 minutes. Sync 17 failed, and the owner's login got `429 api_seats_exceeded`. The current fallback hides this as `401`.

**Alternatives considered**:
- Keep one session and reuse it: needs storage, expiry and locking, to save one request per sync.
- Ask the owner to raise the limit: moves our leak to the user.

## 2. AdGuard Home reasons

**Decision**: A query is blocked if its reason starts with `Filtered`.

**Rationale**: **Measured**: the code searches for `filtered`, and the normal reason `NotFilteredNotFound` contains it. AdGuard Home's other allowed reasons, such as `NotFilteredWhiteList`, also start with `NotFiltered`. Rewritten queries are answered, so they are not blocks.

**Alternatives considered**: A list of every reason. Rejected because a new `Filtered...` reason would be missed.

## 3. DNS readings and risk

**Decision**: Store the latest reading per device and DNS service, with its time. A sync replaces that service's readings, including for devices that are no longer in the result. Counters are the sum of readings under 24 hours old. Removing a service removes its readings. Events sent by other devices add to a reading that restarts after 24 hours.

Risk is the highest of the base value, the DNS risk and the risk of incidents for that device that are not closed. Status changes from `attention` to `nominal` only when the risk falls from 50 or more to below 50. A status set by a person at low risk stays.

Change the labels from "24h" to "recent".

Use the same readings for each domain, so that its label and counts can also go down. Mark labels set by a person. Remove automatic entries of earlier versions at the first start, because their source service is unknown. The audit log shows which labels a person set.

**Rationale**: The adapters read the last 100-500 queries, not 24 hours, so the old label was wrong even before the counters got stuck.

**Measured**: a domain that AdGuard Home first blocked and then allowed stayed `blocked` after the next sync. Fixing only the AdGuard reason therefore does not correct existing installations. Readings per service also stop two DNS servers with different results from changing the label on every sync.

**Alternatives considered**:
- Ask each server for 24-hour totals: more requests, different limits per server, and AdGuard Home has no blocked count per client.
- Keep the maximum and reset it daily: still wrong for most of the day.

## 4. Redirects

**Decision**: Use `redirect: 'manual'` in the shared download helper and for webhook and Telegram messages. Treat any `3xx` with a `Location` as an error. Show only the protocol, host and port of the new address, because the rest can contain a token.

**Rationale**: **Measured**: after a `307`, the second server received the `X-Api-Key` header and the password in the body. Node removes only `Authorization`.

**Alternatives considered**: Follow redirects to the same protocol, host and port. Rejected because it needs a loop and a limit for a case no supported service needs.

## 5. Ending sessions

**Decision**: Add an account version to the signed cookie. For a stored user it is the date of their last change. For the environment administrator it is a keyed hash of the current password. On each request, load the account, compare the version, and use the current role. An administrator who changes their own account gets a new cookie in the reply.

The live view checks the session before each update and on its 15-second signal, and closes when it is no longer valid. When the live view fails, the dashboard requests the state again, which shows the login screen on `401`.

**Rationale**: **Measured**: a deleted administrator created a new administrator. The version also covers a user who is deleted and created again with the same name. One local database read per request is cheap.

**Alternatives considered**:
- Check only that the user exists: misses password changes and re-created users.
- A table of sessions: adds storage and cleanup for a few users.

## 6. Role checks

**Decision**: Require operator for profile, active site and sample events. Check every part of a settings change before applying any. Refuse an unknown site. Remove the handshake route, button, API call and texts. The two gateway metrics now count successful real gateway syncs.

The check for sample events is in its route, because real senders use a token and have no role.

**Rationale**: **Measured**: an auditor created a critical incident and changed the profile. The handshake only writes "connected", and "Sync now" beside it makes a real check.

**Alternatives considered**: A site selection per user, so that auditors can switch. Useful, but it changes every screen.

## 7. Login limit

**Decision**: Keep a map in memory from client address to failed logins, with 10 allowed in 5 minutes. Count the attempt before checking the password, and clear it on success. Remove expired entries on use. Write one audit record when an address reaches the limit. Use the connection address, not `X-Forwarded-For`. Use asynchronous `scrypt`. A failed login is written to the audit table, without a workspace save or screen update.

**Rationale**: **Measured**: one check blocks the process for 65 ms, and 100 wrong logins delayed another request by 3.6 seconds. Counting first stops parallel guesses from passing the limit. Any client can write `X-Forwarded-For`.

**Alternatives considered**:
- Limit by user name: anyone could lock out the administrator.
- A rate limit package: a new dependency for about 25 lines.

## 8. Text for cloud AI

**Decision**: Clean values and keys recursively, and drop anything deeper than 6 levels. At each level:

- drop keys that name a secret or hardware address, as today;
- replace private, link-local and shared IPv4 and IPv6 addresses, and every address in the device list;
- replace hardware addresses;
- replace known device, service and site names as whole words;
- remove user names, passwords and query strings from URLs;
- replace `name=value` secrets, as today.

Send the service type instead of its ID, because the owner chooses the ID. The preview stays identical to the text sent.

**Rationale**: **Measured**: `http://192.168.1.10/?token=abc` inside a list was left unchanged. Names of other devices are also internal identifiers under constitution principle IV.

**Alternatives considered**: Send only a fixed list of fields. Safer, but it loses evidence from sensors with other field names. Use it if cleaning proves hard to keep correct.

## 9. Grouping and sites

**Decision**:
- Site: if the alert names a known device ID, use that device's site. Otherwise use the sending service's site, and look up the source address only among devices of that site.
- Device ID for an unknown source: `src-<address>`. Without an address: `unknown-<service ID>`.
- Join an open incident only with the same site, the same real or simulated origin, and the same device ID. The address is part of that ID, so no text search is needed.
- An incident's severity becomes the highest of its alerts.

**Rationale**: **Measured**: five addresses became one incident. `203.0.113.1` joined the incident of `203.0.113.10`. An office attack contacted the home gateway.

**Alternatives considered**: Split old mixed incidents automatically. Rejected because old events may be gone, and a wrong split is worse than a visible old one.

## 10. Source address in logs

**Decision**: Take the last `from <address>` in the line, in both parsers. Do the same for `client=` in ubus lines.

**Rationale**: **Measured**: `invalid user from 198.51.100.1 from 203.0.113.7` blamed the first address. The logging service writes the real address after the user name.

**Alternatives considered**: One exact pattern per program and version. Rejected because formats differ between versions, and unknown ones would be lost.

## 11. Counting each alert once

**Decision**: Use the method that fits each source.

| Source | Method |
|---|---|
| Suricata | ID is a hash of the service ID and the whole record |
| Wazuh | ID from the alert's own ID, or a hash of time, rule, agent and description |
| CrowdSec | Decision ID, with the service ID added |
| OpenWrt log | Save the last line read. Only lines after it are new. If it is missing, all lines are new |
| Uptime Kuma | Save the list of offline monitors. Create an event only when it changes |
| Companion node | The node's own event IDs, as today |
| Logs sent to OpenShield | ID is a hash of the service ID, address, login type and lines |

An access attempt is counted only if its event is new. Its severity comes from the total attempts, so a slow attack still becomes critical.

When a known event is received again, update its last-received date. Cleanup uses that date, so an alert that a source still returns is not deleted and counted again.

For OpenWrt, a line is identified by its log number, time and text. The check in the OpenWrt VM must confirm that `log read` returns them, because our tests so far did not read it.

**Rationale**: **Measured**: one alert became 10 messages in 10 syncs, and old log lines became a new event every 15 minutes.

**Alternatives considered**:
- One event per log line: hundreds of events in one attack.
- Ignore data older than the last sync: depends on correct clocks on every device.

## 12. Messages on change

**Decision**: Send an incident message when it is created, when its severity rises, or when its risk first reaches 75. Send an offline message only for services that changed to unavailable in this sync. Manual and regular sync use the same code for this. Remove the extra message in the router log route.

**Rationale**: The incident and service records already survive restarts, so no message history is needed.

**Alternatives considered**: A minimum time between messages. Rejected because it still repeats, and can hide a new problem.

## 13. Event checks and batches

**Decision**: One function checks an untrusted event and returns a clean event or a reason. The rules are in [data-model.md](./data-model.md#event). The routes, the node sync and the sample event route use it.

The store gets one batch function. It opens a database transaction, processes the events, saves the workspace and commits. Then it updates the screen once. It contains no waiting on external calls. Each event batch, log upload and service sync is one batch. `ingestEvent` no longer returns a copy of the workspace.

Block records keep their immediate save and are never inside an open batch.

Messages are collected during the batch and sent only after the commit. If the save fails, they are dropped, and the sync position goes back to its earlier value. Events held during the simulated outage go through the same function when it ends.

Alerts read from a service are repaired instead of refused, because their sender cannot correct them.

**Rationale**: **Measured** with 500 events and one listener: 1,856 ms today, 644 ms with one save, 60 ms without the copy, and 33 ms with one transaction. One transaction also means that a crash cannot keep an event but lose its incident.

**Alternatives considered**:
- Refuse a whole batch with one bad event: the sender repeats it forever and the good events are lost.
- Delay all saves by a timer: breaks the rule that a block is saved before it is applied.

## 14. Status and connection test

**Decision**: Add the status `unchecked`. Use it for a new real service, after an address change, after a restore, and after the simulated outage ends. The connection test switches the service to real mode and runs its normal sync.

Services without their own sync function may answer with text that is not JSON. A successful answer is enough for "connected".

**Rationale**: **Measured**: the test calls a working Pi-hole "unavailable" because its start page is HTML. Ollama's start page is plain text, so the general sync has the same problem.

**Alternatives considered**: A separate test request per service type. Rejected because it would duplicate what sync already does.

## 15. Simulated data

**Decision**: A simulated DNS sync uses one invented client that is not in the device list. Simulated events carry no real device ID. Sample events from the interface go through the simulator route, which always marks them as simulated. DNS entries get an optional origin field, and the screen shows a label. At start, remove stored entries whose ID starts with `dns-mock-`.

**Rationale**: **Measured**: a simulated Pi-hole added 71 queries and risk 47 to a real device. The "live batch" button sends an invented alert marked as real.

**Alternatives considered**: Remove simulated mode. Rejected because the demo uses it.

## 16. Retention

**Decision**: Use the fixed limits in [data-model.md](./data-model.md#retention). Run cleanup at start and once a day from the existing timer. Delete old rows in groups, so one run does not block the server for long. In the companion node, keep the newest 100,000 events after each write.

Limit open incidents too. Each unknown address now gets its own incident, so one scan could otherwise create thousands. Close those over the limit instead of deleting them, so that the reason stays visible.

Keep routine audit records, including refused event sources, for less time than decisions. Otherwise a noisy sensor could push out records of blocks and logins.

**Rationale**: The constitution requires a limit for data that grows with use.

**Alternatives considered**: Settings for each limit. Nobody has asked for them.

## 17. Docker and packages

**Decision**: Copy `package-lock.json` and use `npm ci` in both stages. Delete `bun.lock` and the README mention of bun. Remove `autoprefixer`, `esbuild` and `motion`. Keep only `@google/genai`, `dotenv`, `express` and `nodemailer` in `dependencies`, because the server imports nothing else in production. Move the others to `devDependencies`.

**Rationale**: **Measured** in a scratch copy: without both packages, the type check and build pass, and all tests pass except two that need a git repository. The image builds with `npm ci` on Alpine and contains the locked versions.

**Measured** again with `motion` removed and the packages split: the type check, the build and 372 of 374 tests passed. The same two tests need a git repository. After `npm ci --omit=dev`, `node_modules` had 37 MB, and the server answered `200` for the health check and the page. This was run directly on the host, not in the Docker image.

**Alternatives considered**: Keep both lock files in step. Rejected because CI tests only one.

## 18. Less repeated code

**Decision**: Merge only code that this feature changes anyway: the two download helpers, the three DNS grouping loops, and the sync branches that call a function and store its events. OpenWrt and OPNsense keep their own code, because they also restore blocks.

**Rationale**: Each would otherwise need the same fix two to eight times.

**Alternatives considered**: Split `OpenShieldStore` now. Rejected because it would hide the behaviour changes in a large move.

## 19. Gateways of a site

**Decision**: When a site is given, `selectLiveGatewayAdapters` returns only its real gateways. If there are none but another site has one, `applyBlock` refuses with `409` and the code `NO_GATEWAY_AT_SITE`, before it saves or contacts anything. If no site has a real gateway, the block is simulated as today. An approval whose incident no longer exists is refused, because an unknown site would mean all gateways.

Calls without a site stay as they are. They remove rules and check protected addresses, and need all gateways.

**Rationale**: **Measured**: a block for a home incident was applied on the office router, and the incident became "contained".

**Alternatives considered**: Simulate the block at that site. Rejected because the incident would be shown as contained while a real network is under attack.

## 20. Backup files

**Decision**: Check the whole file in `server/backupInput.ts` before `runMaintenance`, because that step already removes active blocks. Use the rules in [data-model.md](./data-model.md#backup-file). Check only the fields that the code needs to run, so that files of earlier versions stay valid.

**Rationale**: **Measured**: a DNS entry without `domain` was accepted, and the next start failed in `cleanOldDnsEntries`. An empty device was accepted, and then every new alert failed. An empty service failed halfway, with the workspace already changed in memory.

**Alternatives considered**:
- Skip broken entries. Rejected because a restore that silently loses devices looks complete.
- Catch errors at start. Rejected because it hides damage, and the other failures would remain.
- A schema library. Rejected because a few checks like those in `eventInput.ts` are enough.

## 21. Confirmation

**Decision**: Ask with `window.confirm` in `src/App.tsx` before demo load, reset, restore and service removal. Use one small function for the four calls.

The project has no browser test tool. The automated check reads `src/App.tsx` and fails if one of the four API calls is made outside that function. [quickstart.md](./quickstart.md) has the manual check.

**Rationale**: Reset and demo load delete all saved passwords and stored events, and backups contain neither.

**Alternatives considered**: A dialog of our own, or a browser test tool. Rejected because the browser already has an accessible dialog, and one check does not justify a new package.

## 22. Sites that do not exist

**Decision**: One function in `server/openshieldStore.ts` repairs the site list. Run it at start and after a restore, reset, demo load and profile switch:

1. A site ID that a service or device uses, but that is not in the list, is added with its ID as name and the profile `business`.
2. If the active site is not in the list, the first site with the current profile becomes active, or else the first site.

A profile switch chooses the first site with the new profile. Removing a site is refused while services or devices use it.

**Rationale**: **Measured**: with the sites `home` and `office`, a profile switch made `site-office-sp` active, which was not in the list. Removing a site left its gateway with the old ID. Reset and demo load keep the old active site but replace the list.

**Alternatives considered**: Move the services to another site. Rejected because a guess could send blocks to the wrong router.

## 23. Traffic volumes and attack map

**Decision**: Delete both. Keep the chart of drops, blocked DNS queries and latency. Rename the card, and say that it uses only the latest stored events. Move `normalizeIp` to `src/lib/ip.ts`, because alerts, the timeline and device health need it.

**Rationale**: A search of the server and the companion node found no built-in source that sends a country or traffic bytes in its events. Only one demo event has bytes. The chart used fixed sizes, for example 320 bytes per DNS query. **Measured**: the map showed `8.8.8.8` as Canada. The owner chose removal on 2026-12-03.

**Alternatives considered**:
- Show only real data. Rejected by the owner, because both would stay empty.
- A country database. It needs a licence check and regular updates, so it would be a separate feature.

## 24. Exact matches on screen

**Decision**: In `src/lib/deviceHealth.ts`, compare the device's address and name with the host name of the service URL. An invalid URL matches nothing. In `src/lib/anomalyAlerts.ts`, replace the text search with the incident's site and device ID, where the ID is the known device or `src-<address>`.

**Rationale**: **Measured**: with the service at `192.168.1.10` unavailable, the device `192.168.1.1` was shown as offline. An alert from `203.0.113.1` led to a closed incident of `203.0.113.10`.

**Alternatives considered**: None. This is the rule that section 9 uses on the server.

## 25. AI settings without effect

**Decision**: Remove `dnsBurstThresholdPerMin` and `latencySpikeFactor` from the type, the store, the screen and both languages. Ignore them in saved data and requests. Keep the risk limit and the low severity option, which the correlator uses.

**Rationale**: A search found no detection code that reads the two values.

**Alternatives considered**: Build the detection. Rejected because nobody asked for it, and the DNS sync reads only a sample of queries.
