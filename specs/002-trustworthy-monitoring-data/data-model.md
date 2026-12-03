# Data Model: Trustworthy Monitoring Data

All new fields are optional in the saved workspace. Older data loads without a migration.

## Event

Input from other devices is untrusted. An event is stored only if all rules pass.

| Field | Rule |
|---|---|
| `eventId` | Optional text, 1-200 characters. Created if missing |
| `schemaVersion` | Optional. Must be `openshield.event.v1` |
| `sourceIntegrationId` | Required. Must be a registered service |
| `eventType` | Required. One of the existing types |
| `severity` | Required. `info`, `low`, `medium`, `high` or `critical` |
| `summary` | Required text, 1-2,000 characters after trimming |
| `occurredAt` | Optional valid date, at most 24 hours in the future. Stored as UTC. Current time if missing |
| `deviceId` | Optional text, at most 200 characters |
| `payload` | Optional object, not a list. Empty if missing |
| `dataSource` | `live` for ingestion. Always `mock` for the simulator route |

For events from the companion node, `sourceIntegrationId` becomes the node's registered service ID. The original value is kept in `payload.nodeSourceId`. An invalid node event is skipped and counted in the sync message.

Alerts that OpenShield reads from a service are repaired, not refused: long text is shortened, and an invalid or missing date, or one too far in the future, becomes the current time. Their IDs are made from the original content, before any repair.

The stored row's `occurred_at` column becomes the last-received date. The event's own date stays inside its content. Nothing reads that column today.

## Integration (service)

| Field | Change |
|---|---|
| `status` | New value `unchecked` |
| `syncPosition` | New, optional text. The last OpenWrt log line read, or the list of offline Uptime Kuma monitors. Stored as a hash. Not included in backups |

Status changes:

```text
new real service, address changed, restored, outage simulation ended ──> unchecked
unchecked, connected, stale or unavailable ──successful contact──> connected
unchecked, connected or stale ──failed contact──> unavailable   (one message)
unavailable ──failed contact──> unavailable                     (no message)
simulated service ──> connected, shown with its simulated label
```

`syncPosition` is cleared when the service's address changes. If saving a batch fails, it returns to its value before the batch, so that the same lines are read again.

## Device

| Field | Change |
|---|---|
| `dnsReadings` | New, optional. Per DNS service ID: `queries`, `blocked`, `since` and `updatedAt` |
| `dnsQueries24h`, `blockedQueries24h` | Names kept for compatibility. Now the sum of readings updated in the last 24 hours |
| `riskScore` | Highest of: the base value 10, the DNS risk, and the risk of the device's incidents that are `open` or `investigating` |
| `status` | `nominal` becomes `attention` at risk 50. It returns to `nominal` only when risk falls from 50 or more to below 50. `isolated` is never changed automatically |

- The DNS risk keeps today's formula: `min(92, 12 + min(35, blocked × 2) + suspicious × 15)`, where `suspicious` is the number of the device's DNS entries classified as suspicious. It is 0 if both numbers are 0.
- A DNS sync replaces all readings of that service.
- An event sent by another device adds to the reading of its service. If `since` is older than 24 hours, the reading starts again.
- Counters and risk are calculated again after a sync, an event, an incident status change, and the removal of a service.
- Devices without `dnsReadings` keep their saved values until their first new reading. Demo devices therefore keep their example values.

## DNS entry

| Field | Change |
|---|---|
| `dataSource` | New, optional: `live` or `mock`. Missing means `live` |
| `readings` | New, optional. Same content as `Device.dnsReadings`, for this domain and client |
| `manualStatus` | New, optional: `blocked` or `allowed`. Set when a person chooses that label, and cleared when they choose `monitored` |
| `manualClassification` | New, optional. True when a person chose the classification and category |
| `queriesCount`, `blockedCount` | Sum of the readings updated in the last 24 hours. An entry without `readings` keeps its values |
| `listStatus` | The first that applies: `manualStatus`; `blocked` while a temporary block of the domain is unfinished; `blocked` if a current reading has blocked queries; otherwise `monitored` |
| `classification`, `category` | Follow the readings: tracker if blocked, otherwise benign. `suspicious`, and values that a person chose, stay |

A sync replaces its service's reading only for the domains and clients in its result, because it reads a sample. Removing a service removes its readings.

At the first start after the upgrade:

1. `manualStatus` is set for entries with the label `allowed`, and for entries whose newest `dns.added` or `dns.list_updated` audit record says `blocked`.
2. Other entries whose ID starts with `dns-live-` and that have no `readings` are removed, unless a temporary block of the domain is unfinished. The next sync creates them again with correct labels.

## Incident

| Field | Change |
|---|---|
| `siteId` | Site of the device named by the alert, or of the sending service |
| `deviceId` | Known device ID, `src-<address>`, or `unknown-<service ID>` |
| `severity` | Highest severity of its alerts |
| `eventIds`, `timeline` | At most the newest 100 each |

Two alerts belong together only if `siteId`, `deviceId` and `dataSource` are equal and the incident is `open` or `investigating`.

## Site

| Rule | Detail |
|---|---|
| Active site | `context.activeSiteId` is always the ID of a listed site |
| Use | Every `siteId` of a service or device is the ID of a listed site. A missing one is added with its ID as name and the profile `business` |
| Removal | Refused while a service or device uses the site, in addition to today's rules |
| Profile switch | The first site with the new profile becomes active. If there is none, the active site stays |

## Backup file

The version stays `openshield.backup.v1`. The whole file is refused if one rule fails. The message names the list, the position and the field.

| Part | Rule |
|---|---|
| `integrations`, `devices` | Required lists |
| `policies`, `dnsInsights`, `context.sites` | Optional lists |
| Every entry | An object with a text `id` that is not empty and is unique in its list |
| Service | Text `name`, `kind`, `domain` and `siteId`. `mode` is `mock` or `live`. `liveEndpointUrl` is text and may be empty |
| Device | Text `hostname`, `ip` and `siteId`. `riskScore` is a finite number |
| DNS entry | Text `domain`, `deviceId` and `deviceHostname`. `queriesCount` and `blockedCount` are finite numbers of 0 or more. `readings` is an object if present |
| Policy | Text `name` and `eventPattern`. `maxAutonomyLevel` is `L0`, `L1`, `L2` or `L3`. `defaultTtlSeconds` is a finite number above 0 |
| Site | Text `name` |

Text may be empty unless the rule says otherwise. The rules under Site are applied after the restore.

## AI sensitivity

`dnsBurstThresholdPerMin` and `latencySpikeFactor` are removed. Saved values are ignored. `preset`, `minRiskScoreAlert` and `flagLowSeverityEvents` stay.

## Session cookie

Signed as today. Content: user name, role, expiry and `version`.

| Account | `version` |
|---|---|
| Stored user | The account's `updated_at` |
| Environment administrator | Keyed hash of the current password |

A session is valid only if the signature and expiry are valid, the account exists, and the version is equal. The role comes from the account, not the cookie. A cookie without a version is invalid.

## Login attempts

In memory only: client address, number of failures, and end of the period. The period is 5 minutes and the limit is 10. A restart clears them.

## Retention

| Data | Limit |
|---|---|
| Stored events | 30 days since last received, and at most 200,000 |
| Routine audit records: refused event sources (`authorization.denied` with role `untrusted-source`), `event.ingested`, `integration.synced`, `router_access.detected`, `notification.dispatched` | 30 days, and at most 200,000 |
| Other audit records | 365 days |
| Open incidents: `open`, `investigating` | Closed after 90 days without a new alert, and at most 1,000 open |
| Closed incidents: `contained`, `resolved`, `false_positive` | 90 days since their last alert, and at most 500 |
| Incident timeline and event IDs | Newest 100 each |
| Finished blocks and proposals | Newest 500 |
| Companion node events | Newest 100,000 |

Open incidents over a limit become `resolved`. Their timeline and an audit record say that OpenShield closed them automatically, and why. The count limit is checked when an incident is created, and closes the lowest risk first, then the oldest. The age limit is checked by the daily cleanup. An incident with an unfinished block is never closed this way.

Never deleted by cleanup:

- blocks in `awaiting_approval`, `applying`, `active`, `verified` or `removal_pending`;
- incidents that are `open` or `investigating`;
- an incident that one of those blocks refers to.
