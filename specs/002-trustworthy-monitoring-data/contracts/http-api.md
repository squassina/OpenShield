# Contract: HTTP API Changes

Routes not listed keep their current request and response formats.

## Sessions

| Situation | Result |
|---|---|
| The user was deleted, or their role or password changed | `401`, code `AUTH_REQUIRED`, when login is required |
| An administrator saves their own account | `201` as today, with a new session cookie |
| `GET /api/v1/stream` with a session that is no longer valid | The connection closes within 15 seconds. A new connection gets `401` |

## `POST /api/v1/auth/login`

| Situation | Result |
|---|---|
| Wrong user or password | `401`, as today |
| 10 failures from the same address in 5 minutes | `429 {"error":"...","code":"LOGIN_LIMIT"}` with `Retry-After` in seconds. The password is not checked |

A successful login clears the failures of that address.

## Roles

| Route | Required role |
|---|---|
| `PATCH /api/v1/context` with `profile` or `activeSiteId` | Operator |
| `POST /api/v1/simulator/ingest-event` | Operator |

`PATCH /api/v1/context` applies all parts or none. A refused part gives `403`, as today. An unknown `activeSiteId` also gives `403`, because this route uses it for every error.

## Removed

`POST /api/v1/integrations/:id/handshake` returns `404`. Use `POST /api/v1/integrations/:id/sync`.

## `POST /api/v1/ingest/events`

Access rules are unchanged. Each event gets its own result:

```json
{
  "count": 2,
  "statuses": [
    {"eventId": "ev-1", "status": "accepted", "correlatedIncidentId": "inc-1"},
    {"eventId": "ev-2", "status": "rejected", "correlatedIncidentId": null, "error": "summary: ..."}
  ]
}
```

`status` is `accepted`, `duplicate`, `buffered` or the new `rejected`. The order matches the request. `eventId` is `null` if a rejected event had no valid ID.

| Batch result | HTTP status |
|---|---|
| At least one accepted | `201` |
| None accepted, at least one duplicate or buffered | `202` |
| All rejected, all because of an unknown source | `403` |
| All rejected, other reasons | `400` |
| Empty batch | `202`, as today |

A rejected event is not stored, so it can be sent again with the same ID. Senders must check each result. A `201` no longer means that every event was accepted.

## `POST /api/v1/ingest/router-logs`

The format is unchanged. Sending the same log text again adds nothing: both counts are `0`. An entry with an invalid address, service or date is skipped.

## `POST /api/v1/simulator/ingest-event`

The event is always stored with `dataSource: "mock"`. Invalid fields give `400`. An unknown source gives `403`, as today. The reply still contains `state`, because the dashboard uses it.

## Services

- `status` can be `unchecked` in every workspace reply.
- `PATCH /api/v1/integrations/:id/mode` with `live` runs a normal sync. `diagnostic` contains its result or error. The HTTP status is `200` in both cases, as today.
- A service that redirects gives an error with the protocol, host and port of the new address. Nothing is sent there.

## Blocks

These routes can also return `409 {"error":"...","code":"NO_GATEWAY_AT_SITE"}`: proposing an action, approving one, and blocking an access attempt. It means that the incident's site has no real gateway, but another site has one. No gateway is contacted and nothing is saved as blocked. A request that waits for approval stays in `awaiting_approval`.

## Setup

| Route | Change |
|---|---|
| Backup restore | `400` if any entry breaks a rule in [data-model.md](../data-model.md#backup-file). Nothing changes, and active blocks stay |
| `DELETE /api/v1/sites/:id` | `400` while services or devices use the site |
| `PATCH /api/v1/context` with `profile` | `activeSiteId` in the reply is always a listed site |
| `PATCH /api/v1/context` with `aiSensitivity` | `dnsBurstThresholdPerMin` and `latencySpikeFactor` are ignored and no longer returned |

## Companion node

Routes and replies are unchanged. Only the newest 100,000 events are kept.
