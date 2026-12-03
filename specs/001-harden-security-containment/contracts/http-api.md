# Contract: HTTP API Changes

Routes not listed keep their current request and response formats.

## Main server: all changing `/api` requests

| `Origin` header | Result |
|---|---|
| Missing | Continue |
| Same host as `Host`, or the `APP_URL` origin | Continue |
| Other, invalid or `null` | `403 {"error":"...","code":"CROSS_ORIGIN"}`; no state change |

Login and ingestion checks ignore letter case in paths, because the router does too. For example, `/api/v1/auth/USERS` needs a session.

## Main server: `POST /api/v1/auth/setup`

Returns `400` without a cookie when a database user or environment administrator exists.

## Main server: ingestion

Applies to `POST /api/v1/ingest/events` and `POST /api/v1/ingest/router-logs`.

The token is accepted as `X-OpenShield-Ingest-Token` or `Authorization: Bearer`.

| Login required | Token configured | Access |
|---|---|---|
| No | No | Open, as today |
| No | Yes | Valid token, or operator/admin session |
| Yes | No | Operator/admin session only |
| Yes | Yes | Valid token, or operator/admin session |

Refusal is `401`. Success replies:

```json
{"count": 1, "statuses": [{"eventId": "ev-1", "status": "accepted", "correlatedIncidentId": null}]}
```

```json
{"acceptedEntries": 1, "eventsIngested": 1}
```

Neither reply contains `state`.

## Main server: blocks

Applies to proposing, approving, and router-attempt blocking.

| Situation | Result |
|---|---|
| Protected address, or protection cannot be determined | `409`, code `PROTECTED_ADDRESS`; no gateway call |
| Address or domain already has an outstanding block | `409`, code `BLOCK_OUTSTANDING`; no external call |
| No live gateway or DNS server confirms the apply | Existing error status; the incident is not contained. The block is visible as `removal_pending`, or final if no rule can exist |
| Some confirm and others fail | Success; `gatewayResults` names each failure |

An L3 approval refused with `PROTECTED_ADDRESS` or `BLOCK_OUTSTANDING` leaves the request in `awaiting_approval`. If the apply was attempted and failed, the request is used up and a new one is needed.

`POST /api/v1/actions/:id/rollback` returns `200` with the workspace. The block is either final or `removal_pending`. Calling it again while pending requests an immediate retry.

`POST /api/v1/kill-switch` activates immediately and does not fail because a gateway or DNS server is offline.

### New: `POST /api/v1/actions/:id/close`

Request:

```json
{"confirmManualCleanup": true}
```

| Situation | Result |
|---|---|
| Administrator, block is `removal_pending`, confirmation is `true` | `200` with workspace; audit entry written |
| Not an administrator | `403` |
| Confirmation missing or false | `400` |
| Unknown block | `404` |
| Block not `removal_pending` | `409` |

With login off, the existing role rules apply.

## Main server: manual DNS list changes

Applies to `POST /api/v1/dns` and `POST /api/v1/dns/:id/list-status`.

| Situation | Result |
|---|---|
| Domain has an outstanding block | `409`, code `BLOCK_OUTSTANDING`; no DNS call |
| `listStatus` is `blocked` while the kill switch is active | `403`; no DNS call |

## Main server: maintenance

Reset, demo load, restore, and gateway or DNS server removal, switch to mock, credential clearing and destination change return `409` with code `BLOCK_OUTSTANDING` and `blockIds` when removal cannot be confirmed. Requested changes are not applied. Blocks may have moved to `removal_pending`.

## Companion node

All `/api/v1` routes require the same token headers.

| Situation | Result |
|---|---|
| Valid token | Existing response |
| Missing or wrong token | `401` |
| No token configured on the node | `503` with setup guidance |
| `/`, `/health`, `/api/health`, `/favicon.ico` | Open; health no longer returns the database path |
