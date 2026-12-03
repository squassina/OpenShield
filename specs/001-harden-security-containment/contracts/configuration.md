# Contract: Deployment Configuration

## Passed to the main container

Compose must pass these existing variables:

- `OPENSHIELD_AUTH_REQUIRED`, `OPENSHIELD_ADMIN_USERNAME`, `OPENSHIELD_ADMIN_PASSWORD`, `OPENSHIELD_SESSION_SECRET`
- `OPENSHIELD_INGEST_TOKEN`
- `OPENSHIELD_OPNSENSE_KEY`, `OPENSHIELD_OPNSENSE_SECRET`, `OPENSHIELD_CROWDSEC_API_KEY`
- `APP_URL`

The OPNsense and CrowdSec credentials must not be passed before the destination check for environment credentials is in place.

Compose must also pass the new variables below. Empty values keep current defaults.

## New variables

| Variable | Default | Meaning |
|---|---|---|
| `OPENSHIELD_PROTECTED_IPS` | Empty | Comma-separated IP addresses that must never be blocked. In Docker, include the host's LAN address. Invalid entries stop startup with a clear error. |
| `OPENSHIELD_OPNSENSE_URL` | Empty | Only destination allowed to receive the OPNsense environment credentials |
| `OPENSHIELD_CROWDSEC_URL` | Empty | Only destination allowed to receive the CrowdSec environment key |
| `OPENSHIELD_NODE_BIND` | `127.0.0.1` | Host address for the companion node port; used by Compose only |

## Environment credentials

| Credential | Required matching URL |
|---|---|
| `OPENSHIELD_OPENWRT_USERNAME`, `OPENSHIELD_OPENWRT_PASSWORD` | `OPENSHIELD_OPENWRT_URL` |
| `OPENSHIELD_PIHOLE_PASSWORD` | `OPENSHIELD_PIHOLE_URL` |
| `OPENSHIELD_ADGUARD_USERNAME`, `OPENSHIELD_ADGUARD_PASSWORD` | `OPENSHIELD_ADGUARD_URL` |
| `OPENSHIELD_OPNSENSE_KEY`, `OPENSHIELD_OPNSENSE_SECRET` | `OPENSHIELD_OPNSENSE_URL` |
| `OPENSHIELD_CROWDSEC_API_KEY` | `OPENSHIELD_CROWDSEC_URL` |
| `OPENSHIELD_INGEST_TOKEN`, when sent to the node | `OPENSHIELD_NODE_URL` |

Protocol, host and port must match. Without a match, the credential is not sent and is not shown as available in the dashboard.

## Companion node

Compose passes the same `OPENSHIELD_INGEST_TOKEN` to both services. To accept LAN senders, the owner sets the token and `OPENSHIELD_NODE_BIND` to a LAN address.
