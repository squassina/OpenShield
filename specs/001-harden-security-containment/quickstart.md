# Quickstart: Validate the Hardening

Use test services only. Do not run the block scenarios against a production router.

## Prerequisites

- Node.js 22 or newer and Python 3.12
- Docker Compose for the container checks

## Automated checks

```bash
npm ci
npm run lint
npm test
npm run build
python3 -m pip install -r node-fastapi/requirements.txt httpx
python3 -m unittest discover -s node-fastapi/tests -v
```

Expected: every command succeeds. The new suites cover all 12 findings, as mapped in [plan.md](./plan.md#delivery-order).

## Start a protected deployment

Use a separate checkout and Compose project so existing data is untouched. Stop any running OpenShield containers first, because container names and ports are fixed. In the checkout's `.env`, set:

```text
OPENSHIELD_AUTH_REQUIRED=true
OPENSHIELD_ADMIN_PASSWORD=<test password>
OPENSHIELD_INGEST_TOKEN=<test token>
OPENSHIELD_PROTECTED_IPS=<LAN address of the Docker host>
```

```bash
docker compose -p openshield-check up -d --build
```

## Access checks

```bash
B=http://localhost:3000
curl -i "$B/api/v1/state"
curl -i -X POST -H 'Content-Type: application/json' -d '{"username":"intruder","password":"intruder123"}' "$B/api/v1/auth/setup"
curl -i -X POST -H 'Content-Type: application/json' -d '{"events":[]}' "$B/api/v1/ingest/events"
curl -i -X POST -H 'Origin: https://evil.example' "$B/api/v1/workspace/reset"
curl -i http://localhost:8000/api/v1/devices
docker compose -p openshield-check port openshield-node 8000
```

Expected, in order: `401`, `400` without a cookie, `401`, `403`, `401`, and an address starting with `127.0.0.1`.

## Block checks

Run the focused suites:

```bash
npx vitest run tests/containmentSafety.test.ts tests/firewallAdapter.test.ts tests/dnsSafety.test.ts tests/credentialSafety.test.ts
```

They must prove these outcomes with fake gateways:

1. An offline gateway leaves the block in `removal_pending`; it finishes after the gateway returns.
2. One of two confirmations is not enough.
3. A restart during apply leads to removal.
4. A protected address causes no gateway call.
5. Reset with an unreachable gateway returns an error and keeps services and credentials.
6. A changed destination receives no old credential.
7. A failed AdGuard read causes no write.
8. A DNS block is not verified when every live server fails.
9. An offline DNS server keeps the block in `removal_pending` until it confirms.
10. A rule the owner had before a temporary DNS block is still there afterwards.
11. A DNS block from an older version never causes a rule to be deleted, and stays visible until it is resolved.

See [data-model.md](./data-model.md) for states and [http-api.md](./contracts/http-api.md) for replies.

## Private file checks

```bash
git ls-files public/assets/aistudio .openshield-data
find dist -path '*aistudio*'
```

Expected: no output from either command after the build.

## Clean up

This deletes only the test project's data:

```bash
docker compose -p openshield-check down -v
```

## Real device check before release

For OpenWrt, `npm run check:openwrt` does this in a disposable VM. `README.md` describes the requirements and steps under "Verificação com OpenWrt real". Check OPNsense and DNS servers by hand:

On a spare OpenWrt or OPNsense device, block a test address, disconnect the gateway until the block expires, then reconnect it. The rule must disappear within 60 seconds. Repeat with a test domain on a spare DNS server. Automated tests cannot prove router-specific command behaviour.
