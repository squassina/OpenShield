# Quickstart: Validate the Monitoring Data

Use test services only.

## Prerequisites

- Node.js 22 or newer and Python 3.12
- Docker for the Pi-hole, AdGuard Home and image checks
- QEMU for the OpenWrt check, as described in `README.md`

## Automated checks

```bash
npm ci
npm run lint
npm test
npm run build
python3 -m pip install -r node-fastapi/requirements.txt httpx
python3 -m unittest discover -s node-fastapi/tests -v
```

Expected: every command succeeds. [plan.md](./plan.md#delivery-order) maps each finding to its suite.

The focused suites must prove these outcomes:

```bash
npx vitest run tests/monitoringData.test.ts tests/sessionSafety.test.ts tests/cloudPrivacy.test.ts tests/setupSafety.test.ts
```

1. Every Pi-hole session is closed, also after an error.
2. An allowed AdGuard Home query is not shown as blocked.
3. A block for an attack at site B contacts only the gateway of site B.
4. Five addresses create five incidents.
5. Ten syncs of unchanged data create one event and one message, also across a restart.
6. One invalid event in a batch does not stop the others.
7. A deleted user is refused, and their live view closes.
8. An auditor cannot change the profile, the active site or events.
9. Cleanup keeps active blocks and open incidents.
10. A block at a site without a real gateway contacts no other site.
11. A backup with one broken entry changes nothing, and OpenShield starts afterwards.
12. The active site always exists.

## Pi-hole session check

```bash
docker run -d --rm --name openshield-check-pihole -p 127.0.0.1:18094:80 \
  -e FTLCONF_webserver_api_password=test pihole/pihole:latest
```

Start OpenShield with a temporary `OPENSHIELD_DB_PATH`. Add a Pi-hole service in real mode with the address `http://127.0.0.1:18094` and the password `test`. Press "Sync now" 20 times, then run:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST -d '{"password":"test"}' http://127.0.0.1:18094/api/auth
docker stop openshield-check-pihole
```

Expected: every sync succeeds, and the command prints `200`. Before the fix, a sync near number 16 fails and it prints `429`.

Result on 2026-12-03 with Pi-hole core v6.6 (image 2026.11.0): 50 of 50 syncs and one manual rule succeeded, and the login returned `200`. The old code failed at sync 16, and the login returned `429`.

## AdGuard Home check

Start a disposable AdGuard Home container, and finish its setup page. Ask it for one allowed and one blocked domain. Then sync it in OpenShield. Expected: only the blocked domain is shown as blocked.

Result on 2026-12-03 with AdGuard Home v1.0.1: `blocked.example` was shown as blocked, and `example.com` as monitored. The old code showed both as blocked.

## Access checks in the dashboard

With login enabled and two browsers:

1. Log in as an administrator in browser A and as another user in browser B.
2. Delete the second user in browser A. Expected: browser B shows the login screen within about 20 seconds.
3. Log in as an auditor. Expected: profile, site and sample event actions are refused.
4. Enter a wrong password 11 times. Expected: the last reply asks you to wait.

## Setup checks in the dashboard

Use a temporary `OPENSHIELD_DB_PATH`.

1. Press demo load, reset, restore and service removal, and cancel each question. Expected: nothing changes.
2. Export a backup, delete the `domain` of one DNS entry in the file, and restore it. Expected: the message names that entry, and nothing changes.
3. Restart OpenShield. Expected: it starts.
4. Open the overview. Expected: no attack map, no traffic volumes, and the card of drops and latency still works in both languages.
5. Open the AI sensitivity settings. Expected: only the risk limit and the low severity option remain, and the presets still work.

## Status check

Add a real service that is switched off. Expected: it is shown as "not checked" until the first sync, then as unavailable, with one message.

## Docker versions

```bash
docker build -t openshield-check .
docker run --rm openshield-check node -p "require('/app/node_modules/express/package.json').version"
node -p "require('./package-lock.json').packages['node_modules/express'].version"
docker run --rm openshield-check npm ls --omit=dev --depth=0
docker rmi openshield-check
```

Expected: both version numbers are equal. The list contains only `@google/genai`, `dotenv`, `express` and `nodemailer`.

## OpenWrt check

```bash
npm run check:openwrt
```

Expected: the existing block checks pass. The new step makes a failed login on the VM, syncs twice, and finds exactly one new attempt.

See [data-model.md](./data-model.md) for rules and limits, and [http-api.md](./contracts/http-api.md) for replies.
