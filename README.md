# OpenShield

[![CI](https://github.com/squassina/OpenShield/actions/workflows/ci.yml/badge.svg)](https://github.com/squassina/OpenShield/actions/workflows/ci.yml)

**One dashboard for the security tools you already run at home or in a small office, with blocks you can always undo.**

[Live demo](https://squassina.github.io/OpenShield/) (read-only, fictional data) · [How it was built](https://ricardo.squassina.ia.br/en/articles/openshield/) · [Manual em português](docs/MANUAL.md)

![OpenShield overview screen with a demo home network: open incidents, blocked DNS queries and router access attempts](docs/images/overview.png)

## The problem

A camera starts talking to an unusual address. The intrusion detector sees it, a threat feed knows the address, and the router could block it. Those are three tools with three screens, and nobody is watching them.

OpenShield collects their events, groups related ones into incidents, and can apply a temporary block on the router or the DNS server.

## What makes it safe to use

- **It observes by default.** At level L0, every action is only simulated. You raise the limit yourself, up to L3, where an administrator approves each action.
- **Every block ends.** It has a time limit and a rollback. It counts as removed only after the router or DNS server confirms it.
- **You can stop everything.** The emergency stop returns to L0 and starts removing active blocks.
- **AI explains, it does not act.** The model runs on your network through Ollama, and no code turns its answer into a firewall rule. Gemini is optional and off.
- **Your network does not depend on it.** Traffic does not pass through OpenShield, so the network keeps working if it stops.

![Policies screen with the four autonomy levels and a simulated block](docs/images/policies.png)

## Try it

You need Docker with Compose.

```bash
git clone https://github.com/squassina/OpenShield.git
cd OpenShield
docker compose up -d --build
```

Open <http://localhost:3000>. To explore without connecting anything, go to **Settings** and load the demo scenario. Before connecting real equipment, read [SECURITY.md](SECURITY.md).

## What it connects to

| Group | Tools | What OpenShield can do |
| --- | --- | --- |
| DNS | Pi-hole v6, AdGuard Home, Technitium | Read activity, block and unblock domains |
| Router and firewall | OpenWrt, OPNsense | Read status, block and unblock addresses |
| Detection | Suricata, Zeek, Wazuh, CrowdSec | Receive alerts |
| Home and monitoring | Home Assistant, Uptime Kuma, Netdata | Read status |
| Other | WireGuard, Nginx Proxy Manager, Ollama, any JSON endpoint | Read status, or run the local AI model |

## How it is built

```mermaid
flowchart LR
  T[Network tools] -->|events| A[Adapters]
  A --> C[Correlator with fixed rules]
  C --> I[Incidents]
  I -.explained by.-> M[Local AI model]
  I --> P{Person starts an action}
  P --> G[Policy gate L0 to L3]
  G -->|temporary rule| T
```

React and Vite on the front, Node.js 22 with Express and SQLite behind it, and a small Python service (FastAPI) that receives events from the local network.

## Limits

- **Not tested on real hardware.** Blocks were checked on OpenWrt 25.12.6 in a virtual machine, and on AdGuard Home and Pi-hole in containers. OPNsense, physical routers and the actual dropping of traffic were not verified.
- **For a trusted local network only.** Do not expose it to the internet. Login is optional until you create an administrator.
- **It does not replace** a firewall, an intrusion detector or a SIEM.
- **Partly in Portuguese.** The interface has English and Portuguese, but the manual and the demo data are in Portuguese.

## Develop

```bash
npm ci
npm run dev             # http://localhost:3000
npm run check           # types, tests and build
npm run check:openwrt   # blocks and rollback on a real OpenWrt in a virtual machine
```

CI also runs the Python tests. See the [roadmap](PLAN.md) and the [design notes](specs/).

## License

Copyright (C) 2026 Ricardo Squassina Lee. OpenShield is under the [GNU AGPL v3](LICENSE): if you change it and offer it to others over a network, you must share your source code too.
