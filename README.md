# OpenShield

[English](README.md) · [Português (Brasil)](README.pt-BR.md)

[![CI](https://github.com/squassina/OpenShield/actions/workflows/ci.yml/badge.svg)](https://github.com/squassina/OpenShield/actions/workflows/ci.yml)

**See what is happening on your home network. Investigate security events and apply reversible protections from one self-hosted dashboard.**

OpenShield brings signals from the network tools you already use into a shared view. It correlates related events into incidents and lets an administrator apply temporary blocks to supported DNS services and gateways—with explicit autonomy levels, expiration and rollback.

[**Open the live demo**](https://ricardo.squassina.ia.br/OpenShield/) · [Product overview](https://ricardo.squassina.ia.br/en/articles/openshield/) · [Installation and operations manual](docs/MANUAL.md)

> The live demo uses fictional data and is read-only. It does not connect to your network.

![OpenShield overview showing a sample home network, incidents and security activity](docs/images/overview.png)

## Why OpenShield

Home and small-office networks often rely on several separate tools: DNS filtering, router/firewall controls, intrusion detection and device monitoring. Each tool has its own interface and events are difficult to connect.

OpenShield provides a common operational view:

- **One view of network activity:** collect status and security signals from supported services.
- **Related events grouped into incidents:** correlate signals using deterministic rules.
- **Human-controlled response:** choose an autonomy level before an action can be applied.
- **Reversible protections:** temporary blocks have an expiry and rollback; removal is considered complete only after the target service confirms it.
- **Local-first AI assistance:** a local model can help explain and triage incidents, but its output does not directly create firewall rules.

## What it can connect to

| Area | Supported integrations |
| --- | --- |
| DNS filtering | Pi-hole v6, AdGuard Home, Technitium |
| Routers and firewalls | OpenWrt, OPNsense, MikroTik (RouterOS v7) |
| Detection and threat intelligence | Suricata, Zeek, Wazuh, CrowdSec |
| Home and infrastructure monitoring | Home Assistant, Uptime Kuma, Netdata |
| Other services | WireGuard, Nginx Proxy Manager, Ollama and compatible JSON endpoints |

Integration capabilities vary by service. See the [operations manual](docs/MANUAL.md) for configuration details.

## Safety by design

- **L0 — Observe/simulate:** actions are simulated.
- **Higher levels — Controlled action:** autonomy can be raised up to L3, where an administrator approves each action.
- **Time-limited blocks:** protections have an expiry and rollback.
- **Emergency stop:** returns the system to L0 and initiates removal of active blocks.
- **Out-of-path design:** network traffic does not pass through OpenShield; it is not a network gateway or firewall replacement.

![OpenShield policy screen showing autonomy levels and a simulated action](docs/images/policies.png)

## Project status and limitations

OpenShield is under active development. Automated TypeScript and Python tests run in CI.

**Hardware validation is incomplete.** Blocks have been checked against OpenWrt 25.12.6, OPNsense 26.1.6 and 26.7, and MikroTik RouterOS 7.25.3 in virtual machines, and against AdGuard Home and Pi-hole running in containers. Dropping of real IPv4 traffic has been checked in virtual machines only: on MikroTik for traffic forwarded between networks, and on OPNsense for connections to the firewall itself. Physical routers have not yet been validated.

Other important limitations:

- Run it only on a trusted local network. **Do not expose the dashboard or companion service directly to the internet.**
- Create an administrator before allowing other users onto the network; access is not protected by an administrator account until one is configured.
- OpenShield complements—not replaces—a firewall, IDS/IPS or SIEM.
- The interface supports English and Brazilian Portuguese. The operational manual and demo data are currently in Portuguese.

Check the [roadmap](PLAN.md) for current work and known gaps. Report security issues through [GitHub private vulnerability reporting](https://github.com/squassina/OpenShield/security/advisories/new), not public issues.

## Explore and contribute

- [Installation and operations manual](docs/MANUAL.md) — prerequisites, Docker Compose setup, credentials, integrations and operation.
- [Developer guide](docs/DEVELOPMENT.md) — architecture, local development and test commands.
- [Roadmap](PLAN.md)
- [Security policy](SECURITY.md)

Contributions should preserve the safety and persistence invariants described in [AGENTS.md](AGENTS.md). Open an issue to discuss substantial changes before submitting a pull request.

## License

OpenShield is licensed under the [GNU Affero General Public License v3.0](LICENSE). If you modify the software and make it available to users over a network, the AGPL-3.0 requires you to provide the corresponding source code under its terms.
