[English](DEVELOPMENT.md) · [Português (Brasil)](DEVELOPMENT.pt-BR.md)

# Developer Guide

This document covers the repository layout, local development and automated checks. For deployment, credentials, integrations and day-to-day operation, see the [installation and operations manual](MANUAL.md).

## Architecture at a glance

- **Frontend:** React 19, TypeScript and Vite.
- **Application server:** Node.js 22 and Express.
- **Persistence:** SQLite.
- **Companion service:** Python with FastAPI, used to receive events from the local network.
- **AI integration:** Ollama for local model inference; optional Gemini support is disabled unless configured.

The application collects data through service-specific adapters. A deterministic correlator groups related signals into incidents. Policy gates control whether a requested action is simulated or sent to a supported DNS service or gateway. AI output is explanatory and is not converted directly into firewall rules.

Network traffic does not pass through OpenShield.

## Repository layout

| Path | Responsibility |
| --- | --- |
| `src/` | React frontend, components, shared logic, types and translations |
| `server.ts`, `server/` | Express application, business logic, adapters and persistence |
| `node-fastapi/` | Python companion service and its tests |
| `tests/` | TypeScript unit and integration tests |
| `scripts/` | Operational and integration checks |
| `docs/MANUAL.md` | Installation and operations manual |
| `specs/` | Feature specifications and implementation records |
| `PLAN.md` | Current project roadmap |
| `AGENTS.md` | Repository invariants and contributor/agent guidance |

## Requirements

- Node.js 22
- npm
- Python 3 and pip for the companion-service test suite
- Docker with Compose for the containerized deployment path

## Run locally

Install JavaScript dependencies and start the development server:

```bash
npm ci
npm run dev
```

The development server is available at <http://localhost:3000>.

For the Docker Compose deployment path, environment variables, credential handling and service integration, follow the [operations manual](MANUAL.md).

## Checks and tests

Run the complete JavaScript check:

```bash
npm run check
```

This runs TypeScript validation, the Vitest suite and the Vite production build. Run the Python companion-service tests separately:

```bash
python3 -m unittest discover -s node-fastapi/tests -v
```

The CI workflow runs the JavaScript checks and Python tests. Live OpenWrt, OPNsense and MikroTik integration checks are also available:

```bash
npm run check:openwrt
npm run check:opnsense
npm run check:mikrotik
```

They require QEMU, as described in the [operations manual](MANUAL.md); they are not a substitute for validation on physical hardware.

## Contribution expectations

- Keep credentials out of logs, test output and committed files.
- Preserve the SQLite persistence invariants and use the existing adapters and helpers.
- Make changes in the layer that owns the relevant behavior.
- Add or update tests for behavioral changes.
- Do not add dependencies or configuration without a clear need.

Read [AGENTS.md](../AGENTS.md) before making changes. Security vulnerabilities should be reported through the repository's [private vulnerability reporting](https://github.com/squassina/OpenShield/security/advisories/new), not a public issue.
