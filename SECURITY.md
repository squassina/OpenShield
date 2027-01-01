[English](SECURITY.md) · [Português (Brasil)](SECURITY.pt-BR.md)

# Security

OpenShield stores credentials for your network and can change firewall rules, so security reports matter here.

**Report a vulnerability** through [private vulnerability reporting](https://github.com/squassina/OpenShield/security/advisories/new). Do not open a public issue. Leave out real IP addresses, device names and credentials.

Only the latest version of `master` gets fixes.

## Before you run it

- Run it only on a trusted local network. Never expose it to the internet.
- Create an administrator. Until you do, anyone on your network can use the dashboard.
- The Python service answers over plain HTTP and refuses data without a token.
- Keep the credentials key apart from the database. The [manual](docs/MANUAL.md#chave-das-credenciais) explains how (in Portuguese).

## What was tested

Blocks were applied and removed on OpenWrt 25.12.6 in a virtual machine, and on AdGuard Home and Pi-hole in containers. OPNsense, physical routers and the actual dropping of traffic were not verified.
