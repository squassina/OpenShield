# OpenShield — Roadmap

Atualizado em 29 de dezembro de 2026. O histórico das entregas está nos commits e em `specs/`.

## Concluído

- Testes automatizados e CI, com os mesmos comandos de `npm run check` e a suíte Python.
- Reconciliação das regras após o roteador reiniciar, e persistência UCI opcional.
- Login real com sessão em cookie `HttpOnly` e papéis verificados no servidor.
- `POST /api/v1/ingest/router-logs` também no serviço Python.
- Bloqueios aplicados em todos os gateways ativos do site.
- Leitura própria dos dados de CrowdSec, WireGuard e Uptime Kuma.

## Pendente

- **Verificar em equipamento real.** Faltam OpenWrt, OPNsense e MikroTik físicos, e a prova de que as regras do OpenWrt e do OPNsense descartam tráfego encaminhado entre redes. Em máquina virtual, `npm run check:openwrt`, `check:opnsense` e `check:mikrotik` já passam. O roteiro está em `specs/001-harden-security-containment/quickstart.md`.
- **Dividir `server/openshieldStore.ts`.** O arquivo tem mais de 5 mil linhas. A divisão por área (dispositivos, incidentes, bloqueios, notificações, backup) deve manter todos os testes passando a cada passo.
- **Traduzir o manual e os dados de demonstração para inglês.** A interface já tem os dois idiomas.

## Débito técnico

- **Suporte a pfSense.** Foi retirado da interface e do manual, porque o conector `opnsense-api` usa a API do OPNsense, que o pfSense não tem. Para voltar, precisa de um conector próprio e de uma verificação em máquina virtual, como as dos outros gateways.
