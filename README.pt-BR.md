# OpenShield

[English](README.md) · [Português (Brasil)](README.pt-BR.md)

[![CI](https://github.com/squassina/OpenShield/actions/workflows/ci.yml/badge.svg)](https://github.com/squassina/OpenShield/actions/workflows/ci.yml)

**Entenda o que acontece na sua rede doméstica. Investigue eventos de segurança e aplique proteções reversíveis em um único painel auto-hospedado.**

O OpenShield reúne sinais das ferramentas de rede que você já utiliza. Correlaciona eventos relacionados em incidentes e permite que um administrador aplique bloqueios temporários em serviços DNS e gateways compatíveis — com níveis explícitos de autonomia, expiração e reversão.

[**Abrir demonstração**](https://ricardo.squassina.ia.br/OpenShield/) · [Visão geral do produto (em inglês)](https://ricardo.squassina.ia.br/en/articles/openshield/) · [Manual de instalação e operação](docs/MANUAL.md)

> A demonstração utiliza dados fictícios e é somente para leitura. Ela não se conecta à sua rede.

![Visão geral do OpenShield com uma rede doméstica de exemplo, incidentes e atividade de segurança](docs/images/overview.png)

## Por que OpenShield

Redes domésticas e de pequenos escritórios costumam depender de várias ferramentas separadas: filtragem DNS, controles de roteador e firewall, detecção de intrusão e monitoramento de dispositivos. Cada ferramenta tem sua própria interface, o que dificulta relacionar os eventos.

O OpenShield oferece uma visão operacional comum:

- **Visibilidade integrada:** reúne estado e sinais de segurança dos serviços compatíveis.
- **Eventos relacionados agrupados em incidentes:** correlaciona sinais por meio de regras determinísticas.
- **Resposta sob controle humano:** o administrador define o nível de autonomia antes que uma ação possa ser aplicada.
- **Proteções reversíveis:** bloqueios temporários têm prazo e mecanismo de reversão; a remoção só é considerada concluída após confirmação do serviço de destino.
- **Apoio de IA local:** um modelo local pode ajudar a explicar e classificar incidentes, mas sua resposta não cria regras de firewall diretamente.

## Integrações

| Área | Integrações compatíveis |
| --- | --- |
| Filtragem DNS | Pi-hole v6, AdGuard Home, Technitium |
| Roteadores e firewalls | OpenWrt, OPNsense, MikroTik (RouterOS v7) |
| Detecção e inteligência de ameaças | Suricata, Zeek, Wazuh, CrowdSec |
| Monitoramento residencial e de infraestrutura | Home Assistant, Uptime Kuma, Netdata |
| Outros serviços | WireGuard, Nginx Proxy Manager, Ollama e endpoints JSON compatíveis |

Os recursos disponíveis variam conforme o serviço integrado. Consulte o [manual de operação](docs/MANUAL.md) para detalhes de configuração.

## Segurança por projeto

- **L0 — Observação/simulação:** as ações são apenas simuladas.
- **Níveis superiores — Ação controlada:** a autonomia pode chegar a L3, nível em que um administrador aprova cada ação.
- **Bloqueios temporários:** as proteções têm prazo de expiração e reversão.
- **Parada de emergência:** retorna o sistema a L0 e inicia a remoção dos bloqueios ativos.
- **Fora do caminho do tráfego:** o tráfego da rede não passa pelo OpenShield; ele não é um gateway nem substitui o firewall.

![Tela de políticas do OpenShield mostrando níveis de autonomia e uma ação simulada](docs/images/policies.png)

## Estado do projeto e limitações

O OpenShield está em desenvolvimento ativo. Testes automatizados de TypeScript e Python são executados no CI.

**A validação em hardware real ainda está incompleta.** Os bloqueios foram verificados no OpenWrt 25.12.6, no OPNsense 26.1.6 e 26.7, e no MikroTik RouterOS 7.25.3 em máquinas virtuais, e no AdGuard Home e Pi-hole executados em contêineres. O descarte de tráfego IPv4 real foi verificado só em máquinas virtuais: no MikroTik, com tráfego encaminhado entre redes, e no OPNsense, em conexões para o próprio firewall. Roteadores físicos ainda não foram validados.

Outras limitações importantes:

- Execute somente em uma rede local confiável. **Não exponha diretamente à internet o painel ou o serviço auxiliar.**
- Crie um administrador antes de permitir o acesso de outros usuários da rede; o acesso não fica protegido por uma conta administrativa até essa configuração.
- O OpenShield complementa — não substitui — firewall, IDS/IPS ou SIEM.
- A interface oferece inglês e português brasileiro. O manual operacional e os dados de demonstração ainda estão em português.

Consulte o [roadmap](PLAN.md) para acompanhar o trabalho e as lacunas conhecidas. Relate vulnerabilidades pelo [canal privado de segurança do GitHub](https://github.com/squassina/OpenShield/security/advisories/new), não por issues públicas.

## Explorar e contribuir

- [Manual de instalação e operação](docs/MANUAL.md) — pré-requisitos, configuração com Docker Compose, credenciais, integrações e operação.
- [Guia para desenvolvedores](docs/DEVELOPMENT.pt-BR.md) — arquitetura, desenvolvimento local e comandos de teste.
- [Roadmap](PLAN.md)
- [Política de segurança](SECURITY.pt-BR.md)

As contribuições devem preservar os invariantes de segurança e persistência descritos em [AGENTS.md](AGENTS.md). Abra uma issue para discutir mudanças substanciais antes de enviar um pull request.

## Licença

O OpenShield é licenciado sob a [GNU Affero General Public License v3.0](LICENSE). Se você modificar o software e disponibilizá-lo a usuários por meio de uma rede, a AGPL-3.0 exige que o código-fonte correspondente seja disponibilizado conforme seus termos.
