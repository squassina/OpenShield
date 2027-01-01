# Guia para desenvolvedores

Este documento descreve a estrutura do repositório, o desenvolvimento local e as verificações automatizadas. Para implantação, credenciais, integrações e operação diária, consulte o [manual de instalação e operação](MANUAL.md).

[English version](DEVELOPMENT.md) · **Português (Brasil)**

## Visão geral da arquitetura

- **Frontend:** React 19, TypeScript e Vite.
- **Servidor da aplicação:** Node.js 22 e Express.
- **Persistência:** SQLite.
- **Serviço auxiliar:** Python com FastAPI, usado para receber eventos da rede local.
- **Integração com IA:** Ollama para inferência com modelos locais; o suporte opcional ao Gemini permanece desativado, a menos que seja configurado.

A aplicação coleta dados por meio de adaptadores específicos para cada serviço. Um correlacionador determinístico agrupa sinais relacionados em incidentes. Os controles de política determinam se uma ação solicitada será simulada ou enviada a um serviço DNS ou gateway compatível. A saída da IA é explicativa e não é convertida diretamente em regras de firewall.

O tráfego da rede não passa pelo OpenShield.

## Estrutura do repositório

| Caminho | Responsabilidade |
| --- | --- |
| `src/` | Frontend React, componentes, lógica compartilhada, tipos e traduções |
| `server.ts`, `server/` | Aplicação Express, lógica de negócio, adaptadores e persistência |
| `node-fastapi/` | Serviço auxiliar Python e seus testes |
| `tests/` | Testes unitários e de integração em TypeScript |
| `scripts/` | Verificações operacionais e de integração |
| `docs/MANUAL.md` | Manual de instalação e operação |
| `specs/` | Especificações de funcionalidades e registros de implementação |
| `PLAN.md` | Roadmap atual do projeto |
| `AGENTS.md` | Invariantes do repositório e orientações para contribuidores/agentes |

## Pré-requisitos

- Node.js 22
- npm
- Python 3 e pip para a suíte de testes do serviço auxiliar
- Docker com Compose para o caminho de implantação em contêineres

## Executar localmente

Instale as dependências JavaScript e inicie o servidor de desenvolvimento:

```bash
npm ci
npm run dev
```

O servidor de desenvolvimento fica disponível em <http://localhost:3000>.

Para implantação com Docker Compose, variáveis de ambiente, tratamento de credenciais e integração dos serviços, siga o [manual de operação](MANUAL.md).

## Verificações e testes

Execute a verificação JavaScript completa:

```bash
npm run check
```

Esse comando executa a validação de TypeScript, a suíte Vitest e o build de produção do Vite. Execute separadamente os testes do serviço auxiliar Python:

```bash
python3 -m unittest discover -s node-fastapi/tests -v
```

O workflow de CI executa as verificações JavaScript e os testes Python. Também estão disponíveis verificações de integração com OpenWrt, OPNsense e MikroTik:

```bash
npm run check:openwrt
npm run check:opnsense
npm run check:mikrotik
```

Elas exigem o QEMU, como descrito no [manual de operação](MANUAL.md); não substituem a validação em hardware físico.

## Diretrizes de contribuição

- Não inclua credenciais em logs, saídas de teste ou arquivos versionados.
- Preserve os invariantes de persistência do SQLite e utilize os adaptadores e helpers existentes.
- Faça alterações na camada responsável pelo comportamento em questão.
- Adicione ou atualize testes para mudanças comportamentais.
- Não adicione dependências ou configurações sem necessidade clara.

Leia o [AGENTS.md](../AGENTS.md) antes de fazer alterações. Vulnerabilidades devem ser reportadas pelo [canal privado de segurança do repositório](https://github.com/squassina/OpenShield/security/advisories/new), não por uma issue pública.
