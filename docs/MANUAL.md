# OpenShield: manual de instalação e operação

Plataforma local-first e *gateway-first* de visibilidade de rede, privacidade DNS, correlação de incidentes e resposta automatizada reversível para **redes residenciais** e **pequenos escritórios**.

O painel web (React + Vite + Tailwind CSS) se comunica com um BFF local em Node.js/Express + TypeScript com persistência em SQLite (WAL), operando tanto em modo **Simulador Mock** (para avaliação sem infraestrutura) quanto em modo **API Real** conectado aos serviços da sua LAN.

---

## Sumário

1. [Arquitetura e Conceitos Principais](#arquitetura-e-conceitos-principais)
2. [Pré-requisitos e Instalação](#pré-requisitos-e-instalação)
3. [Variáveis de Ambiente e Persistência](#variáveis-de-ambiente-e-persistência)
4. [Plugins e Arquitetura de Adaptadores](#plugins-e-arquitetura-de-adaptadores)
5. [Preciso instalar algo no roteador OpenWrt ou nos hosts?](#preciso-instalar-algo-no-roteador-openwrt-ou-nos-hosts)
6. [Guia por Serviço Suportado (17 templates)](#guia-por-serviço-suportado-17-templates)
7. [Configuração pela Interface Web](#configuração-pela-interface-web)
8. [Endpoints de API, Ingestão LAN e Métricas](#endpoints-de-api-ingestão-lan-e-métricas)

---

## Arquitetura e Conceitos Principais

- **Gateway-First (Desacoplamento Físico)**: O roteador continua encaminhando pacotes na LAN mesmo se o OpenShield estiver offline ou reiniciando. O agente/conector utiliza fila outbox em SQLite local (capacidade de 10.000 eventos) com drenagem idempotente.
- **Perfis de Operação**:
  - **Residencial**: Foco em simplicidade e LAN confiável (sem exigência de login por papel).
  - **Pequeno Escritório**: Simulação de RBAC (`Administrador`, `Operador`, `Auditor` somente leitura) e suporte multi-site configurável.
- **Postura de Segurança L0–L3 e Kill Switch**:
  - Padrão **L0 (Observar)**: apenas observação e simulação (*dry-run*).
  - Níveis **L1/L2**: ações limitadas com **TTL** (expiração automática) e **rollback** verificável. Veja [Remoção de bloqueios temporários](#remoção-de-bloqueios-temporários).
  - **L3**: exige aprovação humana explícita do perfil Administrador.
  - **Parada de Emergência (Kill Switch)**: volta imediatamente para `L0`, cancela pedidos pendentes e inicia a remoção dos bloqueios ativos, sem esperar por gateways offline.
- **Saúde da Rede**: Card na **Visão Geral** que calcula a latência média agregada (`ms`) dos endpoints de segurança conectados e exibe alerta visual automático caso **mais de um endpoint de segurança** (por exemplo, `Pi-hole + AdGuard`) fique offline ou degradado simultaneamente.

---

## Pré-requisitos e Instalação

### Opção 1 — Docker Compose (Recomendada, sem instalação manual de pacotes)

Você precisa apenas de **Docker** e **Docker Compose** instalados no host. Um único comando constrói e orquestra os dois serviços com volumes persistentes para SQLite:

- **`openshield-node` (FastAPI · porta `8000`)**: API Python FastAPI para ingestão LAN, registro de eventos `openshield.event.v1` e dispositivos descobertos com persistência SQLite no volume `openshield_node_data`.
- **`openshield-frontend` (Vite + BFF · porta `3000`)**: Interface React compilada via Vite + servidor Express BFF conectado ao Node com persistência SQLite e cofre *write-only* no volume `openshield_frontend_data`.

1. Suba o ambiente completo com um comando:

   ```bash
   docker compose up -d --build
   ```

2. Acesse nos endereços:

   ```text
   Frontend (UI):         http://localhost:3000
   Node FastAPI (Docs):   http://localhost:8000/docs   (somente no próprio host)
   ```

3. Comandos úteis de operação:

   ```bash
   # Ver logs em tempo real dos dois serviços
   docker compose logs -f

   # Atualizar após alterações no código
   docker compose up -d --build

   # Parar mantendo os bancos SQLite e credenciais salvos nos volumes
   docker compose down
   ```

> **Notas de rede no Docker**:
> - Na rede interna do Compose (`openshield-net`), o frontend/BFF já vem pré-apontado para `OPENSHIELD_NODE_URL=http://openshield-node:8000`. Ao cadastrar o serviço OpenWrt/Node na UI, você também pode apontar para `http://openshield-node:8000/api/v1` se quiser coletar diretamente do contêiner FastAPI.
> - Para conectar o OpenShield a serviços rodando no **próprio host Linux** (ex.: Ollama na porta `11434`), utilize `http://host.docker.internal:11434` (já mapeado via `host-gateway` no `docker-compose.yml`).
> - Para acessar equipamentos da sua rede física (ex.: `http://192.168.1.1/ubus`, Pi-hole, AdGuard), os IPs da LAN funcionam normalmente. Caso utilize descoberta mDNS (`.local`, como `homeassistant.local`), use `network_mode: host` conforme indicado nos comentários do `docker-compose.yml`.

#### Acesso ao Node

- O Node exige `OPENSHIELD_INGEST_TOKEN` em todas as rotas `/api/v1`, no cabeçalho `X-OpenShield-Ingest-Token` ou `Authorization: Bearer`. Sem token configurado, ele responde `503`. Com token ausente ou errado, `401`. As rotas de saúde continuam abertas.
- O Compose passa o mesmo token aos dois serviços. O OpenShield o envia apenas ao endereço definido em `OPENSHIELD_NODE_URL`.
- Por padrão, a porta `8000` só aceita conexões do próprio host. Para receber dados da LAN, defina o token e `OPENSHIELD_NODE_BIND` com o IP do host na LAN:

  ```bash
  OPENSHIELD_INGEST_TOKEN=<token longo e aleatório>
  OPENSHIELD_NODE_BIND=192.168.1.10
  ```

  O tráfego do Node é HTTP, sem criptografia. Use apenas em uma LAN confiável.

#### Alternativa com `docker build` / `docker run` avulso (somente Frontend/BFF)

```bash
docker build -t openshield:latest .
docker run -d \
  --name openshield \
  --restart unless-stopped \
  -p 3000:3000 \
  --add-host=host.docker.internal:host-gateway \
  -v openshield_frontend_data:/app/.openshield-data \
  openshield:latest
```

---

### Opção 2 — Instalação Manual (Node.js)

- **Node.js `>= 22.0.0`** (utiliza o módulo nativo `node:sqlite` para persistência local, sem precisar instalar banco de dados externo).
- **npm** para instalar as dependências.

1. Instale as dependências:

   ```bash
   npm install
   ```

2. Crie o arquivo de ambiente `.env` a partir do exemplo (opcional para modo Mock; útil para fallbacks ou Gemini):

   ```bash
   cp .env.example .env
   ```

3. Inicie o servidor em modo de desenvolvimento (porta `3000`):

   ```bash
   npm run dev
   ```

4. Ou compile e execute em modo de produção:

   ```bash
   npm run build
   NODE_ENV=production npm start
   ```

5. Acesse em `http://localhost:3000`.

> Ao iniciar pela primeira vez sem base salva, o sistema começa com o inventário limpo para você adicionar apenas os serviços e dispositivos que possui. Se preferir testar rapidamente antes de configurar seus servidores reais, clique em **Carregar Cenário Demo (Mock)** na aba **Configurações**.

---

## Variáveis de Ambiente e Persistência

A maior parte das URLs, portas, usuários e senhas é configurada **diretamente pela interface web** (aba **Configurações**) e armazenada no cofre *write-only* local. As variáveis em `.env` funcionam como configuração de servidor ou *fallback*:

| Variável | Descrição | Padrão / Observação |
| --- | --- | --- |
| `PORT` | Porta HTTP da UI e do BFF | `3000` |
| `OPENSHIELD_DB_PATH` | Caminho do banco SQLite WAL | `.openshield-data/openshield.sqlite3` |
| `OPENSHIELD_AUTH_REQUIRED` | Exige login mesmo antes de existir um administrador | `false` |
| `OPENSHIELD_ADMIN_USERNAME` | Usuário do administrador definido no ambiente | `admin` |
| `OPENSHIELD_ADMIN_PASSWORD` | Senha do administrador definido no ambiente | Opcional. Quando definida, o login é exigido e a configuração inicial pela UI é recusada |
| `OPENSHIELD_SESSION_SECRET` | Segredo que assina as sessões (mínimo de 16 caracteres) | Derivado da chave das credenciais quando vazio |
| `OPENSHIELD_CREDENTIALS_KEY` | Chave que cifra as credenciais salvas na UI (32 bytes em Base64) | Opcional. Veja [Chave das credenciais](#chave-das-credenciais) |
| `OPENSHIELD_INGEST_TOKEN` | Token para envio de eventos e logs | Opcional. Veja [Acesso à ingestão](#acesso-à-ingestão) |
| `OPENSHIELD_PROTECTED_IPS` | IPs que nunca podem ser bloqueados, separados por vírgula | Vazio. No Docker, inclua o IP do host na LAN. Uma entrada inválida impede a inicialização. Veja [Endereços protegidos](#endereços-protegidos) |
| `APP_URL` | Endereço público do painel, por exemplo `https://openshield.exemplo` | Necessário apenas atrás de um proxy que altera o cabeçalho `Host` |
| `OPENSHIELD_OPENWRT_URL` | Fallback de URL `/ubus` do OpenWrt | Opcional (configurável na UI) |
| `OPENSHIELD_OPENWRT_USERNAME` | Fallback de usuário RPC OpenWrt | Opcional (`openshield` ou `root`) |
| `OPENSHIELD_OPENWRT_PASSWORD` | Fallback de senha RPC OpenWrt | Opcional (cofre na UI tem prioridade) |
| `OPENSHIELD_PIHOLE_URL` | Fallback de URL do Pi-hole | Opcional (múltiplos Pi-holes na UI) |
| `OPENSHIELD_PIHOLE_PASSWORD` | Fallback de App Password Pi-hole | Opcional |
| `OPENSHIELD_ADGUARD_URL` | Fallback de URL do AdGuard Home | Opcional |
| `OPENSHIELD_ADGUARD_USERNAME` | Fallback de usuário AdGuard Home | Opcional |
| `OPENSHIELD_ADGUARD_PASSWORD` | Fallback de senha AdGuard Home | Opcional |
| `OPENSHIELD_OPNSENSE_URL` | URL do OPNsense que pode receber a chave abaixo | Opcional |
| `OPENSHIELD_OPNSENSE_KEY`, `OPENSHIELD_OPNSENSE_SECRET` | Fallback de chave e segredo da API do OPNsense | Opcional |
| `OPENSHIELD_CROWDSEC_URL` | URL do CrowdSec que pode receber a chave abaixo | Opcional |
| `OPENSHIELD_CROWDSEC_API_KEY` | Fallback de chave do CrowdSec | Opcional |
| `OPENSHIELD_NODE_URL` | Endereço do Node, único que recebe o token de ingestão | `http://openshield-node:8000` no Compose |
| `OPENSHIELD_NODE_BIND` | Endereço do host que publica a porta do Node (somente Compose) | `127.0.0.1` |
| `OPENSHIELD_OLLAMA_URL` | Endpoint do Ollama local | `http://127.0.0.1:11434` |
| `OPENSHIELD_OLLAMA_MODEL` | Modelo padrão no Ollama | `llama3.1:8b` |
| `GEMINI_API_KEY` | Chave para segunda opinião opcional em nuvem | Usada só com *opt-in* manual e payload sanitizado |

> **Atualização no Docker**: versões anteriores do `docker-compose.yml` ignoravam as variáveis de login, sessão, ingestão e `APP_URL`. Se elas já estiverem no seu `.env`, passam a valer após a atualização, e o painel pode começar a exigir login.

> **Notas da versão**: a aplicação, a expiração com o serviço fora do ar e a remoção de bloqueios foram verificadas em máquinas virtuais com OpenWrt 25.12.6 (com e sem persistência UCI), OPNsense 26.1.6 e 26.7, e MikroTik RouterOS 7.25.3, e em contêineres com AdGuard Home v1.0.1 e Pi-hole FTL v6.9. No AdGuard Home, uma mudança levou até 2 segundos para valer nas respostas DNS. O descarte de tráfego IPv4 real foi verificado no MikroTik, com tráfego encaminhado entre redes, e no OPNsense, em conexões para o próprio firewall. **Não foram verificados**: roteadores físicos. Teste primeiro em um equipamento que não esteja em produção.

> **Atualização das credenciais e do Node**:
> - Uma credencial do `.env` só é enviada ao serviço com o mesmo protocolo, host e porta da `_URL` correspondente. Se você definia apenas a senha, defina também a `_URL`, ou salve a senha na UI.
> - O Node recusa dados sem `OPENSHIELD_INGEST_TOKEN`, e sua porta deixa de ser acessível pela LAN. Quem envia logs da LAN precisa do token e de `OPENSHIELD_NODE_BIND`. Veja [Acesso ao Node](#acesso-ao-node).

### Segurança de Credenciais e Backup

- Uma credencial salva pertence ao destino. Se o protocolo, o host ou a porta de um serviço ou webhook mudar, ou o servidor SMTP (host, porta ou modo de segurança), ela é **apagada**, a menos que uma nova senha venha na mesma alteração. Isso também vale ao restaurar um backup. Trocar o chat do Telegram mantém o token.
- Redirecionamentos são recusados, para não enviar credenciais a outro servidor. Informe a URL final de cada serviço ou webhook. Por exemplo, use `https://` se o serviço redireciona de `http://` para `https://`.
- Senhas, API Keys e tokens gravados na UI ficam **cifrados com AES-256-GCM** no SQLite local (**cofre write-only**) e **nunca são devolvidos para o navegador** nem incluídos em exportações.
- O recurso **Exportar Backup JSON** gera um arquivo **sanitizado** (estrutura de sites, dispositivos, integrações, políticas e URLs, **sem credenciais**). Ao restaurar um backup em outro host, basta re-inserir as senhas necessárias nos serviços.

#### Chave das credenciais

- Sem configuração, o OpenShield cria a chave em `credentials.key`, na mesma pasta do banco. Isso protege uma cópia isolada do banco, mas **não** uma cópia da pasta ou do volume inteiro, nem um host invadido.
- Para guardar a chave fora do volume, defina `OPENSHIELD_CREDENTIALS_KEY` antes de salvar credenciais. Gere o valor com `openssl rand -base64 32`. Se já houver credenciais salvas, use o conteúdo de `credentials.key`; depois de confirmar que o OpenShield inicia, guarde uma cópia segura e remova o arquivo.
- Faça backup da chave separado do banco. Se as credenciais salvas não puderem ser lidas com a chave atual, o OpenShield não inicia. Sem a chave original, elas não podem ser recuperadas. Com o OpenShield parado, este comando apaga **todas** as credenciais e URLs de webhook salvas, para cadastrá-las de novo:

  ```bash
  node -e "new (require('node:sqlite').DatabaseSync)(process.argv[1]).exec('DELETE FROM service_credentials')" .openshield-data/openshield.sqlite3
  ```

  No Docker Compose, use `docker compose run --rm openshield-frontend node -e "..." /app/.openshield-data/openshield.sqlite3`, com o mesmo código entre aspas.

- **Atualização**: as credenciais e URLs de webhook já salvas são cifradas no primeiro início, e os registros de auditoria passam a mostrar só o servidor do webhook. Se `OPENSHIELD_SESSION_SECRET` estiver vazio, todos precisam entrar de novo. Versões anteriores não conseguem ler o banco atualizado. Backups antigos do banco ainda contêm senhas, URLs de webhook e o segredo de sessão em texto puro: apague-os ou troque as senhas e os webhooks.
- As URLs de webhook também são cifradas no banco. O painel mostra a URL completa a Operadores e Administradores, e só o servidor a Auditores. Sem login, qualquer pessoa com acesso ao painel vê a URL completa.
- Continuam sem cifra: nomes de usuário, inclusive a API Key do OPNsense, salva nesse campo.

---

## Plugins e Arquitetura de Adaptadores

O OpenShield **não requer instalação de plugins externos via marketplace ou pacotes npm adicionais**. Todos os conectores são **adaptadores nativos integrados ao BFF** seguindo os contratos:

- `openshield.gateway.v1` — descoberta e saúde de roteadores/firewalls/VPN.
- `openshield.adapter.v1` — coleta de eventos, DNS, telemetria e execução de regras.
- `openshield.ai.v1` — runtime de análise local-first (Ollama).
- `openshield.event.v1` — esquema padronizado de eventos na LAN.

Caso utilize um serviço que não esteja entre os 16 templates prontos, use o template **Outro Serviço (`custom-http`)** ou envie eventos diretamente por push HTTP para `/api/v1/ingest/events`.

---

## Preciso instalar algo no roteador OpenWrt ou nos hosts?

### 1. No roteador OpenWrt (`openwrt-rpcd`)

**Em instalações OpenWrt padrão (com interface web LuCI), você NÃO precisa instalar nenhum agente ou plugin proprietário do OpenShield no roteador.**

O OpenShield consulta o roteador de forma remota e somente leitura usando o barramento JSON-RPC nativo do OpenWrt (**`ubus` sobre `uhttpd` / `rpcd`**), normalmente exposto em:

```text
http://<IP-DO-ROTEADOR>/ubus
```

#### O que verificar / instalar no OpenWrt (se usar imagem minimalista sem LuCI)

Se o seu OpenWrt não tiver os pacotes RPC habilitados, instale apenas pacotes oficiais do repositório OpenWrt via SSH:

```sh
opkg update
opkg install rpcd uhttpd uhttpd-mod-ubus rpcd-mod-luci
/etc/init.d/rpcd enable && /etc/init.d/rpcd start
/etc/init.d/uhttpd enable && /etc/init.d/uhttpd start
```

> - `rpcd` + `uhttpd-mod-ubus`: obrigatórios para responder JSON-RPC em `/ubus` (`session.login`, `system.board`, `network.interface.dump`).
> - `rpcd-mod-luci` *(ou `luci-mod-rpc` conforme a versão)*: recomendado para liberar `luci-rpc.getHostHints`, permitindo descoberta automática dos clientes conectados na LAN (IP/MAC/hostname). Sem ele, a sincronização ainda lê placa e interfaces, apenas sem lista automática de hosts.
> - `uhttpd-mod-tls` *(opcional)*: caso queira acessar `/ubus` via HTTPS na LAN.

#### Permissões (ACL) recomendadas no OpenWrt

Você pode usar um usuário administrativo já existente ou criar um usuário dedicado com ACL somente leitura em `/etc/config/rpcd` e `/usr/share/rpcd/acl.d/openshield.json`:

1. Em `/etc/config/rpcd`, adicione um bloco `login` com usuário (ex.: `openshield`), senha gerada via `rpcd -s` ou hash padrão e `list read 'openshield'`.
2. Conceda permissão apenas para:
   - `ubus`: `system -> ["board"]`, `network.interface -> ["dump"]`, `luci-rpc -> ["getHostHints"]`.

> **Alternativa sem expor `/ubus`**: se você já roda um **OpenShield Node (FastAPI)** na LAN, informe a URL base da API dele (ex.: `http://192.168.1.10:8000/api/v1`). O adaptador detecta `/api/v1` na URL e consome `/api/v1/events` e `/api/v1/devices` diretamente do Node. Defina `OPENSHIELD_NODE_URL` com esse endereço e o mesmo `OPENSHIELD_INGEST_TOKEN` nos dois lados.

---

## Guia por Serviço Suportado (17 templates)

Abaixo está o que cada adaptador consome em modo **API Real** e o que precisa estar habilitado no respectivo host:

### DNS e Bloqueio (suporta múltiplas instâncias simultâneas)

| Serviço (`kind`) | Endpoints consultados | O que configurar no host do serviço |
| --- | --- | --- |
| **Pi-hole DNS** (`pihole-v6`) | `/api/auth`, `/api/stats/summary`, `/api/queries`, `/api/domains/{deny\|allow}/exact` | Requer **Pi-hole v6** (API REST nativa). Gere uma **App Password / Token** em *Settings → API* e cole no campo de credencial. O OpenShield encerra a sessão após cada uso, para não ocupar as 16 sessões que o Pi-hole permite por padrão. Você pode cadastrar vários Pi-holes (ex.: primário + secundário) e as regras DNS serão aplicadas em todos os ativos. |
| **AdGuard Home** (`adguard-home`) | `/control/status`, `/control/querylog`, `/control/filtering/status`, `/control/filtering/set_rules` | Nenhuma instalação extra. Informe URL (ex.: `http://192.168.1.13:3000`), usuário e senha admin do AdGuard Home. |
| **Technitium DNS** (`technitium-dns`) | `/api/dashboard/stats/get`, `/api/blocked/add`, `/api/allowed/add`, `/api/blocked/delete` | Nenhuma instalação extra. Gere um **API Token** no painel do Technitium (porta padrão `5380`). |

### Rede, Firewall, VPN e Proxy

| Serviço (`kind`) | Endpoints / Protocolo | O que configurar no host |
| --- | --- | --- |
| **OpenWrt Gateway** (`openwrt-rpcd`) | `POST /ubus` (`session.login`, `system.board`, `network.interface.dump`, `luci-rpc.getHostHints`) ou Node `/api/v1` | `rpcd` + `uhttpd-mod-ubus` ativos no OpenWrt (nativo com LuCI) e credencial RPC válida. |
| **OPNsense** (`opnsense-api`) | API REST (ex.: `/api/core/firmware/status`) | Crie um usuário no OPNsense (*System → Access → Users*) com as permissões descritas em [Remoção de bloqueios temporários](#remoção-de-bloqueios-temporários) e gere **API Key + API Secret** (preencha Key no usuário e Secret na senha). |
| **MikroTik RouterOS** (`mikrotik-rest`) | API REST do RouterOS v7 (`/rest/system/resource`, `/rest/ip/firewall/raw`, `/rest/ipv6/firewall/raw`) | Informe só o endereço do roteador (ex.: `https://192.168.88.1`) e o usuário criado em [Remoção de bloqueios temporários](#remoção-de-bloqueios-temporários). O OpenShield não importa dispositivos nem logs do MikroTik. |
| **WireGuard / wg-easy** (`wireguard-vpn`) | HTTP REST (ex.: `/api/wireguard/client` na porta `51821`) | Se usar `wg-easy`, informe a URL da API e a senha administrativa configurada no contêiner. |
| **Nginx Proxy Manager** (`nginx-proxy-manager`) | HTTP REST (ex.: `http://<IP>:81/api/`) | Informe usuário/e-mail ou token de API administrativo do Nginx Proxy Manager. |

### IDS, SIEM e Threat Intel

| Serviço (`kind`) | Como funciona em modo API Real | O que configurar no host |
| --- | --- | --- |
| **Suricata IDS** (`suricata-eve`) | Espera endpoint JSON HTTP (ex.: `/eve`) **ou** envio por push para `POST /api/v1/ingest/events` | O Suricata grava logs localmente em `/var/log/suricata/eve.json`. Para modo `live`, exponha um pequeno leitor HTTP/sidecar dos alertas recentes **ou** configure um script/forwarder (Vector/Fluent Bit/cron) enviando eventos `openshield.event.v1` para o OpenShield. |
| **Zeek Analytics** (`zeek-json`) | Espera endpoint JSON HTTP (ex.: `/zeek`) **ou** push para `POST /api/v1/ingest/events` | Mesmo modelo do Suricata: configure saída em JSON no Zeek e exponha/encaminhe para o BFF. |
| **Wazuh SIEM / HIDS** (`wazuh-api`) | API REST nativa do Wazuh Manager (porta padrão `55000`) | Nenhuma instalação extra; informe usuário e senha da API do Wazuh (ex.: `wazuh-wui`). |
| **CrowdSec Intel** (`crowdsec-lapi`) | Local API (`LAPI`) em `/v1/decisions/stream` (porta padrão `8080`) | No host do CrowdSec, gere uma chave de *bouncer* com `cscli bouncers add openshield` e informe a chave gerada. |

### Residência, Monitoramento e IA Local

| Serviço (`kind`) | Endpoints / Protocolo | O que configurar no host |
| --- | --- | --- |
| **Home Assistant** (`home-assistant`) | `/api/` e `/api/states` (porta `8123`) | Nenhuma instalação extra. No perfil do usuário do Home Assistant, gere um **Long-Lived Access Token** e cole no cofre da UI. |
| **Uptime Kuma** (`uptime-kuma`) | `/metrics` ou endpoint HTTP de status (porta `3001`) | Se o `/metrics` exigir API Key ou Basic Auth nas configurações do Uptime Kuma, informe nos campos de credencial. |
| **Netdata / Prometheus** (`netdata-agent`) | `/api/v1/info` (porta `19999`) | Nenhuma instalação extra; o agente Netdata já expõe a API HTTP na LAN. |
| **Ollama IA Local** (`ollama-http`) | `POST /api/generate` (porta `11434`) | Instale o [Ollama](https://ollama.com), faça o download do modelo (`ollama pull llama3.1:8b`) e, se rodar em outro computador da LAN, inicie com `OLLAMA_HOST=0.0.0.0:11434`. |
| **Outro Serviço** (`custom-http`) | Qualquer endpoint HTTP/HTTPS retornando JSON (`Basic` ou `Bearer` opcional) | Informe URL, domínio, `kind` e credenciais opcionais. |

---

## Configuração pela Interface Web

1. **Adicionar Serviços (`Configurações → Adicionar Serviço`)**:
   - Filtre por categoria (*DNS & Bloqueio*, *Rede, VPN & Proxy*, *IDS, SIEM & Intel*, *Residência, Monitor & IA*) e clique no serviço desejado.
   - Os campos dinâmicos aparecem conforme o serviço escolhido (ex.: modelo para Ollama, usuário/API Key para OPNsense/AdGuard, hardware/interfaces para OpenWrt).
   - Você pode salvar em **Simulador Mock** deixando URL e senha em branco para preencher depois, ou preencher imediatamente e escolher **API Real**.
2. **Editar ou Deletar (`Configurações → Serviços e Endpoints Configurados`)**:
   - Todos os serviços salvos ficam listados para edição de URL, site, modo (`Mock` ↔ `API Real`), rotação/remoção de credenciais ou exclusão.
   - Use **Testar e Ativar API Real** para fazer a mesma leitura da sincronização, com a credencial salva, e medir a latência real. Uma URL com outro protocolo, host ou porta é testada sem a credencial. Se ela exigir senha, salve o novo endereço e a senha em Configurações.
3. **Dispositivos (`Dispositivos e Topologia`)**:
   - Cadastre dispositivos manualmente (sem limite fixo) ou descubra automaticamente via sincronização do **OpenWrt**.
4. **Monitoramento (`Visão Geral` e `Gateway e Integrações`)**:
   - Acompanhe o painel **Saúde da Rede** para ver a latência média agregada e alertas quando múltiplos endpoints de segurança caírem.
   - Use **Medir Latência / Sincronizar** para atualizar o status em lote de todos os serviços cadastrados.

---

## Endereços protegidos

Um bloqueio de firewall real é recusado, sem contato com nenhum gateway, quando o alvo é:

- um endereço local reservado, como `127.0.0.1`, ou um endereço da máquina do OpenShield;
- o endereço de qualquer gateway configurado em API Real;
- um endereço listado em `OPENSHIELD_PROTECTED_IPS`.

O bloqueio também é recusado se o nome de um gateway que receberia a regra não puder ser resolvido.

**No Docker**, o OpenShield não consegue descobrir o endereço que o roteador enxerga. Por isso, bloqueios reais de endereços **privados** são recusados até você definir `OPENSHIELD_PROTECTED_IPS` com o IP do host na LAN, por exemplo `OPENSHIELD_PROTECTED_IPS=192.168.1.10`. Inclua também o computador que você usa para administrar o roteador. Endereços públicos podem ser bloqueados sem essa configuração.

Só pode existir um bloqueio real em andamento por endereço ou domínio. Recusas respondem `409` com o código `PROTECTED_ADDRESS` ou `BLOCK_OUTSTANDING`.

---

## Remoção de bloqueios temporários

Quando um bloqueio de firewall ou DNS termina (TTL, rollback ou Kill Switch), ele só é encerrado depois que **todos** os gateways e servidores DNS registrados confirmam que a regra não existe mais. Até lá, o OpenShield tenta de novo a cada 30 segundos, inclusive após reiniciar.

| Estado em **Políticas** | Significado |
| --- | --- |
| **Aplicando** | A regra está sendo enviada; o resultado ainda não é conhecido. |
| **Verificado** | Pelo menos um serviço confirmou a regra. Falhas em outros serviços aparecem na lista. |
| **Simulado** | Nenhuma regra real foi criada. O incidente não é marcado como contido. |
| **Não confirmado** | Bloqueio criado por uma versão anterior, sem registro de onde foi aplicado. |
| **Remoção pendente** | A regra ainda pode existir. A tela mostra cada serviço não confirmado e o último erro. |

- **Tentar remover agora** repete a remoção imediatamente.
- **Encerrar manualmente** (somente Administrador) serve para um serviço que não voltará. Remova a regra nele primeiro: o OpenShield deixa de tentar, e a auditoria registra quem confirmou a limpeza. Na API: `POST /api/v1/actions/<id>/close` com `{"confirmManualCleanup": true}`.
- **DNS**: o OpenShield só apaga regras que ele mesmo criou. Em bloqueios DNS de versões anteriores não se sabe quem criou a regra, então ele apenas consulta o servidor. Apague a regra no servidor DNS, ou encerre o bloqueio manualmente se quiser mantê-la.
- **Falha ao aplicar**: se nenhum serviço confirmar a regra, o bloqueio não é mostrado como verificado, e o OpenShield remove o que possa ter sido aplicado.
- **OpenWrt**: o usuário RPC precisa de `file.exec` para `nft`. Com a persistência UCI ativa, também para `uci` e `/etc/init.d/firewall`. Sem essas permissões, novos bloqueios falham e a remoção fica pendente. Uma instalação padrão recusa esses comandos **até para o `root`**. Crie `/usr/share/rpcd/acl.d/openshield-fw.json` no roteador e execute `/etc/init.d/rpcd restart`:

  ```json
  {
    "openshield-fw": {
      "description": "OpenShield temporary firewall blocks",
      "write": {
        "ubus": { "file": ["exec"] },
        "file": {
          "/usr/sbin/nft": ["exec"],
          "/sbin/uci": ["exec"],
          "/etc/init.d/firewall": ["exec"]
        }
      }
    }
  }
  ```

  Um usuário dedicado também precisa de `list write 'openshield-fw'` em `/etc/config/rpcd`. Essa permissão deixa o usuário alterar todo o firewall e a configuração do roteador. Sem a persistência UCI, remova as linhas de `uci` e `firewall`.

- **OPNsense**: o OpenShield só inclui e retira endereços de um alias. Ele **não cria o alias nem a regra**, e recusa o bloqueio se um deles faltar. Antes de usar bloqueios:
  1. Em *Firewall → Aliases*, crie o alias `openshield_blocked`, do tipo **Host(s)**, sem conteúdo. Esse tipo é salvo na configuração, então o bloqueio continua após reiniciar o OPNsense.
  2. Em *Firewall → Rules*, crie uma regra sem interface (vale para todas), com ação **Block**, direção **In**, versão IPv4+IPv6, qualquer protocolo, origem `openshield_blocked` e qualquer destino. Mantenha a opção **Quick** ligada (é o padrão): sem ela, uma regra seguinte pode liberar o tráfego, e o OpenShield recusa o bloqueio. Ele também recusa uma regra com agenda (*Schedule*) ou que só valha para pacotes com certa marca, prioridade ou TOS. Aplique.
  3. Dê ao usuário da API as permissões `Diagnostics: PF Table IP addresses`, `Firewall: Rules [new]`, `Diagnostics: Show States` e `System: Firmware` (usada na sincronização). A segunda deixa o usuário alterar todas as regras.

  Ao bloquear, o OpenShield também encerra as conexões já abertas do endereço. Se isso falhar, por exemplo sem a permissão `Diagnostics: Show States`, o bloqueio vale só para conexões novas, e o detalhe da execução mostra um aviso. Se a regra for desativada ou apagada durante um bloqueio, a sincronização mostra um aviso, mas a execução continua como verificada.

- **MikroTik**: cada bloqueio é uma regra `drop` em *IP → Firewall → Raw*, no topo da lista, com o comentário `openshield_<id>`. Ela vale também para conexões já abertas e continua após reiniciar o roteador. Requer RouterOS v7. Crie um usuário dedicado no terminal do roteador:

  ```routeros
  /user group add name=openshield policy=read,write,api,rest-api
  /user add name=openshield group=openshield password=<senha>
  ```

  A política `write` deixa o usuário alterar quase toda a configuração do roteador. Limite de onde ele entra com `address=<IP do OpenShield>` no segundo comando. Prefira HTTPS (serviço `www-ssl`) com um certificado em que o OpenShield confie: em HTTP, a senha passa pela rede sem cifra.

  Em modelos com switch que encaminha tráfego em hardware (*L3 Hardware Offloading*), esse tráfego pode não passar pelo firewall. Isso não foi testado.

### Manutenção com bloqueios ativos

Estas ações primeiro removem os bloqueios reais afetados. Se alguma remoção não for confirmada, a ação é recusada com `409` (`BLOCK_OUTSTANDING` e os `blockIds`), e nenhuma configuração é alterada:

- limpar o inventário, carregar o cenário demo ou restaurar um backup (todos os bloqueios);
- remover um gateway ou servidor DNS, mudá-lo para Mock, apagar sua credencial ou trocar protocolo, host ou porta da URL (apenas os bloqueios desse serviço).

Um bloqueio que já foi removido não é recriado se a ação for recusada. Se o equipamento foi perdido, um administrador pode encerrar o bloqueio em **Execuções** após confirmar a limpeza manual. Novos bloqueios são recusados enquanto a manutenção espera as remoções.

Mudanças manuais na lista DNS são recusadas para um domínio com bloqueio temporário em andamento. Com o Kill Switch ativo, não é possível bloquear novos domínios manualmente, mas é possível liberá-los.

### Verificação com OpenWrt real

Os testes de `npm test` usam gateways simulados. Para verificar os comandos `nft` e `uci` em um OpenWrt de verdade, sem usar o seu roteador:

```bash
npm run check:openwrt             # versão padrão do script
npm run check:openwrt -- 24.10.4  # outra versão do OpenWrt
```

Requisitos: Linux, Node.js 22.18 ou mais recente, dependências instaladas e `qemu-system-x86_64`. Com acesso a `/dev/kvm`, leva cerca de 4 minutos. Sem KVM, funciona por emulação, mais devagar. A internet só é usada no primeiro uso de cada versão.

O que o script `scripts/check-openwrt.ts` faz:

1. Baixa a imagem oficial do OpenWrt, confere o SHA-256 e a guarda em `node_modules/.cache/openwrt`.
2. Inicia uma máquina virtual descartável. Ela não acessa a rede, só a API dela é exposta em `127.0.0.1`, e nada é gravado na imagem.
3. Pelo console do roteador, cria um usuário dedicado e instala as permissões `openshield-fw` **lidas deste manual**.
4. Inicia o OpenShield com um banco temporário e, sem e com persistência UCI:
   - bloqueia um IP de teste, desconecta o roteador até o bloqueio expirar, reconecta e exige a remoção em até 60 segundos;
   - cria outro bloqueio e o remove manualmente.
5. Confere cada etapa no console do roteador, sem depender do OpenShield: tabela `openshield`, firewall em execução (`fw4`) e configuração UCI.
6. Remove a máquina virtual e os dados temporários, mesmo em caso de falha ou `Ctrl+C`.

O resultado é `PASSED` com código de saída `0`, ou `FAILED` com o motivo e código `1`. Execute antes de lançar mudanças em `server/adapters/firewallAdapter.ts` ou na aplicação e remoção de bloqueios. O script não verifica servidores DNS nem o descarte de tráfego real.

### Verificação com OPNsense real

```bash
npm run check:opnsense            # versão padrão do script
npm run check:opnsense -- 26.1.6  # outra versão com imagem "nano" no site do OPNsense
```

Requisitos: os mesmos do OpenWrt, mais `bunzip2`, 2 GB de memória livre e 3,5 GB em disco. Com `/dev/kvm`, leva cerca de 4 minutos, além do download de 500 MB no primeiro uso.

O script `scripts/check-opnsense.ts` inicia a imagem oficial em uma máquina virtual descartável e, pelo console, cria o alias, a regra e o usuário com as permissões [descritas acima](#remoção-de-bloqueios-temporários). Depois repete as etapas do OpenWrt e também:

- abre conexões HTTP reais pela WAN para o próprio firewall: devem passar sem bloqueio, e ser descartadas com ele, inclusive em uma conexão já aberta;
- exige que o OpenShield recuse o bloqueio enquanto a regra está desativada ou sem a opção *Quick*;
- reinicia o OPNsense durante um bloqueio, e exige que ele continue valendo.

Em IPv6, o script só confere que o bloqueio encerra as conexões já abertas do endereço, e não as de outros. A máquina virtual usa HTTP na interface web. O script não verifica HTTPS, o descarte de tráfego IPv6 nem tráfego encaminhado entre redes.

### Verificação com MikroTik real

```bash
npm run check:mikrotik            # versão padrão do script
npm run check:mikrotik -- 7.24.8  # outra versão do RouterOS
```

Requisitos: os mesmos do OpenWrt, mais `unzip`. Com `/dev/kvm`, leva cerca de 3 minutos.

O script `scripts/check-mikrotik.ts` inicia a imagem oficial CHR em uma máquina virtual descartável e cria o usuário com os comandos **lidos deste manual**. Depois repete as etapas do OpenWrt e também:

- abre conexões TCP da WAN para um servidor na LAN, com FastTrack ativo: devem passar sem bloqueio, e parar com ele, inclusive em uma conexão já aberta;
- apaga a regra no roteador, e exige que a sincronização a recrie;
- reinicia o roteador durante um bloqueio, e exige que ele continue valendo.

O script usa HTTP e não verifica HTTPS, IPv6 nem *L3 Hardware Offloading*.

---

## Endpoints de API, Ingestão LAN e Métricas

- `GET /api/health` — status de saúde do BFF e encaminhamento do gateway.
- `GET /api/v1/state` — snapshot completo atual do workspace (sem segredos).
- `GET /api/v1/stream` — fluxo Server-Sent Events (SSE) em tempo real para UI, timers TTL e outbox.
- `POST /api/v1/integrations/sync-all` — sincroniza e mede latência de todos os adaptadores cadastrados.
- `POST /api/v1/ingest/events` — endpoint de ingestão na LAN aceitando objeto único `openshield.event.v1` ou `{ "events": [...] }`. Exige que `sourceIntegrationId` esteja previamente cadastrado (verificação estrita de proveniência).
- `GET /api/v1/workspace/backup` / `POST /api/v1/workspace/restore` — exportação/importação de backup JSON sanitizado.
- `POST /api/v1/ingest/router-logs?sourceIntegrationId=<id>` — recebe logs do roteador em texto puro ou JSON.
- `GET /metrics` — métricas no formato Prometheus (`openshield_http_requests_total`, `openshield_events_ingested_total`, `openshield_outbox_pending_total`, entre outras).

### Acesso à ingestão

| Login exigido | Token configurado | Quem pode enviar |
| --- | --- | --- |
| Não | Não | Qualquer dispositivo da LAN |
| Não | Sim | Token válido, ou sessão de Operador/Administrador |
| Sim | Não | Somente sessão de Operador/Administrador |
| Sim | Sim | Token válido, ou sessão de Operador/Administrador |

Envie o token em `X-OpenShield-Ingest-Token` ou em `Authorization: Bearer <token>`. Se o login for exigido, roteadores e scripts precisam do token.

As respostas de ingestão contêm apenas o resultado do processamento. **Mudança incompatível**: o campo `state` foi removido. Para ler o workspace, use `GET /api/v1/state` com uma sessão.

### Limite de tentativas de login

Após 10 falhas em 5 minutos, o OpenShield recusa novos logins do mesmo endereço IP com `429` (`TOO_MANY_ATTEMPTS`), mesmo com a senha correta, até o fim dos 5 minutos contados desde a primeira falha. Sessões abertas continuam funcionando. Reiniciar o OpenShield zera a contagem.

Atrás de um proxy reverso, todos os acessos chegam com o IP do proxy e compartilham o mesmo limite.

### Requisições de outros sites

Requisições de alteração em `/api` são recusadas com `403` (`CROSS_ORIGIN`) quando o cabeçalho `Origin` não corresponde ao `Host` nem a `APP_URL`. Scripts que não enviam `Origin` continuam funcionando.
