# Segurança

O OpenShield armazena credenciais da sua rede e pode alterar regras de firewall. Por isso, relatos de segurança são importantes.

[English version](SECURITY.md) · **Português (Brasil)**

**Reporte uma vulnerabilidade** pelo [canal privado de comunicação de vulnerabilidades](https://github.com/squassina/OpenShield/security/advisories/new). Não abra uma issue pública. Não inclua endereços IP reais, nomes de dispositivos ou credenciais.

Apenas a versão mais recente de `master` recebe correções.

## Antes de executar

- Execute somente em uma rede local confiável. Nunca exponha o sistema à internet.
- Crie um administrador. Até que isso seja feito, qualquer pessoa na sua rede poderá utilizar o painel.
- O serviço Python responde por HTTP sem criptografia e rejeita dados sem um token.
- Mantenha a chave de credenciais separada do banco de dados. O [manual](docs/MANUAL.md#chave-das-credenciais) explica como fazer isso.

## O que foi testado

Bloqueios foram aplicados e removidos no OpenWrt 25.12.6 em uma máquina virtual e no AdGuard Home e Pi-hole em contêineres. OPNsense, roteadores físicos e o descarte efetivo de tráfego não foram verificados.
