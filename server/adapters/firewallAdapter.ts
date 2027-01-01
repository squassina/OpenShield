import { isIP } from 'node:net';
import type {
  ActionExecution,
  GatewayEnforcementDetail,
  IntegrationAdapter,
} from '../../src/types/openshield.ts';
import { boundedFetchJson } from './httpClient.ts';
import { callUbus, normalizeIpAddress, openwrtLogin } from './openwrtAdapter.ts';

export interface FirewallEnforcementResult {
  enforcementMode: 'live' | 'simulated';
  ruleRef?: string;
  gatewayId?: string;
  detail: string;
  /** The rule works, but the user must know this. */
  warning?: string;
}

export interface FirewallRuleTarget {
  executionId: string;
  targetIp?: string;
  actionType: 'nftables_temp_drop' | 'isolate_iot_segment';
  persistentUci?: boolean;
}

export interface FirewallReconciliationSummary {
  checkedCount: number;
  reappliedExecutionIds: string[];
  details: string[];
  errors: string[];
}

const OPNSENSE_ALIAS_NAME = 'openshield_blocked';

export function assertValidIp(rawIp: string): { ip: string; family: 'ip' | 'ip6' } {
  const ip = canonicalIp(rawIp);
  const version = isIP(ip);
  if (version === 0 || ip.includes('%')) {
    throw new Error(`Endereço IP inválido para regra de firewall: "${rawIp}".`);
  }
  return { ip, family: version === 6 ? 'ip6' : 'ip' };
}

/** One spelling per address, so that equal addresses compare as equal. */
export function canonicalIp(raw: string): string {
  const ip = normalizeIpAddress(raw).toLowerCase();
  if (!ip.includes(':')) return ip;
  let canonical: string;
  try {
    canonical = new URL(`http://[${ip}]/`).hostname.slice(1, -1);
  } catch {
    return ip;
  }
  // The URL parser writes an IPv4-mapped address as two hexadecimal groups.
  const mapped = canonical.match(/^::ffff:([0-9a-f]+):([0-9a-f]+)$/);
  if (!mapped) return canonical;
  const [high, low] = [parseInt(mapped[1], 16), parseInt(mapped[2], 16)];
  return [high >> 8, high & 255, low >> 8, low & 255].join('.');
}

function isOpenWrtUbusAdapter(adapter: IntegrationAdapter): boolean {
  const url = (adapter.liveEndpointUrl || '').trim();
  if (!url) return false;
  if (adapter.kind !== 'openwrt-rpcd') return false;
  // Exclude FastAPI Node companion endpoints unless explicitly /ubus
  const isNodeOnly =
    !url.includes('/ubus') &&
    (url.includes('/api/v1') || url.includes(':8000') || url.includes('openshield-node'));
  return !isNodeOnly;
}

/** True for the gateways that accept firewall blocks. */
function canEnforce(adapter: IntegrationAdapter): boolean {
  return isOpenWrtUbusAdapter(adapter) || adapter.kind === 'opnsense-api' || adapter.kind === 'mikrotik-rest';
}

function resolveOpenWrtUbusUrl(endpointUrl: string): string {
  const trimmed = endpointUrl.trim();
  return trimmed.includes('/ubus') ? trimmed : `${trimmed.replace(/\/+$/, '')}/ubus`;
}

export function selectLiveGatewayAdapters(
  integrations: IntegrationAdapter[],
  preferredSiteId?: string,
): IntegrationAdapter[] {
  const candidates = integrations.filter(
    (i) =>
      i.mode === 'live' &&
      Boolean(i.liveEndpointUrl?.trim()) &&
      canEnforce(i),
  );

  if (preferredSiteId) {
    const siteMatched = candidates.filter((c) => c.siteId === preferredSiteId);
    if (siteMatched.length > 0) {
      return siteMatched;
    }
  }

  return candidates;
}

function formatOpenWrtFirewallDiagnostic(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg.includes('código 6') || /access denied/i.test(msg)) {
    return `OpenWrt rpcd recusou acesso de firewall (${msg}). Instale a ACL /usr/share/rpcd/acl.d/openshield-fw.json permitindo file.exec para nft/uci.`;
  }
  return msg;
}

async function ensureOpenWrtTableAndChains(
  ubusUrl: string,
  token: string,
): Promise<void> {
  // Creates isolated table `inet openshield` with priority -5 (never touches fw4 table)
  for (const params of [
    ['add', 'table', 'inet', 'openshield'],
    ['add', 'chain', 'inet', 'openshield', 'input', '{ type filter hook input priority -5; policy accept; }'],
    ['add', 'chain', 'inet', 'openshield', 'forward', '{ type filter hook forward priority -5; policy accept; }'],
  ]) {
    const res = await runOpenWrtCommand(ubusUrl, token, 'nft', params);
    if (res.code !== 0) throw commandError(`nft ${params.slice(0, 5).join(' ')}`, res);
  }
}

async function applyOpenWrtUciPersistence(
  ubusUrl: string,
  token: string,
  executionId: string,
  ip: string,
  family: 'ip' | 'ip6',
): Promise<{ section: string; warning?: string }> {
  const section = `openshield_${executionId.replace(/[^a-zA-Z0-9_]/g, '_')}`;
  const cmds: Array<[string, string[]]> = [
    ['uci', ['set', `firewall.${section}=rule`]],
    ['uci', ['set', `firewall.${section}.name=${section}`]],
    ['uci', ['set', `firewall.${section}.src=*`]],
    ['uci', ['set', `firewall.${section}.src_ip=${ip}`]],
    ['uci', ['set', `firewall.${section}.family=${family === 'ip6' ? 'ipv6' : 'ipv4'}`]],
    ['uci', ['set', `firewall.${section}.proto=all`]],
    ['uci', ['set', `firewall.${section}.target=DROP`]],
    ['uci', ['set', `firewall.${section}.enabled=1`]],
    ['uci', ['commit', 'firewall']],
  ];
  for (const [command, params] of cmds) {
    const res = await runOpenWrtCommand(ubusUrl, token, command, params);
    if (res.code !== 0) throw commandError(`UCI persistência em ${params.join(' ')}`, res);
  }
  let reason = 'a regra não aparece no firewall em execução';
  try {
    const reload = await runOpenWrtCommand(ubusUrl, token, '/etc/init.d/firewall', ['reload']);
    if (reload.code !== 0) reason = commandError('reload', reload).message;
  } catch (err) {
    reason = err instanceof Error ? err.message : 'erro desconhecido';
  }
  // A slow reload can exceed the time limit and still work, so the listing decides.
  const loaded = await listNftTable(ubusUrl, token, 'fw4').catch((err: unknown) => {
    reason = err instanceof Error ? err.message : 'erro desconhecido';
    return '';
  });
  if (loaded.includes(section)) return { section };
  return {
    section,
    warning: `O bloqueio está ativo e a regra UCI firewall.${section} foi salva, mas o firewall do roteador não a carregou (${reason}).`,
  };
}

type ShellResult = { code: unknown; stdout: string; stderr: string };

async function runOpenWrtCommand(
  ubusUrl: string,
  token: string,
  command: string,
  params: string[],
): Promise<ShellResult> {
  const res = await callUbus(ubusUrl, token, 'file', 'exec', { command, params });
  return {
    code: res.code,
    stdout: typeof res.stdout === 'string' ? res.stdout : '',
    stderr: typeof res.stderr === 'string' ? res.stderr.trim() : '',
  };
}

function commandError(label: string, res: ShellResult): Error {
  return new Error(`${label} falhou (código ${res.code ?? 'ausente'})${res.stderr ? `: ${res.stderr}` : ''}`);
}

/** Lists one nftables table. A missing table is empty, and any other error throws. */
async function listNftTable(ubusUrl: string, token: string, table: string, flags: string[] = []): Promise<string> {
  const res = await runOpenWrtCommand(ubusUrl, token, 'nft', [...flags, 'list', 'table', 'inet', table]);
  if (res.code === 0) return res.stdout;
  if (/No such file or directory/i.test(res.stderr)) return '';
  throw commandError(`Leitura da tabela nftables inet ${table}`, res);
}

async function hasUciSection(ubusUrl: string, token: string, section: string): Promise<boolean> {
  const res = await runOpenWrtCommand(ubusUrl, token, 'uci', ['get', `firewall.${section}`]);
  if (res.code === 0) return true;
  if (/Entry not found/i.test(res.stderr)) return false;
  throw commandError('Leitura da regra UCI', res);
}

async function removeOpenWrtUciPersistence(
  ubusUrl: string,
  token: string,
  executionId: string,
): Promise<void> {
  const section = `openshield_${executionId.replace(/[^a-zA-Z0-9_]/g, '_')}`;
  if (await hasUciSection(ubusUrl, token, section)) {
    const del = await runOpenWrtCommand(ubusUrl, token, 'uci', ['delete', `firewall.${section}`]);
    if (del.code !== 0) throw commandError('Remoção da regra UCI', del);
  }
  // Always commit: an earlier attempt may have deleted the rule and then failed here.
  const commit = await runOpenWrtCommand(ubusUrl, token, 'uci', ['commit', 'firewall']);
  if (commit.code !== 0) throw commandError('uci commit firewall', commit);
  if (await hasUciSection(ubusUrl, token, section)) {
    throw new Error(`A regra UCI firewall.${section} ainda existe.`);
  }

  // The running firewall keeps a deleted UCI rule until it reloads.
  if ((await listNftTable(ubusUrl, token, 'fw4')).includes(section)) {
    // A slow reload can exceed the time limit and still work, so only the listing decides.
    await runOpenWrtCommand(ubusUrl, token, '/etc/init.d/firewall', ['reload']).catch(() => undefined);
    if ((await listNftTable(ubusUrl, token, 'fw4')).includes(section)) {
      throw new Error(`A regra ${section} continua ativa no firewall; o reload não foi concluído.`);
    }
  }
}

async function listOpenWrtRulesetStdout(
  adapter: IntegrationAdapter,
  credentials: { username?: string; secret?: string },
): Promise<string> {
  const ubusUrl = resolveOpenWrtUbusUrl(adapter.liveEndpointUrl);
  const username = credentials.username || '';
  const password = credentials.secret || '';
  if (!username || !password) {
    throw new Error(`Credenciais ubus ausentes para ${adapter.name}.`);
  }
  const token = await openwrtLogin(ubusUrl, username, password);
  return listNftTable(ubusUrl, token, 'openshield', ['-a']);
}

interface OpenWrtRuleHandle {
  chain: string;
  handle: string;
  drops: boolean;
}

const openWrtChains = (actionType: string) =>
  actionType === 'nftables_temp_drop' ? ['input', 'forward'] : ['forward'];

/** The chains that should drop the traffic of this block, but do not. */
function missingOpenWrtChains(handles: OpenWrtRuleHandle[], actionType: string): string[] {
  return openWrtChains(actionType).filter((chain) => !handles.some((rule) => rule.chain === chain && rule.drops));
}

function parseOpenWrtHandlesFromStdout(
  stdout: string,
  executionId: string,
): { found: boolean; ruleRef?: string; handles: OpenWrtRuleHandle[] } {
  const tag = `openshield_${executionId}`;
  const handles: OpenWrtRuleHandle[] = [];

  let currentChain = 'forward';
  for (const line of stdout.split(/\r?\n/)) {
    const chainMatch = line.match(/^\s*chain\s+([a-zA-Z0-9_-]+)\s*\{/);
    if (chainMatch?.[1]) {
      currentChain = chainMatch[1];
      continue;
    }
    if (line.includes(tag)) {
      const handleMatch = line.match(/#\s*handle\s+(\d+)/);
      if (handleMatch?.[1]) {
        handles.push({ chain: currentChain, handle: handleMatch[1], drops: /\sdrop\s/.test(line) });
      }
    }
  }

  if (handles.length === 0 && !stdout.includes(tag)) {
    return { found: false, handles: [] };
  }

  const handleLabel = handles.map((h) => `${h.chain}#${h.handle}`).join(',');
  return {
    found: true,
    ruleRef: handleLabel ? `nft:inet/openshield:${handleLabel}` : `nft:inet/openshield:${tag}`,
    handles,
  };
}

async function verifyOpenWrtRule(
  adapter: IntegrationAdapter,
  executionId: string,
  credentials: { username?: string; secret?: string },
): Promise<ReturnType<typeof parseOpenWrtHandlesFromStdout>> {
  const stdout = await listOpenWrtRulesetStdout(adapter, credentials);
  return parseOpenWrtHandlesFromStdout(stdout, executionId);
}

async function applyOpenWrtRule(
  adapter: IntegrationAdapter,
  target: FirewallRuleTarget,
  credentials: { username?: string; secret?: string },
): Promise<FirewallEnforcementResult> {
  if (!target.targetIp) throw new Error('Bloqueio sem IP alvo.');

  const ubusUrl = resolveOpenWrtUbusUrl(adapter.liveEndpointUrl);
  const username = credentials.username || '';
  const password = credentials.secret || '';
  if (!username || !password) {
    throw new Error(
      `Credenciais ubus ausentes para ${adapter.name}. Configure usuário e senha em Configurações.`,
    );
  }

  const { ip, family } = assertValidIp(target.targetIp);
  const commentTag = `openshield_${target.executionId}`;

  try {
    const token = await openwrtLogin(ubusUrl, username, password);
    await ensureOpenWrtTableAndChains(ubusUrl, token);

    // After a partial loss, only the missing rules are added.
    const current = parseOpenWrtHandlesFromStdout(
      await listNftTable(ubusUrl, token, 'openshield', ['-a']),
      target.executionId,
    );
    for (const chain of missingOpenWrtChains(current.handles, target.actionType)) {
      const rule = [family, 'saddr', ip, 'counter', 'drop', 'comment', `"${commentTag}"`];
      const res = await runOpenWrtCommand(ubusUrl, token, 'nft', ['add', 'rule', 'inet', 'openshield', chain, ...rule]);
      if (res.code !== 0) throw commandError(`nft add rule em ${chain}`, res);
    }

    let uciSuffix = '';
    let warning: string | undefined;
    if (target.persistentUci) {
      const uci = await applyOpenWrtUciPersistence(ubusUrl, token, target.executionId, ip, family);
      uciSuffix = ` + UCI firewall.${uci.section}`;
      warning = uci.warning;
    }

    const verify = await verifyOpenWrtRule(adapter, target.executionId, credentials);
    const missing = missingOpenWrtChains(verify.handles, target.actionType);
    if (missing.length > 0) {
      throw new Error(
        `Regra ${commentTag} não apareceu na listagem nftables de verificação (${adapter.name}: ${missing.join(', ')}).`,
      );
    }

    const ruleRef = verify.ruleRef || `nft:inet/openshield:${commentTag}`;
    return {
      enforcementMode: 'live',
      gatewayId: adapter.id,
      ruleRef,
      detail: `Bloqueio real aplicado em ${adapter.name} (${ruleRef}${uciSuffix}) e verificado via nft -a list.`,
      warning,
    };
  } catch (err) {
    throw new Error(formatOpenWrtFirewallDiagnostic(err));
  }
}

async function rollbackOpenWrtRule(
  adapter: IntegrationAdapter,
  executionId: string,
  credentials: { username?: string; secret?: string },
  persistentUci?: boolean,
): Promise<FirewallEnforcementResult> {
  const ubusUrl = resolveOpenWrtUbusUrl(adapter.liveEndpointUrl);
  const username = credentials.username || '';
  const password = credentials.secret || '';
  if (!username || !password) {
    throw new Error(`Credenciais ubus ausentes para rollback em ${adapter.name}.`);
  }

  try {
    const token = await openwrtLogin(ubusUrl, username, password);
    // Older blocks may not say whether a saved rule was written, so only an explicit `false` skips it.
    if (persistentUci !== false) {
      await removeOpenWrtUciPersistence(ubusUrl, token, executionId);
    }

    const verify = await verifyOpenWrtRule(adapter, executionId, credentials);
    if (!verify.found) {
      return {
        enforcementMode: 'live',
        gatewayId: adapter.id,
        ruleRef: `nft:inet/openshield:openshield_${executionId}`,
        detail: `Remoção confirmada em ${adapter.name}: regra já não estava presente em inet openshield.`,
      };
    }

    for (const h of verify.handles) {
      const params = ['delete', 'rule', 'inet', 'openshield', h.chain, 'handle', h.handle];
      const del = await runOpenWrtCommand(ubusUrl, token, 'nft', params);
      if (del.code !== 0) throw commandError(`Remoção do handle ${h.chain}#${h.handle}`, del);
    }
    if ((await verifyOpenWrtRule(adapter, executionId, credentials)).found) {
      throw new Error(`A regra openshield_${executionId} ainda aparece em ${adapter.name}.`);
    }

    return {
      enforcementMode: 'live',
      gatewayId: adapter.id,
      ruleRef: verify.ruleRef,
      detail: `Remoção confirmada em ${adapter.name}: ${verify.handles.length} regra(s) nftables removida(s).`,
    };
  } catch (err) {
    throw new Error(formatOpenWrtFirewallDiagnostic(err));
  }
}

function buildOpnsenseAuthHeader(credentials: { username?: string; secret?: string }): Record<string, string> {
  const key = credentials.username || '';
  const secret = credentials.secret || '';
  if (!key || !secret) {
    throw new Error('API Key/Secret do OPNsense não configurados para aplicação de firewall.');
  }
  return {
    Authorization: `Basic ${Buffer.from(`${key}:${secret}`).toString('base64')}`,
  };
}

/**
 * True for an active rule that blocks everything from the alias. Before 26.7, OPNsense returns the rules of
 * its older screen with display names: `Block`, `IPv4`, and an empty text for both IP versions.
 */
function blocksOpnsenseAlias(rule: Record<string, unknown>, family: 'ip' | 'ip6'): boolean {
  const ipVersion = { '': 'inet46', ipv4: 'inet', ipv6: 'inet6' }[String(rule.ipprotocol).toLowerCase()] ?? rule.ipprotocol;
  return (
    rule.enabled === '1' &&
    ['block', 'reject'].includes(String(rule.action).toLowerCase()) &&
    // Without "quick", a later rule can allow the traffic. Older rules omit the field: only floating ones are then not quick.
    (rule.quick === undefined ? !rule.floating : rule.quick === '1') &&
    rule.direction !== 'out' &&
    (ipVersion === 'inet46' || ipVersion === (family === 'ip6' ? 'inet6' : 'inet')) &&
    ['', 'any'].includes(String(rule.protocol ?? '').toLowerCase()) &&
    String(rule.source_net).split(',').includes(OPNSENSE_ALIAS_NAME) &&
    (!rule.source_not || rule.source_not === '0') &&
    rule.destination_net === 'any' &&
    // A schedule turns the rule off without changing `enabled`. The others limit it to some packets.
    !rule.sched && !rule.tagged && !rule.tos && !rule.prio
  );
}

/** An address in the alias blocks nothing by itself, so a block needs a rule of the administrator that uses the alias. */
async function hasOpnsenseBlockRule(
  adapter: IntegrationAdapter,
  baseUrl: string,
  headers: Record<string, string>,
  family: 'ip' | 'ip6',
): Promise<boolean> {
  const res = await boundedFetchJson<{ rows?: Array<Record<string, unknown>> }>(
    // Before 26.7, OPNsense leaves out the rules of its older screen without `show_all`.
    `${baseUrl}/api/firewall/filter/search_rule?show_all=1`,
    { method: 'POST', headers, body: JSON.stringify({ searchPhrase: OPNSENSE_ALIAS_NAME }), timeoutMs: 5000 },
  );
  if (!res.ok || !Array.isArray(res.data?.rows)) {
    throw new Error(`OPNsense (${adapter.name}): não foi possível ler as regras de firewall (HTTP ${res.status}).`);
  }
  return res.data.rows.some((rule) => blocksOpnsenseAlias(rule, family));
}

/** Loads the saved rules and aliases into the firewall. Returns the reason if OPNsense did not. */
async function reloadOpnsenseFilter(baseUrl: string, headers: Record<string, string>): Promise<string | undefined> {
  const res = await boundedFetchJson<{ status?: string }>(`${baseUrl}/api/firewall/filter/apply`, {
    method: 'POST',
    headers,
    body: JSON.stringify({}),
    timeoutMs: 5000,
  });
  // OPNsense adds line breaks: "OK\n\n".
  const status = String(res.data?.status ?? 'sem resposta').trim();
  return res.ok && status === 'OK' ? undefined : `não recarregou o filtro (HTTP ${res.status}: ${status})`;
}

/** Ends open connections, which pf would otherwise keep. Returns a warning if that was not possible. */
async function killOpnsenseStates(
  baseUrl: string,
  headers: Record<string, string>,
  ip: string,
  family: 'ip' | 'ip6',
): Promise<string | undefined> {
  const post = <T>(path: string, body: Record<string, unknown>) =>
    boundedFetchJson<T>(`${baseUrl}/api/diagnostics/firewall/${path}`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      timeoutMs: 5000,
    });
  // shortcut: ends up to 100 IPv6 connections, one by one. More give a warning. Raise it if that happens in practice.
  const listStates = () =>
    post<{ total?: number; rows?: Array<{ id: string }> }>('query_states', { searchPhrase: ip, rowCount: 100 });

  let reason: string;
  try {
    let status: number;
    if (family === 'ip6') {
      // `kill_states` removes the colons from its filter, so it finds no IPv6 address, or other connections.
      const open = await listStates();
      for (const { id } of open.data?.rows ?? []) {
        await post(`del_state/${id.split('/').map(encodeURIComponent).join('/')}`, {});
      }
      const left = open.ok ? await listStates() : open;
      if (left.ok && left.data?.total === 0) return undefined;
      status = left.status;
      reason = left.ok ? `conexões restantes: ${left.data?.total ?? 'resposta vazia'}` : `HTTP ${status}`;
    } else {
      const res = await post<{ result?: string }>('kill_states', { filter: ip });
      if (res.ok && res.data?.result === 'ok') return undefined;
      status = res.status;
      reason = res.ok ? `resposta "${res.data?.result ?? 'vazia'}"` : `HTTP ${status}`;
    }
    if (status === 401 || status === 403) reason += ', verifique a permissão "Diagnostics: Show States"';
  } catch (err) {
    reason = err instanceof Error ? err.message : 'erro desconhecido';
  }
  // The rule already blocks new connections, so the block itself is kept.
  return `Conexões já abertas podem continuar, porque não foi possível encerrá-las (${reason}).`;
}

async function applyOpnsenseRule(
  adapter: IntegrationAdapter,
  target: FirewallRuleTarget,
  credentials: { username?: string; secret?: string },
): Promise<FirewallEnforcementResult> {
  if (!target.targetIp) throw new Error('Bloqueio sem IP alvo.');
  const { ip, family } = assertValidIp(target.targetIp);
  const baseUrl = adapter.liveEndpointUrl.replace(/\/api.*$/, '').replace(/\/+$/, '');
  const headers = buildOpnsenseAuthHeader(credentials);
  if (!(await hasOpnsenseBlockRule(adapter, baseUrl, headers, family))) {
    throw new Error(
      `OPNsense (${adapter.name}) não tem uma regra ativa que bloqueie ${family === 'ip6' ? 'IPv6' : 'IPv4'} com origem ${OPNSENSE_ALIAS_NAME}, qualquer protocolo, qualquer destino, a opção "Quick" ligada e sem agenda ou outro filtro. Crie a regra descrita no manual.`,
    );
  }

  const addRes = await boundedFetchJson<{ status?: string }>(
    `${baseUrl}/api/firewall/alias_util/add/${OPNSENSE_ALIAS_NAME}`,
    {
      method: 'POST',
      headers,
      body: JSON.stringify({ address: ip }),
      timeoutMs: 5000,
    },
  );
  if (!addRes.ok || (addRes.data.status && addRes.data.status !== 'done')) {
    throw new Error(
      `OPNsense (${adapter.name}) recusou adição ao alias ${OPNSENSE_ALIAS_NAME} (HTTP ${addRes.status}).`,
    );
  }

  const notReloaded = await reloadOpnsenseFilter(baseUrl, headers);
  if (notReloaded) throw new Error(`OPNsense (${adapter.name}) ${notReloaded}.`);

  if (!(await listOpnsenseAliasIps(adapter, credentials)).has(ip)) {
    throw new Error(`${ip} não aparece no alias ${OPNSENSE_ALIAS_NAME} de ${adapter.name}.`);
  }

  return {
    enforcementMode: 'live',
    gatewayId: adapter.id,
    ruleRef: `opnsense:alias/${OPNSENSE_ALIAS_NAME}:${ip}`,
    detail: `Bloqueio real aplicado em ${adapter.name} (alias ${OPNSENSE_ALIAS_NAME} -> ${ip}) e filtro recarregado.`,
    warning: await killOpnsenseStates(baseUrl, headers, ip, family),
  };
}

async function listOpnsenseAliasIps(
  adapter: IntegrationAdapter,
  credentials: { username?: string; secret?: string },
): Promise<Set<string>> {
  const baseUrl = adapter.liveEndpointUrl.replace(/\/api.*$/, '').replace(/\/+$/, '');
  const headers = buildOpnsenseAuthHeader(credentials);
  const listRes = await boundedFetchJson<{ total?: number; rows?: Array<{ ip?: string; address?: string }> }>(
    `${baseUrl}/api/firewall/alias_util/list/${OPNSENSE_ALIAS_NAME}`,
    {
      method: 'GET',
      headers,
      timeoutMs: 5000,
    },
  );
  const rows = listRes.data?.rows;
  if (!listRes.ok || !Array.isArray(rows) || Number(listRes.data.total ?? 0) > rows.length) {
    throw new Error(`OPNsense (${adapter.name}): não foi possível ler o alias ${OPNSENSE_ALIAS_NAME} (HTTP ${listRes.status}).`);
  }
  return new Set(rows.map((row) => canonicalIp(String(row.ip ?? row.address ?? ''))));
}

async function rollbackOpnsenseRule(
  adapter: IntegrationAdapter,
  targetIp: string | undefined,
  credentials: { username?: string; secret?: string },
): Promise<FirewallEnforcementResult> {
  if (!targetIp) {
    throw new Error('Bloqueio sem IP alvo registrado; a remoção não pode ser confirmada.');
  }
  const { ip } = assertValidIp(targetIp);
  const baseUrl = adapter.liveEndpointUrl.replace(/\/api.*$/, '').replace(/\/+$/, '');
  const headers = buildOpnsenseAuthHeader(credentials);

  const delRes = await boundedFetchJson<{ status?: string }>(
    `${baseUrl}/api/firewall/alias_util/delete/${OPNSENSE_ALIAS_NAME}`,
    {
      method: 'POST',
      headers,
      body: JSON.stringify({ address: ip }),
      timeoutMs: 5000,
    },
  );
  if (!delRes.ok || delRes.data?.status !== 'done') {
    throw new Error(
      `OPNsense (${adapter.name}) falhou ao remover ${ip} do alias ${OPNSENSE_ALIAS_NAME} (HTTP ${delRes.status}).`,
    );
  }

  // The address leaves the alias at once, so the listing decides if it is removed.
  const notReloaded = await reloadOpnsenseFilter(baseUrl, headers);

  if ((await listOpnsenseAliasIps(adapter, credentials)).has(canonicalIp(ip))) {
    throw new Error(`${ip} ainda aparece no alias ${OPNSENSE_ALIAS_NAME} de ${adapter.name}.`);
  }

  return {
    enforcementMode: 'live',
    gatewayId: adapter.id,
    ruleRef: `opnsense:alias/${OPNSENSE_ALIAS_NAME}:${ip}`,
    detail: `Remoção confirmada em ${adapter.name}: ${ip} não está mais em ${OPNSENSE_ALIAS_NAME}.${notReloaded ? ` Aviso: o OPNsense ${notReloaded}.` : ''}`,
  };
}

interface MikrotikRule {
  '.id': string;
  /** RouterOS sends booleans as text, and leaves out `disabled` when it is false. */
  disabled?: string;
  invalid?: string;
  dynamic?: string;
  chain?: string;
  action?: string;
  'src-address'?: string;
}

/** True if the rule still drops everything from this address. RouterOS adds `/128` to an IPv6 address. */
const dropsMikrotikTraffic = (rule: MikrotikRule, targetIp: string) =>
  rule.disabled !== 'true' &&
  rule.invalid !== 'true' &&
  rule.chain === 'prerouting' &&
  rule.action === 'drop' &&
  canonicalIp((rule['src-address'] ?? '').replace(/\/(32|128)$/, '')) === canonicalIp(targetIp);

/** Address of the RouterOS v7 REST API. The saved address can be only the router, or any path on it. */
const mikrotikRestUrl = (endpoint: string) => `${new URL(endpoint.trim()).origin}/rest`;

/** The request that shows if an OPNsense or MikroTik gateway works. Pass no credential for a new destination. */
export function gatewayStatusRequest(
  kind: string,
  endpoint: string,
  { username, secret }: { username?: string; secret?: string },
): { url: string; headers: Record<string, string> } {
  return {
    url: kind === 'mikrotik-rest' ? `${mikrotikRestUrl(endpoint)}/system/resource` : endpoint,
    headers:
      username && secret ? { Authorization: `Basic ${Buffer.from(`${username}:${secret}`).toString('base64')}` } : {},
  };
}

/** Calls the table of raw rules. They run before connection tracking, so they also stop open connections. */
async function mikrotikRaw<T>(
  adapter: IntegrationAdapter,
  credentials: { username?: string; secret?: string },
  family: 'ip' | 'ip6',
  method: 'GET' | 'PUT' | 'DELETE',
  path: string,
  body?: Record<string, string>,
): Promise<T> {
  const { username, secret } = credentials;
  if (!username || !secret) throw new Error(`Usuário e senha da API ausentes para ${adapter.name}.`);
  const res = await boundedFetchJson<T & { detail?: string; message?: string }>(
    `${mikrotikRestUrl(adapter.liveEndpointUrl)}/${family === 'ip6' ? 'ipv6' : 'ip'}/firewall/raw${path}`,
    {
      method,
      headers: { Authorization: `Basic ${Buffer.from(`${username}:${secret}`).toString('base64')}` },
      body: body && JSON.stringify(body),
      timeoutMs: 5000,
    },
  );
  // Another request may have deleted the rule first. The caller always lists the rules afterwards.
  if (!res.ok && !(method === 'DELETE' && res.status === 404)) {
    throw new Error(
      `MikroTik (${adapter.name}) recusou a operação (HTTP ${res.status}: ${res.data?.detail ?? res.data?.message ?? 'sem detalhe'}). O usuário precisa das políticas read, write, api e rest-api.`,
    );
  }
  return res.data;
}

async function listMikrotikRules(
  adapter: IntegrationAdapter,
  executionId: string,
  targetIp: string | undefined,
  credentials: { username?: string; secret?: string },
): Promise<MikrotikRule[]> {
  if (!targetIp) throw new Error('Bloqueio sem IP alvo registrado; a regra não pode ser consultada.');
  const { family } = assertValidIp(targetIp);
  const comment = encodeURIComponent(`openshield_${executionId}`);
  const rules = await mikrotikRaw<MikrotikRule[]>(adapter, credentials, family, 'GET', `?comment=${comment}`);
  if (!Array.isArray(rules)) throw new Error(`MikroTik (${adapter.name}): resposta inesperada ao listar as regras.`);
  return rules;
}

async function applyMikrotikRule(
  adapter: IntegrationAdapter,
  target: FirewallRuleTarget,
  credentials: { username?: string; secret?: string },
): Promise<FirewallEnforcementResult> {
  if (!target.targetIp) throw new Error('Bloqueio sem IP alvo.');
  const { ip, family } = assertValidIp(target.targetIp);
  const addRule = async () => {
    const existing = await mikrotikRaw<MikrotikRule[]>(adapter, credentials, family, 'GET', '?.proplist=.id,dynamic');
    // The first matching rule wins, so the block goes before the rules of the owner.
    const first = Array.isArray(existing) ? existing.find((rule) => rule.dynamic !== 'true') : undefined;
    await mikrotikRaw(adapter, credentials, family, 'PUT', '', {
      chain: 'prerouting',
      'src-address': ip,
      action: 'drop',
      comment: `openshield_${target.executionId}`,
      ...(first ? { 'place-before': first['.id'] } : {}),
    });
  };
  await addRule().catch((err: unknown) => {
    // The first rule was deleted after it was listed, for example with another block. RouterOS added nothing.
    if (err instanceof Error && err.message.includes('place-before')) return addRule();
    throw err;
  });

  const rule = (await listMikrotikRules(adapter, target.executionId, ip, credentials)).find((candidate) =>
    dropsMikrotikTraffic(candidate, ip),
  );
  if (!rule) throw new Error(`A regra openshield_${target.executionId} não está ativa em ${adapter.name}.`);
  return {
    enforcementMode: 'live',
    gatewayId: adapter.id,
    ruleRef: `mikrotik:${family === 'ip6' ? 'ipv6' : 'ip'}/firewall/raw:${rule['.id']}`,
    detail: `Bloqueio real aplicado em ${adapter.name} (raw prerouting, origem ${ip}).`,
  };
}

async function rollbackMikrotikRule(
  adapter: IntegrationAdapter,
  executionId: string,
  targetIp: string | undefined,
  credentials: { username?: string; secret?: string },
): Promise<FirewallEnforcementResult> {
  const rules = await listMikrotikRules(adapter, executionId, targetIp, credentials);
  const { family } = assertValidIp(targetIp ?? '');
  for (const rule of rules) {
    await mikrotikRaw(adapter, credentials, family, 'DELETE', `/${encodeURIComponent(rule['.id'])}`);
  }
  if ((await listMikrotikRules(adapter, executionId, targetIp, credentials)).length > 0) {
    throw new Error(`A regra openshield_${executionId} ainda aparece em ${adapter.name}.`);
  }
  return {
    enforcementMode: 'live',
    gatewayId: adapter.id,
    detail: `Remoção confirmada em ${adapter.name}: ${rules.length} regra(s) removida(s).`,
  };
}

function applyRule(
  adapter: IntegrationAdapter,
  target: FirewallRuleTarget,
  credentials: { username?: string; secret?: string },
): Promise<FirewallEnforcementResult> {
  if (adapter.kind === 'openwrt-rpcd') return applyOpenWrtRule(adapter, target, credentials);
  if (adapter.kind === 'mikrotik-rest') return applyMikrotikRule(adapter, target, credentials);
  return applyOpnsenseRule(adapter, target, credentials);
}

/**
 * Applies a rule on every given gateway, and returns one result per gateway.
 * `failed` does not prove that no rule exists, because a reply can be lost.
 */
export async function applyFirewallRuleLive(
  gateways: IntegrationAdapter[],
  target: FirewallRuleTarget,
  getCredential: (integrationId: string) => { username?: string; secret?: string } | null,
): Promise<GatewayEnforcementDetail[]> {
  return Promise.all(
    gateways.map(async (gw): Promise<GatewayEnforcementDetail> => {
      const base = { gatewayId: gw.id, gatewayName: gw.name, enforcementMode: 'live' } as const;
      const creds = getCredential(gw.id) ?? {};
      try {
        const res = await applyRule(gw, target, creds);
        return { ...base, status: 'applied', ruleRef: res.ruleRef, detail: res.detail, warning: res.warning };
      } catch (err) {
        return { ...base, status: 'failed', detail: err instanceof Error ? err.message : 'Falha desconhecida no gateway.' };
      }
    }),
  );
}

/**
 * Removes a block from every recorded gateway that has not confirmed its removal yet.
 * Returns one result per recorded gateway. Only `rolled_back` means that the rule is gone.
 */
export async function rollbackFirewallRuleLive(
  integrations: IntegrationAdapter[],
  params: {
    executionId: string;
    targetIp?: string;
    persistentUci?: boolean;
    gatewayResults: GatewayEnforcementDetail[];
  },
  getCredential: (integrationId: string) => { username?: string; secret?: string } | null,
): Promise<GatewayEnforcementDetail[]> {
  const gateways = selectLiveGatewayAdapters(integrations);
  return Promise.all(
    params.gatewayResults.map(async (previous): Promise<GatewayEnforcementDetail> => {
      if (previous.status === 'rolled_back') return previous;
      try {
        const gw = gateways.find((candidate) => candidate.id === previous.gatewayId);
        if (!gw) throw new Error('Gateway não está mais configurado em modo API Real.');
        const creds = getCredential(gw.id) ?? {};
        const res =
          gw.kind === 'openwrt-rpcd'
            ? await rollbackOpenWrtRule(gw, params.executionId, creds, params.persistentUci)
            : gw.kind === 'mikrotik-rest'
              ? await rollbackMikrotikRule(gw, params.executionId, params.targetIp, creds)
              : await rollbackOpnsenseRule(gw, params.targetIp, creds);
        return { ...previous, enforcementMode: 'live', status: 'rolled_back', detail: res.detail };
      } catch (err) {
        const detail = err instanceof Error ? err.message : 'Falha na remoção.';
        return { ...previous, enforcementMode: 'live', status: 'failed', detail };
      }
    }),
  );
}

export async function reconcileGatewayFirewallRulesLive(
  adapter: IntegrationAdapter,
  activeExecutions: ActionExecution[],
  getCredential: (integrationId: string) => { username?: string; secret?: string } | null,
  persistentUciDefault = false,
  /** Lets the caller know that a rule may appear until `run` finishes. */
  whileApplying: <T>(executionId: string, run: () => Promise<T>) => Promise<T> = (_id, run) => run(),
): Promise<FirewallReconciliationSummary> {
  const summary: FirewallReconciliationSummary = {
    checkedCount: 0,
    reappliedExecutionIds: [],
    details: [],
    errors: [],
  };

  if (
    adapter.mode !== 'live' ||
    !adapter.liveEndpointUrl?.trim() ||
    !canEnforce(adapter)
  ) {
    return summary;
  }

  const isActive = (exec: ActionExecution) =>
    (exec.status === 'active' || exec.status === 'verified') &&
    (!exec.expiresAt || Date.parse(exec.expiresAt) > Date.now());
  const candidates = activeExecutions.filter((exec) => {
    if (!isActive(exec) || exec.enforcementMode !== 'live' || !exec.targetIp) return false;
    if (exec.actionType !== 'nftables_temp_drop' && exec.actionType !== 'isolate_iot_segment') {
      return false;
    }
    // A gateway that never confirmed the rule must not receive it from a resync.
    const recorded = exec.gatewayResults?.find((g) => g.gatewayId === adapter.id);
    return recorded !== undefined && recorded.status !== 'pending';
  });

  if (candidates.length === 0) {
    return summary;
  }

  const creds = getCredential(adapter.id) ?? {};
  summary.checkedCount = candidates.length;

  let isPresent: (exec: ActionExecution) => boolean;
  try {
    if (adapter.kind === 'openwrt-rpcd') {
      const stdout = await listOpenWrtRulesetStdout(adapter, creds);
      isPresent = (exec) =>
        missingOpenWrtChains(parseOpenWrtHandlesFromStdout(stdout, exec.id).handles, exec.actionType).length === 0;
    } else if (adapter.kind === 'mikrotik-rest') {
      const missing = new Set<string>();
      for (const exec of candidates) {
        try {
          const rules = await listMikrotikRules(adapter, exec.id, exec.targetIp, creds);
          if (!rules.some((rule) => dropsMikrotikTraffic(rule, exec.targetIp ?? ''))) missing.add(exec.id);
        } catch (err) {
          // IPv6 can be off on the router, which must not stop the IPv4 blocks.
          summary.errors.push(`${exec.id} (${adapter.name}): ${err instanceof Error ? err.message : 'erro ao consultar a regra'}`);
        }
      }
      isPresent = (exec) => !missing.has(exec.id);
    } else {
      const aliasIps = await listOpnsenseAliasIps(adapter, creds);
      const baseUrl = adapter.liveEndpointUrl.replace(/\/api.*$/, '').replace(/\/+$/, '');
      const familyOf = (exec: ActionExecution) => assertValidIp(exec.targetIp ?? '').family;
      const blocked = new Set<string>();
      for (const family of new Set(candidates.map(familyOf))) {
        if (await hasOpnsenseBlockRule(adapter, baseUrl, buildOpnsenseAuthHeader(creds), family)) blocked.add(family);
      }
      // Without the rule, the new attempt below fails and tells the user what is missing.
      isPresent = (exec) => aliasIps.has(canonicalIp(exec.targetIp ?? '')) && blocked.has(familyOf(exec));
    }
  } catch (err) {
    summary.errors.push(
      `${adapter.name}: ${err instanceof Error ? err.message : 'erro ao consultar regras do gateway'}`,
    );
    return summary;
  }

  const updateResult = (exec: ActionExecution, patch: Partial<GatewayEnforcementDetail>) => {
    exec.gatewayResults = exec.gatewayResults?.map((g) =>
      g.gatewayId === adapter.id ? { ...g, ...patch } : g,
    );
  };

  for (const exec of candidates) {
    // The block may have ended while the gateway was being read.
    if (isPresent(exec) || !isActive(exec)) continue;

    const target: FirewallRuleTarget = {
      executionId: exec.id,
      targetIp: exec.targetIp,
      actionType: exec.actionType as FirewallRuleTarget['actionType'],
      persistentUci: exec.persistentUci ?? persistentUciDefault,
    };
    try {
      const reapplied = await whileApplying(exec.id, () =>
        applyRule(adapter, target, creds),
      );
      if (!isActive(exec)) throw new Error('O bloqueio terminou durante a reaplicação.');

      summary.reappliedExecutionIds.push(exec.id);
      summary.details.push(
        `${exec.id} (${exec.targetIp}) reaplicado em ${adapter.name} (${reapplied.ruleRef ?? 'ok'})`,
      );
      exec.reconciledAt = new Date().toISOString();
      exec.ruleRef = reapplied.ruleRef ?? exec.ruleRef;
      exec.verificationDetail = `${exec.verificationDetail} · Reconciliado em ${adapter.name} (${reapplied.ruleRef ?? 'ok'}).${reapplied.warning ? ` Atenção: ${reapplied.warning}` : ''}`;
      updateResult(exec, {
        status: 'reconciled',
        ruleRef: reapplied.ruleRef,
        detail: reapplied.detail,
        warning: reapplied.warning,
      });
    } catch (err) {
      const detail = err instanceof Error ? err.message : 'falha ao reaplicar';
      summary.errors.push(`${exec.id} (${adapter.name}): ${detail}`);
      // The rule may exist now, so an earlier confirmation from this gateway no longer counts.
      if (!isActive(exec)) updateResult(exec, { status: 'failed', detail });
    }
  }

  return summary;
}
