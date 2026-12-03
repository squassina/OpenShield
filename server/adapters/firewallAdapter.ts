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
  gatewayResults?: GatewayEnforcementDetail[];
  detail: string;
}

export interface FirewallRuleTarget {
  executionId: string;
  targetIp?: string;
  actionType: 'nftables_temp_drop' | 'isolate_iot_segment';
  persistentUci?: boolean;
  targetGatewayIds?: string[];
}

export interface FirewallReconciliationSummary {
  checkedCount: number;
  reappliedExecutionIds: string[];
  details: string[];
  errors: string[];
}

const IPV4_EXACT = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_EXACT = /^[0-9a-fA-F:]{3,45}$/;
const OPNSENSE_ALIAS_NAME = 'openshield_blocked';

export function assertValidIp(rawIp: string): { ip: string; family: 'ip' | 'ip6' } {
  const clean = normalizeIpAddress(rawIp);
  if (IPV4_EXACT.test(clean)) {
    const octets = clean.split('.').map(Number);
    if (octets.every((o) => Number.isInteger(o) && o >= 0 && o <= 255)) {
      return { ip: clean, family: 'ip' };
    }
  }
  if (IPV6_EXACT.test(clean) && clean.includes(':')) {
    return { ip: clean, family: 'ip6' };
  }
  throw new Error(`Endereço IP inválido para regra de firewall: "${rawIp}".`);
}

/** One spelling per address, so that equal IPv6 addresses compare as equal. */
export function canonicalIp(raw: string): string {
  const ip = normalizeIpAddress(raw).toLowerCase();
  if (!ip.includes(':')) return ip;
  try {
    return new URL(`http://[${ip}]/`).hostname.slice(1, -1);
  } catch {
    return ip;
  }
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

function resolveOpenWrtUbusUrl(endpointUrl: string): string {
  const trimmed = endpointUrl.trim();
  return trimmed.includes('/ubus') ? trimmed : `${trimmed.replace(/\/+$/, '')}/ubus`;
}

export function selectLiveGatewayAdapters(
  integrations: IntegrationAdapter[],
  preferredSiteId?: string,
  targetGatewayIds?: string[],
): IntegrationAdapter[] {
  const candidates = integrations.filter(
    (i) =>
      i.mode === 'live' &&
      Boolean(i.liveEndpointUrl?.trim()) &&
      (isOpenWrtUbusAdapter(i) || i.kind === 'opnsense-api'),
  );

  if (targetGatewayIds && targetGatewayIds.length > 0) {
    const wanted = new Set(targetGatewayIds);
    const targeted = candidates.filter((c) => wanted.has(c.id));
    if (targeted.length > 0) return targeted;
  }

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
  await callUbus(ubusUrl, token, 'file', 'exec', {
    command: 'nft',
    params: ['add', 'table', 'inet', 'openshield'],
  });
  await callUbus(ubusUrl, token, 'file', 'exec', {
    command: 'nft',
    params: [
      'add',
      'chain',
      'inet',
      'openshield',
      'input',
      '{ type filter hook input priority -5; policy accept; }',
    ],
  });
  await callUbus(ubusUrl, token, 'file', 'exec', {
    command: 'nft',
    params: [
      'add',
      'chain',
      'inet',
      'openshield',
      'forward',
      '{ type filter hook forward priority -5; policy accept; }',
    ],
  });
}

async function applyOpenWrtUciPersistence(
  ubusUrl: string,
  token: string,
  executionId: string,
  ip: string,
  family: 'ip' | 'ip6',
): Promise<string> {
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
    const res = await callUbus(ubusUrl, token, 'file', 'exec', { command, params });
    if (typeof res.code === 'number' && res.code !== 0) {
      throw new Error(`UCI persistência falhou em ${params.join(' ')} (código ${res.code})`);
    }
  }
  await callUbus(ubusUrl, token, 'file', 'exec', {
    command: '/etc/init.d/firewall',
    params: ['reload'],
  }).catch(() => undefined);
  return section;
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
  const username = credentials.username || process.env.OPENSHIELD_OPENWRT_USERNAME || '';
  const password = credentials.secret || process.env.OPENSHIELD_OPENWRT_PASSWORD || '';
  if (!username || !password) {
    throw new Error(`Credenciais ubus ausentes para ${adapter.name}.`);
  }
  const token = await openwrtLogin(ubusUrl, username, password);
  return listNftTable(ubusUrl, token, 'openshield', ['-a']);
}

function parseOpenWrtHandlesFromStdout(
  stdout: string,
  executionId: string,
): { found: boolean; ruleRef?: string; handles: Array<{ chain: string; handle: string }> } {
  const tag = `openshield_${executionId}`;
  const handles: Array<{ chain: string; handle: string }> = [];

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
        handles.push({ chain: currentChain, handle: handleMatch[1] });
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
): Promise<{ found: boolean; ruleRef?: string; handles: Array<{ chain: string; handle: string }> }> {
  const stdout = await listOpenWrtRulesetStdout(adapter, credentials);
  return parseOpenWrtHandlesFromStdout(stdout, executionId);
}

async function applyOpenWrtRule(
  adapter: IntegrationAdapter,
  target: FirewallRuleTarget,
  credentials: { username?: string; secret?: string },
): Promise<FirewallEnforcementResult> {
  if (!target.targetIp) {
    return {
      enforcementMode: 'simulated',
      detail: 'Simulado (regra sem IP alvo específico para nftables).',
    };
  }

  const ubusUrl = resolveOpenWrtUbusUrl(adapter.liveEndpointUrl);
  const username = credentials.username || process.env.OPENSHIELD_OPENWRT_USERNAME || '';
  const password = credentials.secret || process.env.OPENSHIELD_OPENWRT_PASSWORD || '';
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

    const chains =
      target.actionType === 'nftables_temp_drop' ? ['input', 'forward'] : ['forward'];

    for (const chain of chains) {
      const execRes = await callUbus(ubusUrl, token, 'file', 'exec', {
        command: 'nft',
        params: [
          'add',
          'rule',
          'inet',
          'openshield',
          chain,
          family,
          'saddr',
          ip,
          'counter',
          'drop',
          'comment',
          `"${commentTag}"`,
        ],
      });
      if (typeof execRes.code === 'number' && execRes.code !== 0) {
        const stderr = typeof execRes.stderr === 'string' ? execRes.stderr.trim() : '';
        throw new Error(`nft retornou código ${execRes.code}${stderr ? `: ${stderr}` : ''}`);
      }
    }

    let uciSuffix = '';
    if (target.persistentUci) {
      const section = await applyOpenWrtUciPersistence(ubusUrl, token, target.executionId, ip, family);
      uciSuffix = ` + UCI firewall.${section}`;
    }

    const verify = await verifyOpenWrtRule(adapter, target.executionId, credentials);
    if (!verify.found) {
      throw new Error(
        `Regra ${commentTag} não apareceu na listagem nftables de verificação (${adapter.name}).`,
      );
    }

    const ruleRef = verify.ruleRef || `nft:inet/openshield:${commentTag}`;
    return {
      enforcementMode: 'live',
      gatewayId: adapter.id,
      ruleRef,
      detail: `Bloqueio real aplicado em ${adapter.name} (${ruleRef}${uciSuffix}) e verificado via nft -a list.`,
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
  const username = credentials.username || process.env.OPENSHIELD_OPENWRT_USERNAME || '';
  const password = credentials.secret || process.env.OPENSHIELD_OPENWRT_PASSWORD || '';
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
  const key = credentials.username || process.env.OPENSHIELD_OPNSENSE_KEY || '';
  const secret = credentials.secret || process.env.OPENSHIELD_OPNSENSE_SECRET || '';
  if (!key || !secret) {
    throw new Error('API Key/Secret do OPNsense não configurados para aplicação de firewall.');
  }
  return {
    Authorization: `Basic ${Buffer.from(`${key}:${secret}`).toString('base64')}`,
  };
}

async function applyOpnsenseRule(
  adapter: IntegrationAdapter,
  target: FirewallRuleTarget,
  credentials: { username?: string; secret?: string },
): Promise<FirewallEnforcementResult> {
  if (!target.targetIp) {
    return {
      enforcementMode: 'simulated',
      detail: 'Simulado (regra sem IP alvo específico para alias OPNsense).',
    };
  }
  const { ip } = assertValidIp(target.targetIp);
  const baseUrl = adapter.liveEndpointUrl.replace(/\/api.*$/, '').replace(/\/+$/, '');
  const headers = buildOpnsenseAuthHeader(credentials);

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

  await boundedFetchJson(`${baseUrl}/api/firewall/filter/apply`, {
    method: 'POST',
    headers,
    body: JSON.stringify({}),
    timeoutMs: 5000,
  });

  return {
    enforcementMode: 'live',
    gatewayId: adapter.id,
    ruleRef: `opnsense:alias/${OPNSENSE_ALIAS_NAME}:${ip}`,
    detail: `Bloqueio real aplicado em ${adapter.name} (alias ${OPNSENSE_ALIAS_NAME} -> ${ip}) e filtro recarregado.`,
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

  await boundedFetchJson(`${baseUrl}/api/firewall/filter/apply`, {
    method: 'POST',
    headers,
    body: JSON.stringify({}),
    timeoutMs: 5000,
  });

  if ((await listOpnsenseAliasIps(adapter, credentials)).has(canonicalIp(ip))) {
    throw new Error(`${ip} ainda aparece no alias ${OPNSENSE_ALIAS_NAME} de ${adapter.name}.`);
  }

  return {
    enforcementMode: 'live',
    gatewayId: adapter.id,
    ruleRef: `opnsense:alias/${OPNSENSE_ALIAS_NAME}:${ip}`,
    detail: `Remoção confirmada em ${adapter.name}: ${ip} não está mais em ${OPNSENSE_ALIAS_NAME}.`,
  };
}

export async function applyFirewallRuleLive(
  integrations: IntegrationAdapter[],
  target: FirewallRuleTarget,
  getCredential: (integrationId: string) => { username?: string; secret?: string } | null,
  preferredSiteId?: string,
): Promise<FirewallEnforcementResult> {
  const gateways = selectLiveGatewayAdapters(
    integrations,
    preferredSiteId,
    target.targetGatewayIds,
  );
  if (gateways.length === 0) {
    return {
      enforcementMode: 'simulated',
      detail:
        'Contenção registrada em modo simulado (nenhum gateway OpenWrt ubus ou OPNsense configurado em API Real).',
    };
  }

  if (!target.targetIp) {
    return {
      enforcementMode: 'simulated',
      detail: 'Simulado (regra sem IP alvo específico para firewall).',
    };
  }

  const gatewayResults: GatewayEnforcementDetail[] = [];
  const errors: string[] = [];

  for (const gw of gateways) {
    const creds = getCredential(gw.id) ?? {};
    try {
      const res =
        gw.kind === 'openwrt-rpcd'
          ? await applyOpenWrtRule(gw, target, creds)
          : await applyOpnsenseRule(gw, target, creds);
      gatewayResults.push({
        gatewayId: gw.id,
        gatewayName: gw.name,
        enforcementMode: res.enforcementMode,
        ruleRef: res.ruleRef,
        status: 'applied',
        detail: res.detail,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Falha desconhecida no gateway.';
      errors.push(`${gw.name}: ${msg}`);
      gatewayResults.push({
        gatewayId: gw.id,
        gatewayName: gw.name,
        enforcementMode: 'simulated',
        status: 'failed',
        detail: msg,
      });
    }
  }

  const applied = gatewayResults.filter((r) => r.status === 'applied' && r.enforcementMode === 'live');
  if (applied.length === 0) {
    throw new Error(errors.join(' | ') || 'Falha ao aplicar regra em todos os gateways do site.');
  }

  const ruleRefs = applied.map((r) => r.ruleRef).filter(Boolean).join(' + ');
  const summaryDetail =
    applied.length === gateways.length
      ? applied.map((r) => r.detail).join(' | ')
      : `Aplicado em ${applied.length}/${gateways.length} gateway(s): ${applied.map((r) => r.gatewayName).join(', ')}. Falhas: ${errors.join(' | ')}`;

  return {
    enforcementMode: 'live',
    gatewayId: applied[0].gatewayId,
    ruleRef: ruleRefs || undefined,
    gatewayResults,
    detail: summaryDetail,
  };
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
    (!isOpenWrtUbusAdapter(adapter) && adapter.kind !== 'opnsense-api')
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
      isPresent = (exec) => parseOpenWrtHandlesFromStdout(stdout, exec.id).found;
    } else {
      const aliasIps = await listOpnsenseAliasIps(adapter, creds);
      isPresent = (exec) => aliasIps.has(canonicalIp(exec.targetIp ?? ''));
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
        adapter.kind === 'openwrt-rpcd'
          ? applyOpenWrtRule(adapter, target, creds)
          : applyOpnsenseRule(adapter, target, creds),
      );
      if (!isActive(exec)) throw new Error('O bloqueio terminou durante a reaplicação.');

      summary.reappliedExecutionIds.push(exec.id);
      summary.details.push(
        `${exec.id} (${exec.targetIp}) reaplicado em ${adapter.name} (${reapplied.ruleRef ?? 'ok'})`,
      );
      exec.reconciledAt = new Date().toISOString();
      exec.ruleRef = reapplied.ruleRef ?? exec.ruleRef;
      exec.verificationDetail = `${exec.verificationDetail} · Reconciliado em ${adapter.name} (${reapplied.ruleRef ?? 'ok'}).`;
      updateResult(exec, { status: 'reconciled', ruleRef: reapplied.ruleRef, detail: reapplied.detail });
    } catch (err) {
      const detail = err instanceof Error ? err.message : 'falha ao reaplicar';
      summary.errors.push(`${exec.id} (${adapter.name}): ${detail}`);
      // The rule may exist now, so an earlier confirmation from this gateway no longer counts.
      if (!isActive(exec)) updateResult(exec, { status: 'failed', detail });
    }
  }

  return summary;
}
