import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ActionExecution, GatewayEnforcementDetail, IntegrationAdapter } from '../src/types/openshield.ts';
import {
  applyFirewallRuleLive,
  assertValidIp,
  reconcileGatewayFirewallRulesLive,
  rollbackFirewallRuleLive,
  selectLiveGatewayAdapters,
} from '../server/adapters/firewallAdapter.ts';
import { FakeNetwork, type FakeGateway } from './helpers/fakeGateways.ts';

function makeOpenWrtAdapter(id = 'gw-owrt-1', siteId = 'site-hq'): IntegrationAdapter {
  return {
    id,
    name: 'OpenWrt Main',
    domain: 'gateway',
    kind: 'openwrt-rpcd',
    description: 'OpenWrt test',
    protocolVersion: 'openshield.gateway.v1',
    mode: 'live',
    liveEndpointUrl: 'http://192.168.1.1/ubus',
    timeoutMs: 5000,
    status: 'connected',
    lastHeartbeatAt: new Date().toISOString(),
    capabilities: ['discover', 'execute_action', 'verify_action'],
    outboxQueueCount: 0,
    outboxCapacity: 10000,
    siteId,
  };
}

function makeOpnsenseAdapter(id = 'gw-opn-1', siteId = 'site-hq'): IntegrationAdapter {
  return {
    id,
    name: 'OPNsense Perimeter',
    domain: 'gateway',
    kind: 'opnsense-api',
    description: 'OPNsense test',
    protocolVersion: 'openshield.gateway.v1',
    mode: 'live',
    liveEndpointUrl: 'https://192.168.1.254/api/core/firmware/status',
    timeoutMs: 5000,
    status: 'connected',
    lastHeartbeatAt: new Date().toISOString(),
    capabilities: ['discover', 'execute_action', 'verify_action'],
    outboxQueueCount: 0,
    outboxCapacity: 10000,
    siteId,
  };
}

describe('firewallAdapter', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it('validates IPv4, IPv6, and normalized ::ffff: addresses while rejecting injection', () => {
    expect(assertValidIp('203.0.113.45')).toEqual({ ip: '203.0.113.45', family: 'ip' });
    expect(assertValidIp('::ffff:198.51.100.12')).toEqual({ ip: '198.51.100.12', family: 'ip' });
    expect(assertValidIp('2001:db8::1')).toEqual({ ip: '2001:db8::1', family: 'ip6' });

    expect(() => assertValidIp('192.168.1.1; rm -rf /')).toThrow(/Endereço IP inválido/);
    expect(() => assertValidIp('999.10.10.10')).toThrow(/Endereço IP inválido/);
    expect(() => assertValidIp('example.com')).toThrow(/Endereço IP inválido/);
  });

  it('selects all live gateways in the active site and excludes FastAPI node-only endpoints', () => {
    const nodeAdapter: IntegrationAdapter = {
      ...makeOpenWrtAdapter('gw-node'),
      liveEndpointUrl: 'http://192.168.1.10:8000/api/v1/events',
    };
    const owrt = makeOpenWrtAdapter('gw-owrt', 'site-hq');
    const opn = makeOpnsenseAdapter('gw-opn', 'site-hq');
    const branchGw = makeOpenWrtAdapter('gw-branch', 'site-branch');

    const selected = selectLiveGatewayAdapters([nodeAdapter, owrt, opn, branchGw], 'site-hq');
    expect(selected.map((s) => s.id)).toEqual(['gw-owrt', 'gw-opn']);
  });

  it('fans out apply across OpenWrt ubus (with UCI) and OPNsense API', async () => {
    const ubusCalls: Array<{ object: string; method: string; command?: string; params?: string[] }> = [];
    const opnsensePaths: string[] = [];

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/ubus')) {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          params: [string, string, string, { command?: string; params?: string[] }];
        };
        const [, obj, method, arg] = body.params;
        ubusCalls.push({ object: obj, method, command: arg?.command, params: arg?.params });

        if (obj === 'session' && method === 'login') {
          return new Response(JSON.stringify({ result: [0, { ubus_rpc_session: 'tok-123' }] }), {
            status: 200,
          });
        }
        if (obj === 'file' && method === 'exec' && arg?.command === 'nft' && arg.params?.[0] === '-a') {
          return new Response(
            JSON.stringify({
              result: [
                0,
                {
                  code: 0,
                  stdout:
                    'table inet openshield {\n  chain input {\n    ip saddr 203.0.113.99 counter packets 0 bytes 0 drop comment "openshield_exec-multi" # handle 7\n  }\n}\n',
                },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify({ result: [0, { code: 0, stdout: '' }] }), {
          status: 200,
        });
      }

      opnsensePaths.push(new URL(url).pathname);
      return new Response(JSON.stringify({ status: 'done' }), { status: 200 });
    }) as typeof fetch;

    const integrations = [makeOpenWrtAdapter('gw-owrt'), makeOpnsenseAdapter('gw-opn')];
    const getCred = (id: string) =>
      id === 'gw-owrt'
        ? { username: 'openshield', secret: 'ubus-pass' }
        : { username: 'opn-key', secret: 'opn-secret' };

    const applied = await applyFirewallRuleLive(
      integrations,
      {
        executionId: 'exec-multi',
        targetIp: '203.0.113.99',
        actionType: 'nftables_temp_drop',
        persistentUci: true,
      },
      getCred,
      'site-hq',
    );

    expect(applied.enforcementMode).toBe('live');
    expect(applied.gatewayResults).toHaveLength(2);
    expect(applied.gatewayResults?.every((g) => g.status === 'applied')).toBe(true);
    expect(ubusCalls.some((c) => c.command === 'uci' && c.params?.includes('commit'))).toBe(true);
    expect(opnsensePaths).toContain('/api/firewall/alias_util/add/openshield_blocked');
    expect(opnsensePaths).toContain('/api/firewall/filter/apply');
  });

  it('reconciles missing active OpenWrt rules after router reboot during gateway sync', async () => {
    let ruleAdded = false;
    globalThis.fetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body ?? '{}')) as {
        params: [string, string, string, { command?: string; params?: string[] }];
      };
      const [, obj, method, arg] = body.params;
      if (obj === 'session' && method === 'login') {
        return new Response(JSON.stringify({ result: [0, { ubus_rpc_session: 'tok-reconcile' }] }), {
          status: 200,
        });
      }
      if (obj === 'file' && method === 'exec' && arg?.command === 'nft') {
        if (arg.params?.[0] === 'add' && arg.params?.[1] === 'rule') {
          ruleAdded = true;
          return new Response(JSON.stringify({ result: [0, { code: 0 }] }), { status: 200 });
        }
        if (arg.params?.[0] === '-a') {
          const stdout = ruleAdded
            ? 'table inet openshield {\n  chain forward {\n    ip saddr 198.51.100.44 drop comment "openshield_exec-reboot" # handle 19\n  }\n}\n'
            : '';
          return new Response(JSON.stringify({ result: [0, { code: 0, stdout }] }), { status: 200 });
        }
      }
      return new Response(JSON.stringify({ result: [0, { code: 0 }] }), { status: 200 });
    }) as typeof fetch;

    const adapter = makeOpenWrtAdapter('gw-owrt');
    const activeExecution: ActionExecution = {
      id: 'exec-reboot',
      incidentId: 'inc-1',
      policyId: 'pol-iot-quarantine',
      targetLabel: 'attacker (198.51.100.44)',
      targetIp: '198.51.100.44',
      enforcementMode: 'live',
      ruleRef: 'nft:inet/openshield:forward#5',
      gatewayResults: [
        {
          gatewayId: 'gw-owrt',
          gatewayName: 'OpenWrt Main',
          enforcementMode: 'live',
          ruleRef: 'nft:inet/openshield:forward#5',
          status: 'applied',
          detail: 'Inicial',
        },
      ],
      actionType: 'nftables_temp_drop',
      autonomyLevel: 'L2',
      status: 'verified',
      ttlSeconds: 900,
      expiresAt: new Date(Date.now() + 600_000).toISOString(),
      executedBy: 'admin',
      verificationDetail: 'Inicial',
      rollbackAvailable: true,
      createdAt: new Date().toISOString(),
    };

    const summary = await reconcileGatewayFirewallRulesLive(
      adapter,
      [activeExecution],
      () => ({ username: 'openshield', secret: 'ubus-pass' }),
    );

    expect(summary.checkedCount).toBe(1);
    expect(summary.reappliedExecutionIds).toEqual(['exec-reboot']);
    expect(activeExecution.reconciledAt).toBeTruthy();
    expect(activeExecution.ruleRef).toContain('#19');
    expect(activeExecution.gatewayResults?.[0].status).toBe('reconciled');
  });
});

describe('confirmed firewall removal', () => {
  const IP = '203.0.113.7';
  const SECTION = 'openshield_act_1';
  let openwrt: FakeGateway;
  let opnsense: FakeGateway;

  beforeEach(() => {
    const network = new FakeNetwork();
    openwrt = network.add('openwrt', 'http://192.168.1.1');
    opnsense = network.add('opnsense', 'https://192.168.1.254');
    openwrt.nftRules = [
      { chain: 'input', handle: 1, ip: IP, comment: 'openshield_act-1' },
      { chain: 'forward', handle: 2, ip: IP, comment: 'openshield_act-1' },
      { chain: 'input', handle: 3, ip: '203.0.113.8', comment: 'openshield_act-2' },
    ];
    opnsense.alias = new Set([IP, '203.0.113.8']);
    vi.stubGlobal('fetch', network.fetch);
  });
  afterEach(() => vi.unstubAllGlobals());

  const applied = (gatewayId: string, status: GatewayEnforcementDetail['status'] = 'applied') =>
    ({ gatewayId, gatewayName: gatewayId, enforcementMode: 'live', status, detail: '' }) as GatewayEnforcementDetail;
  const gateways = [makeOpenWrtAdapter('gw-owrt'), makeOpnsenseAdapter('gw-opn')];
  const remove = (
    gatewayResults: GatewayEnforcementDetail[],
    { persistentUci = false, credentials = { username: 'user', secret: 'secret' } as object | null } = {},
  ) =>
    rollbackFirewallRuleLive(
      gateways,
      { executionId: 'act-1', targetIp: IP, persistentUci, gatewayResults },
      () => credentials as { username: string; secret: string } | null,
    );
  const statuses = async (...args: Parameters<typeof remove>) => (await remove(...args)).map((r) => r.status);

  /** Replaces the result of one router command. */
  const failCommand = (start: string, reply: object) => {
    openwrt.override = (_path, _method, body) => {
      const { command, params = [] } = body.params[3] ?? {};
      return [command, ...params].join(' ').startsWith(start) ? { json: { result: [0, reply] } } : undefined;
    };
  };

  it('removes only the rules of this block on both gateways', async () => {
    expect(await statuses([applied('gw-owrt'), applied('gw-opn')])).toEqual(['rolled_back', 'rolled_back']);
    expect(openwrt.nftRules?.map((rule) => rule.handle)).toEqual([3]);
    expect([...opnsense.alias]).toEqual(['203.0.113.8']);
  });

  it('treats a missing OpenWrt table as removed', async () => {
    openwrt.nftRules = null;
    expect(await statuses([applied('gw-owrt')])).toEqual(['rolled_back']);
  });

  it.each([
    ['a listing error', 'nft -a list', { code: 1, stdout: '', stderr: 'Operation not permitted' }],
    ['a delete error', 'nft delete', { code: 1, stderr: 'busy' }],
    ['a delete that changes nothing', 'nft delete', { code: 0 }],
  ])('does not confirm after %s', async (_name, command, reply) => {
    failCommand(command, reply);
    expect(await statuses([applied('gw-owrt')])).toEqual(['failed']);
  });

  it('does not confirm without credentials', async () => {
    expect(await statuses([applied('gw-owrt'), applied('gw-opn')], { credentials: null })).toEqual(['failed', 'failed']);
  });

  it('does not confirm a lost reply, but confirms on the next attempt', async () => {
    openwrt.mode = 'timeout_after_apply';
    opnsense.mode = 'timeout_after_apply';
    const first = await remove([applied('gw-owrt'), applied('gw-opn')]);
    expect(first.map((r) => r.status)).toEqual(['failed', 'failed']);
    openwrt.mode = 'online';
    opnsense.mode = 'online';
    expect(await statuses(first)).toEqual(['rolled_back', 'rolled_back']);
  });

  it('requires saved OpenWrt rules to be gone, also from the running firewall', async () => {
    const uci = { persistentUci: true };
    openwrt.uciSections.add(SECTION);
    openwrt.fw4Sections.add(SECTION);

    failCommand('uci delete', { code: 1, stderr: 'uci: I/O error' });
    expect(await statuses([applied('gw-owrt')], uci)).toEqual(['failed']);
    failCommand('uci commit', { code: 1, stderr: 'uci: I/O error' });
    expect(await statuses([applied('gw-owrt')], uci)).toEqual(['failed']);
    failCommand('/etc/init.d/firewall', { code: 1 });
    expect(await statuses([applied('gw-owrt')], uci)).toEqual(['failed']);

    openwrt.override = undefined;
    expect(await statuses([applied('gw-owrt')], uci)).toEqual(['rolled_back']);
    expect(openwrt.uciSections.size + openwrt.fw4Sections.size).toBe(0);
  });

  it.each([
    ['delete is refused', '/delete/', { json: { status: 'failed' } }],
    ['list fails', '/list/', { status: 500 }],
    ['list is malformed', '/list/', { json: {} }],
    ['address is still listed', '/list/', { json: { rows: [{ ip: IP }] } }],
    ['list is incomplete', '/list/', { json: { total: 5, rows: [] } }],
  ])('does not confirm on OPNsense when the %s', async (_name, part, reply) => {
    opnsense.override = (path) => (path.includes(part) ? reply : undefined);
    expect(await statuses([applied('gw-opn')])).toEqual(['failed']);
  });

  it('contacts only recorded gateways that have not confirmed yet', async () => {
    expect(await statuses([applied('gw-owrt', 'rolled_back'), applied('gone')])).toEqual(['rolled_back', 'failed']);
    expect([...openwrt.calls, ...opnsense.calls]).toEqual([]);
  });

  const activeBlock = (status: GatewayEnforcementDetail['status']) =>
    ({
      id: 'act-9',
      targetIp: IP,
      enforcementMode: 'live',
      actionType: 'nftables_temp_drop',
      status: 'verified',
      gatewayResults: [applied('gw-owrt', status)],
      verificationDetail: '',
      persistentUci: false,
      expiresAt: null,
    }) as unknown as ActionExecution;
  const resync = (execution: ActionExecution) =>
    reconcileGatewayFirewallRulesLive(gateways[0], [execution], () => ({ username: 'user', secret: 'secret' }));

  it('never adds a rule for a gateway that has not confirmed one', async () => {
    await resync(activeBlock('pending'));
    expect(openwrt.writes).toEqual([]);
  });

  it('does not add rules when the current ones cannot be read', async () => {
    failCommand('nft -a list', { code: 1, stderr: 'Operation not permitted' });
    expect((await resync(activeBlock('applied'))).errors).toHaveLength(1);
    expect(openwrt.writes).toEqual([]);
  });

  it('marks the gateway as unconfirmed when the block ends during a resync', async () => {
    const execution = activeBlock('applied');
    openwrt.override = (_path, _method, body) => {
      if (body.params[3]?.params?.[1] === 'rule') {
        execution.status = 'removal_pending';
        execution.gatewayResults = [applied('gw-owrt', 'rolled_back')];
      }
      return undefined;
    };
    const summary = await resync(execution);
    expect(execution.gatewayResults?.[0].status).toBe('failed');
    expect(summary.reappliedExecutionIds).toEqual([]);
  });
});
