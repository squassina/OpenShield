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
    expect(() => assertValidIp('192.168.001.1')).toThrow(/Endereço IP inválido/);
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
                    'table inet openshield {\n  chain input {\n    ip saddr 203.0.113.99 counter packets 0 bytes 0 drop comment "openshield_exec-multi" # handle 7\n  }\n  chain forward {\n    ip saddr 203.0.113.99 counter packets 0 bytes 0 drop comment "openshield_exec-multi" # handle 8\n  }\n}\n',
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

      const { pathname } = new URL(url);
      opnsensePaths.push(pathname);
      if (pathname.endsWith('/search_rule')) {
        const rule = { enabled: '1', action: 'block', ipprotocol: 'inet', source_net: 'openshield_blocked', destination_net: 'any' };
        return new Response(JSON.stringify({ rows: [rule] }), { status: 200 });
      }
      if (pathname.includes('/list/')) {
        return new Response(JSON.stringify({ total: 1, rows: [{ ip: '203.0.113.99' }] }), { status: 200 });
      }
      return new Response(JSON.stringify({ status: pathname.endsWith('/apply') ? 'OK' : 'done' }), { status: 200 });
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
    );

    expect(applied.map((g) => g.status)).toEqual(['applied', 'applied']);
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
            ? 'table inet openshield {\n  chain input {\n    ip saddr 198.51.100.44 drop comment "openshield_exec-reboot" # handle 18\n  }\n  chain forward {\n    ip saddr 198.51.100.44 drop comment "openshield_exec-reboot" # handle 19\n  }\n}\n'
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

describe('OpenWrt block', () => {
  let openwrt: FakeGateway;
  beforeEach(() => {
    const network = new FakeNetwork();
    openwrt = network.add('openwrt', 'http://192.168.1.1');
    vi.stubGlobal('fetch', network.fetch);
  });
  afterEach(() => vi.unstubAllGlobals());

  const apply = async () =>
    (
      await applyFirewallRuleLive(
        [makeOpenWrtAdapter()],
        { executionId: 'act-1', targetIp: '203.0.113.7', actionType: 'nftables_temp_drop', persistentUci: true },
        () => ({ username: 'user', secret: 'secret' }),
      )
    )[0];
  const replyTo = (command: string, first: string, result: unknown) => {
    openwrt.override = (_path, _method, body) => {
      const args = body.params[3];
      return args?.command === command && args.params[0] === first ? { json: { result: [0, result] } } : undefined;
    };
  };

  it('warns when the saved rule was not loaded', async () => {
    expect(await apply()).toMatchObject({ status: 'applied', warning: undefined });
    openwrt.fw4Sections.clear();
    replyTo('/etc/init.d/firewall', 'reload', { code: 1, stderr: 'syntax error' });
    expect(await apply()).toMatchObject({ status: 'applied', warning: expect.stringMatching(/não a carregou.*syntax error/) });
  });

  it.each([
    ['nft', 'add'],
    ['uci', 'set'],
  ])('does not take a reply of %s %s without an exit code as success', async (command, first) => {
    replyTo(command, first, {});
    expect(await apply()).toMatchObject({ status: 'failed', detail: expect.stringContaining('código ausente') });
  });

  it('adds only the missing rule after a partial loss', async () => {
    await apply();
    openwrt.nftRules!.pop();
    expect((await apply()).status).toBe('applied');
    expect(openwrt.nftRules!.map((rule) => rule.chain)).toEqual(['input', 'forward']);
  });
});

describe('OPNsense block', () => {
  const IP = '203.0.113.7';
  let opnsense: FakeGateway;
  beforeEach(() => {
    const network = new FakeNetwork();
    opnsense = network.add('opnsense', 'https://192.168.1.254');
    vi.stubGlobal('fetch', network.fetch);
  });
  afterEach(() => vi.unstubAllGlobals());

  const apply = async (targetIp = IP) =>
    (
      await applyFirewallRuleLive(
        [makeOpnsenseAdapter()],
        { executionId: 'act-1', targetIp, actionType: 'nftables_temp_drop' },
        () => ({ username: 'user', secret: 'secret' }),
      )
    )[0];

  it('ends the open connections of the address', async () => {
    expect(await apply()).toMatchObject({ status: 'applied', warning: undefined });
    expect(opnsense.killedStates).toEqual([IP]);
  });

  it.each([
    ['is missing', undefined],
    ['is disabled', { enabled: '0' }],
    ['lets traffic pass', { action: 'pass' }],
    ['lets a later rule decide', { quick: '0' }],
    ['is an older floating rule that lets a later rule decide', { quick: undefined, floating: 'yes' }],
    ['covers only outgoing traffic', { direction: 'out' }],
    ['covers only IPv6', { ipprotocol: 'inet6' }],
    ['covers only one protocol', { protocol: 'TCP' }],
    ['covers only one destination', { destination_net: '192.0.2.1' }],
    ['covers every other address', { source_not: '1' }],
    ['works only at some hours', { sched: 'office' }],
    ['covers only marked packets', { tagged: 'guest' }],
    ['covers only one type of service', { tos: 'lowdelay' }],
    ['covers only one priority', { prio: '0' }],
    ['uses a similar alias', { source_net: 'openshield_blocked_old' }],
  ])('fails without a change when the rule %s', async (_name, change) => {
    opnsense.opnsenseRules = change ? [{ ...opnsense.opnsenseRules[0], ...change }] : [];
    expect(await apply()).toMatchObject({ status: 'failed', detail: expect.stringContaining('Crie a regra') });
    expect(opnsense.writes).toEqual([]);
  });

  it('accepts an older rule, which has no protocol field, only for its IP version', async () => {
    const { protocol: _protocol, ...older } = opnsense.opnsenseRules[0];
    opnsense.opnsenseRules = [{ ...older, ipprotocol: 'inet', legacy: true }];
    expect((await apply()).status).toBe('applied');
    expect((await apply('2001:db8::1')).status).toBe('failed');
  });

  it('accepts the display names that versions before 26.7 use for older rules', async () => {
    const { protocol: _protocol, quick: _quick, ...older } = opnsense.opnsenseRules[0];
    opnsense.opnsenseRules = [{ ...older, action: 'Block', ipprotocol: 'IPv4', legacy: true }];
    expect((await apply()).status).toBe('applied');
    expect((await apply('2001:db8::1')).status).toBe('failed');
    opnsense.opnsenseRules = [{ ...older, action: 'Reject', ipprotocol: '', legacy: true }];
    expect((await apply('2001:db8::1')).status).toBe('applied');
    opnsense.opnsenseRules = [{ ...older, action: 'Block', ipprotocol: '', source_not: true, legacy: true }];
    expect((await apply()).status).toBe('failed');
  });

  it('ends only the open connections of an IPv6 address, or warns', async () => {
    const other = { id: 'b/1', ip: '2001:db8::2' };
    const states = (count: number) => Array.from({ length: count }, (_, i) => ({ id: `a${i}/1`, ip: '2001:db8::1' }));
    opnsense.opnsenseStates = [...states(2), other];
    expect(await apply('2001:db8::1')).toMatchObject({ status: 'applied', warning: undefined });
    expect(opnsense.opnsenseStates).toEqual([other]);
    expect(opnsense.killedStates).toEqual([]);

    opnsense.opnsenseStates = states(101);
    expect((await apply('2001:db8::1')).warning).toContain('conexões restantes: 1');
    opnsense.override = (path) => (path.endsWith('/query_states') ? { status: 403, json: {} } : undefined);
    expect((await apply('2001:db8::1')).warning).toMatch(/HTTP 403.*Show States/);
  });

  it.each([
    { status: 500, json: {} },
    { json: { status: 'failed' } },
    { json: [] },
  ])('fails when the filter was not reloaded: %j', async (reply) => {
    opnsense.override = (path) => (path.endsWith('/filter/apply') ? reply : undefined);
    expect(await apply()).toMatchObject({ status: 'failed', detail: expect.stringContaining('não recarregou o filtro') });
  });

  it('fails when the rules cannot be read, or the address is not in the alias afterwards', async () => {
    opnsense.override = (path) => (path.endsWith('/search_rule') ? { status: 403, json: {} } : undefined);
    expect((await apply()).status).toBe('failed');
    opnsense.override = (path) => (path.includes('/add/') ? { json: { status: 'done' } } : undefined);
    expect((await apply()).status).toBe('failed');
  });

  it('keeps the block, with a warning, when open connections cannot be ended', async () => {
    opnsense.override = (path) => (path.endsWith('/kill_states') ? { status: 403, json: {} } : undefined);
    expect(await apply()).toMatchObject({ status: 'applied', warning: expect.stringMatching(/Conexões já abertas.*HTTP 403.*Show States/) });
    expect([...opnsense.alias]).toEqual([IP]);
    opnsense.override = (path) => (path.endsWith('/kill_states') ? { json: { result: 'failed' } } : undefined);
    const { warning } = await apply();
    expect(warning).toContain('resposta "failed"');
    expect(warning).not.toContain('permissão');
  });

  it('keeps the warning when a sync restores the block', async () => {
    opnsense.override = (path) => (path.endsWith('/kill_states') ? { status: 403, json: {} } : undefined);
    const execution = {
      id: 'act-1', targetIp: IP, status: 'verified', enforcementMode: 'live', actionType: 'nftables_temp_drop',
      verificationDetail: 'Inicial', gatewayResults: [{ gatewayId: 'gw-opn-1', status: 'applied' }],
    } as unknown as ActionExecution;
    await reconcileGatewayFirewallRulesLive(makeOpnsenseAdapter(), [execution], () => ({ username: 'user', secret: 'secret' }));
    expect(execution.verificationDetail).toContain('Atenção: Conexões já abertas');
    expect(execution.gatewayResults?.[0]).toMatchObject({ status: 'reconciled', warning: expect.stringContaining('Conexões') });
  });
});

describe('MikroTik block', () => {
  const IP = '203.0.113.7';
  const gateway = { ...makeOpnsenseAdapter('gw-mkt'), kind: 'mikrotik-rest', liveEndpointUrl: 'https://192.168.88.1/webfig/' };
  const credentials = () => ({ username: 'user', secret: 'secret' });
  let mikrotik: FakeGateway;
  beforeEach(() => {
    const network = new FakeNetwork();
    mikrotik = network.add('mikrotik', 'https://192.168.88.1');
    vi.stubGlobal('fetch', network.fetch);
  });
  afterEach(() => vi.unstubAllGlobals());

  const apply = async (targetIp = IP, executionId = 'act-1') =>
    (await applyFirewallRuleLive([gateway], { executionId, targetIp, actionType: 'nftables_temp_drop' }, credentials))[0];
  const remove = async (targetIp = IP) =>
    (
      await rollbackFirewallRuleLive(
        [gateway],
        {
          executionId: 'act-1',
          targetIp,
          gatewayResults: [{ gatewayId: 'gw-mkt', gatewayName: 'gw-mkt', enforcementMode: 'live', status: 'applied', detail: '' }],
        },
        credentials,
      )
    )[0];

  it('goes before the rules of the owner, and removes only its own rule', async () => {
    mikrotik.mikrotikRules.ip.push({ '.id': '*2', action: 'accept', comment: 'owner' });
    expect(await apply()).toMatchObject({ status: 'applied', ruleRef: 'mikrotik:ip/firewall/raw:*A1' });
    expect((await apply('203.0.113.8', 'act-10')).status).toBe('applied');
    expect(mikrotik.mikrotikRules.ip).toMatchObject([
      { dynamic: 'true' },
      { comment: 'openshield_act-10' },
      { comment: 'openshield_act-1', chain: 'prerouting', 'src-address': IP, action: 'drop' },
      { comment: 'owner' },
    ]);
    expect((await remove()).status).toBe('rolled_back');
    expect(mikrotik.mikrotikRules.ip.map((rule) => rule.comment)).toEqual([undefined, 'openshield_act-10', 'owner']);
    expect((await remove()).status).toBe('rolled_back');
  });

  it('uses the IPv6 table for an IPv6 address', async () => {
    expect((await apply('2001:db8::1')).status).toBe('applied');
    expect(mikrotik.mikrotikRules.ipv6).toHaveLength(1);
    expect((await remove('2001:db8::1')).status).toBe('rolled_back');
    expect(mikrotik.mikrotikRules.ipv6).toEqual([]);
  });

  it('does not confirm a lost reply, and then removes the rule it left', async () => {
    mikrotik.mode = 'timeout_after_apply';
    expect((await apply()).status).toBe('failed');
    expect(mikrotik.mikrotikRules.ip).toHaveLength(2);
    expect((await remove()).status).toBe('failed');
    mikrotik.mode = 'online';
    expect((await remove()).status).toBe('rolled_back');
    expect(mikrotik.mikrotikRules.ip).toHaveLength(1);
  });

  it('tries once more when the first rule was deleted after it was listed', async () => {
    mikrotik.mikrotikRules.ip.push({ '.id': '*2', action: 'accept', comment: 'owner' });
    const listed = (times: number) => {
      mikrotik.calls = [];
      mikrotik.override = (_path, method) =>
        method === 'GET' && mikrotik.calls.length <= times ? { json: [{ '.id': '*gone' }] } : undefined;
    };
    listed(1);
    expect((await apply()).status).toBe('applied');
    expect(mikrotik.mikrotikRules.ip.map((rule) => rule.comment)).toEqual([undefined, 'openshield_act-1', 'owner']);
    listed(3);
    expect(await apply(IP, 'act-2')).toMatchObject({ status: 'failed', detail: expect.stringContaining('place-before') });
    expect(mikrotik.calls.filter((call) => call.method === 'PUT')).toHaveLength(2);
  });

  it('names the policies when the router refuses, and does not confirm an inactive rule', async () => {
    mikrotik.override = (_path, method) => (method === 'PUT' ? { status: 500, json: { detail: 'not allowed (9)' } } : undefined);
    expect(await apply()).toMatchObject({ status: 'failed', detail: expect.stringContaining('read, write, api e rest-api') });
    mikrotik.override = (_path, method) => (method === 'GET' ? { json: [{ '.id': '*9', invalid: 'true' }] } : undefined);
    expect((await apply()).status).toBe('failed');
    mikrotik.override = undefined;
  });

  it('restores a rule that is missing or disabled, and leaves an active one alone', async () => {
    await apply();
    const execution = {
      id: 'act-1', targetIp: IP, status: 'verified', enforcementMode: 'live', actionType: 'nftables_temp_drop',
      gatewayResults: [{ gatewayId: 'gw-mkt', status: 'applied' }],
    } as unknown as ActionExecution;
    const reconcile = async () =>
      (await reconcileGatewayFirewallRulesLive(gateway, [execution], credentials)).reappliedExecutionIds;
    expect(await reconcile()).toEqual([]);
    mikrotik.mikrotikRules.ip[1].disabled = 'true';
    expect(await reconcile()).toEqual(['act-1']);
    mikrotik.mikrotikRules.ip = [];
    expect(await reconcile()).toEqual(['act-1']);
  });

  it('restores the other blocks when the rules of one cannot be read', async () => {
    mikrotik.override = (path) => (path.includes('/ipv6/') ? { status: 400, json: { detail: 'no such command' } } : undefined);
    const executions = [['act-6', '2001:db8::1'], ['act-4', IP]].map(([id, targetIp]) => ({
      id, targetIp, status: 'verified', enforcementMode: 'live', actionType: 'nftables_temp_drop',
      gatewayResults: [{ gatewayId: 'gw-mkt', status: 'applied' }],
    })) as unknown as ActionExecution[];
    const summary = await reconcileGatewayFirewallRulesLive(gateway, executions, credentials);
    expect(summary.reappliedExecutionIds).toEqual(['act-4']);
    expect(summary.errors).toEqual([expect.stringMatching(/^act-6 .*no such command/)]);
    expect(executions[0].gatewayResults?.[0].status).toBe('applied');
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
