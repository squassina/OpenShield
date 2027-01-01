import dns from 'node:dns/promises';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { applyFirewallRuleLive } from '../server/adapters/firewallAdapter.ts';
import { parseProtectedIps } from '../server/protectedAddresses.ts';
import { OpenShieldStore } from '../server/openshieldStore.ts';
import { SqlitePersistence } from '../server/persistence.ts';
import type {
  ActionExecution,
  GatewayEnforcementDetail,
  IntegrationAdapter,
  WorkspaceState,
} from '../src/types/openshield.ts';
import { type FakeGateway, type FakeKind, FakeNetwork } from './helpers/fakeGateways.ts';

const IP = '203.0.113.7';
const DOMAIN = 'ads.test';
const START = Date.parse('2026-12-03T12:00:00.000Z');

let dir: string;
let network: FakeNetwork;
let persistence: SqlitePersistence;
let inContainer: boolean;
let hosts: Record<string, string>;

beforeEach(() => {
  // Only the clock is fake, so requests to the fake gateways still finish by themselves.
  vi.useFakeTimers({ toFake: ['Date'], now: START });
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openshield-containment-'));
  persistence = new SqlitePersistence(path.join(dir, 'openshield.sqlite3'));
  network = new FakeNetwork();
  vi.stubGlobal('fetch', network.fetch);
  vi.stubEnv('OPENSHIELD_PROTECTED_IPS', '');
  inContainer = false;
  hosts = { 'openwrt.test': '192.0.2.1', 'opnsense.test': '192.0.2.2' };
  const exists = fs.existsSync;
  vi.spyOn(fs, 'existsSync').mockImplementation((file) =>
    file === '/.dockerenv' || file === '/run/.containerenv' ? inContainer : exists(file),
  );
  vi.spyOn(dns, 'lookup').mockImplementation((async (host: string) => {
    if (!hosts[host]) throw new Error(`ENOTFOUND ${host}`);
    return [{ address: hosts[host], family: 4 }];
  }) as unknown as typeof dns.lookup);
});

afterEach(async () => {
  await settle();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.useRealTimers();
  fs.rmSync(dir, { recursive: true, force: true });
});

const service = (id: string, kind: string, liveEndpointUrl: string) =>
  ({
    id,
    name: id,
    kind,
    domain: kind === 'openwrt-rpcd' || kind === 'opnsense-api' ? 'gateway' : 'dns',
    mode: 'live',
    liveEndpointUrl,
    siteId: 'site-home',
    status: 'connected',
    capabilities: [],
  }) as unknown as IntegrationAdapter;

const OPENWRT = service('gw-a', 'openwrt-rpcd', 'http://openwrt.test/ubus');
const OPNSENSE = service('gw-b', 'opnsense-api', 'http://opnsense.test/api');
const ADGUARD = service('dns-a', 'adguard-home', 'http://adguard.test');
const PIHOLE = service('dns-b', 'pihole-v6', 'http://pihole.test');

const result = (
  gatewayId: string,
  status: GatewayEnforcementDetail['status'] = 'applied',
  ruleCreated?: boolean,
): GatewayEnforcementDetail => ({
  gatewayId,
  gatewayName: gatewayId,
  enforcementMode: 'live',
  status,
  detail: '',
  ...(ruleCreated === undefined ? {} : { ruleCreated }),
});

const block = (patch: Partial<ActionExecution> = {}): ActionExecution => ({
  id: 'act-1',
  incidentId: 'inc-1',
  policyId: 'pol-iot-quarantine',
  targetLabel: 'test block',
  targetIp: IP,
  enforcementMode: 'live',
  actionType: 'nftables_temp_drop',
  autonomyLevel: 'L2',
  status: 'verified',
  ttlSeconds: 60,
  expiresAt: new Date(START + 60_000).toISOString(),
  executedBy: 'test',
  verificationDetail: '',
  rollbackAvailable: true,
  createdAt: new Date(START).toISOString(),
  persistentUci: false,
  ...patch,
});

const dnsBlock = (patch: Partial<ActionExecution> = {}) =>
  block({ actionType: 'dns_block_domain', targetDomain: DOMAIN, persistentUci: undefined, ...patch });

/** Saves a workspace and starts a store from it, as after a restart. */
function startWith(
  integrations: IntegrationAdapter[],
  executions: ActionExecution[],
  change?: (state: WorkspaceState) => void,
): OpenShieldStore {
  const state = new OpenShieldStore(persistence).getState();
  state.integrations = integrations;
  state.executions = executions;
  state.devices = [{ id: 'dev-1', hostname: 'cam', ip: IP, siteId: 'site-home', status: 'isolated' }] as WorkspaceState['devices'];
  state.incidents = [
    { id: 'inc-1', siteId: 'site-home', status: 'contained', eventIds: [] },
  ] as unknown as WorkspaceState['incidents'];
  state.routerAccessAttempts = [
    {
      id: 'try-1',
      srcIp: IP,
      status: 'blocked',
      linkedExecutionId: 'act-1',
      blockedUntil: new Date(START + 60_000).toISOString(),
    },
  ] as WorkspaceState['routerAccessAttempts'];
  state.dnsInsights = [
    { id: 'ins-1', domain: DOMAIN, listStatus: 'blocked' },
  ] as WorkspaceState['dnsInsights'];
  change?.(state);
  persistence.saveSnapshot(state);
  for (const item of integrations) persistence.setServiceCredential(item.id, 'user', 'secret');
  return new OpenShieldStore(persistence);
}

async function settle(): Promise<void> {
  for (let i = 0; i < 60; i += 1) await new Promise((resolve) => setImmediate(resolve));
}

async function pass(store: OpenShieldStore, seconds: number): Promise<void> {
  for (let i = 0; i < seconds; i += 1) {
    vi.setSystemTime(Date.now() + 1000);
    store.tickTimers();
    await settle();
  }
}

const get = (store: OpenShieldStore, id = 'act-1') => store.getState().executions.find((e) => e.id === id)!;
const auditTypes = (store: OpenShieldStore) => store.getState().auditLog.map((entry) => entry.eventType);

function addOpenWrt() {
  const gateway = network.add('openwrt', 'http://openwrt.test');
  gateway.nftRules = [{ chain: 'input', handle: 1, ip: IP, comment: 'openshield_act-1' }];
  return gateway;
}

function addOpnsense() {
  const gateway = network.add('opnsense', 'http://opnsense.test');
  gateway.alias.add(IP);
  return gateway;
}

function addAdguard(rules = [`||${DOMAIN}^`]) {
  const server = network.add('adguard', 'http://adguard.test');
  server.adguardRules = [...rules];
  return server;
}

const endings: Array<[string, (store: OpenShieldStore) => Promise<unknown>, ActionExecution['status']]> = [
  ['expiry', (store) => pass(store, 60), 'expired'],
  ['rollback', (store) => store.rollbackExecution('act-1'), 'rolled_back'],
  ['the kill switch', (store) => store.triggerKillSwitch(true), 'aborted_kill_switch'],
];

const kinds = [
  ['firewall', OPENWRT, addOpenWrt, () => block({ gatewayResults: [result('gw-a')] })],
  ['DNS', ADGUARD, addAdguard, () => dnsBlock({ gatewayResults: [result('dns-a', 'applied', true)] })],
] as const;

describe.each(kinds)('a %s block', (_kind, adapter, addTarget, makeBlock) => {
  it.each(endings)('stays pending after %s while its target is offline, then finishes', async (_name, end, final) => {
    const target = addTarget();
    target.mode = 'offline';
    const store = startWith([adapter], [makeBlock()]);

    await end(store);
    await settle();
    expect(get(store)).toMatchObject({ status: 'removal_pending', removalReason: final, rollbackAvailable: true });
    // Nothing is released, and no audit entry claims a removal that was not confirmed.
    const pending = store.getState();
    expect(pending.incidents[0].status).toBe('contained');
    expect(pending.dnsInsights[0].listStatus).toBe('blocked');
    expect(pending.devices[0].status).toBe('isolated');
    await pass(store, 65);
    expect(store.getState().routerAccessAttempts![0].status).toBe('blocked');
    expect(auditTypes(store)).not.toContain('action.expired');
    expect(auditTypes(store)).not.toContain('action.rolled_back');
    expect(auditTypes(store).filter((type) => type === 'action.removal_pending')).toHaveLength(1);

    target.mode = 'online';
    await pass(store, 60);
    expect(get(store)).toMatchObject({ status: final, rollbackAvailable: false });
    const done = store.getState();
    expect(done.incidents[0].status).toBe(final === 'expired' ? 'resolved' : 'investigating');
    expect(done.routerAccessAttempts![0].status).toBe('observed');
    expect(target.nftRules ?? []).toEqual([]);
    expect(target.adguardRules).toEqual([]);
  });

  it('is retried at most every 30 seconds', async () => {
    const target = addTarget();
    target.mode = 'offline';
    const store = startWith([adapter], [makeBlock()]);
    await store.rollbackExecution('act-1');
    expect(get(store).removalAttempts).toBe(1);
    await pass(store, 29);
    expect(get(store).removalAttempts).toBe(1);
    await pass(store, 2);
    expect(get(store).removalAttempts).toBe(2);
  });

  it('is retried after a restart, with the kill switch on and the node marked offline', async () => {
    const target = addTarget();
    target.mode = 'offline';
    const store = startWith([adapter], [makeBlock()]);
    await store.triggerKillSwitch(true);
    await settle();

    target.mode = 'online';
    const restarted = new OpenShieldStore(persistence);
    restarted.updateContext({ nodeAvailable: false });
    expect(get(restarted).status).toBe('removal_pending');
    await pass(restarted, 31);
    expect(get(restarted).status).toBe('aborted_kill_switch');
  });

  it('is retried at once when a rollback is requested again', async () => {
    const target = addTarget();
    target.mode = 'offline';
    const store = startWith([adapter], [makeBlock()]);
    await store.rollbackExecution('act-1');
    target.mode = 'online';
    await store.rollbackExecution('act-1');
    expect(get(store).status).toBe('rolled_back');
    await expect(store.rollbackExecution('act-1')).rejects.toThrow();
  });
});

it('syncs a MikroTik router, and restores a block that it lost', async () => {
  const gateway = network.add('mikrotik', 'http://mikrotik.test');
  const store = startWith([service('gw-m', 'mikrotik-rest', 'http://mikrotik.test')], [block({ gatewayResults: [result('gw-m')] })]);
  const { result: synced } = await store.syncIntegration('gw-m');
  expect(synced.message).toContain('MikroTik (gw-m) sincronizado via API REST · 1 regra(s)');
  expect(gateway.mikrotikRules.ip.at(-1)).toMatchObject({ comment: 'openshield_act-1', 'src-address': IP });
  expect(auditTypes(store)).toContain('firewall.reconciled');
});

it('tests a MikroTik router with the saved credential, but never sends it to another router', async () => {
  const authorizations: Array<[string, string | null]> = [];
  network.add('mikrotik', 'http://mikrotik.test');
  network.add('mikrotik', 'http://other.test');
  vi.stubGlobal('fetch', (input: string, init?: RequestInit) => {
    authorizations.push([String(input), new Headers(init?.headers).get('authorization')]);
    return network.fetch(input, init);
  });
  const store = startWith([service('gw-m', 'mikrotik-rest', 'http://mikrotik.test')], []);
  await store.testAndSwitchIntegrationMode('gw-m', 'live', 'http://mikrotik.test');
  expect(store.getState().integrations[0].status).toBe('connected');
  await store.testAndSwitchIntegrationMode('gw-m', 'live', 'http://other.test');
  expect(store.getState().integrations[0]).toMatchObject({ status: 'unavailable', liveEndpointUrl: 'http://mikrotik.test' });
  expect(authorizations).toEqual([
    ['http://mikrotik.test/rest/system/resource', expect.stringMatching(/^Basic /)],
    ['http://other.test/rest/system/resource', null],
  ]);
});

it.each([
  ['openwrt-rpcd', 'http://openwrt.test/ubus'],
  ['opnsense-api', 'http://opnsense.test/api'],
])('tells in the sync message that a %s block could not be restored', async (kind, url) => {
  const gateway = network.add(kind === 'openwrt-rpcd' ? 'openwrt' : 'opnsense', url);
  gateway.opnsenseRules = [];
  gateway.override = (path, _method, body) =>
    body?.params?.[3]?.command === 'nft' ? { json: { result: [6] } } : path === '/api' ? { json: {} } : undefined;
  const store = startWith([service('gw-x', kind, url)], [block({ gatewayResults: [result('gw-x')] })]);
  const { result: synced } = await store.syncIntegration('gw-x');
  expect(synced.message).toContain('Aviso firewall: ');
});

describe('a sync of a verified block that no longer works', () => {
  type Sabotage = [name: string, fake: FakeKind, kind: string, sabotage: (gateway: FakeGateway) => void];
  const detected: Sabotage[] = [
    ['OpenWrt lost its rules', 'openwrt', 'openwrt-rpcd', (gw) => (gw.nftRules = null)],
    ['OPNsense lost the address', 'opnsense', 'opnsense-api', (gw) => gw.alias.clear()],
    ['MikroTik lost the rule', 'mikrotik', 'mikrotik-rest', (gw) => gw.mikrotikRules.ip.shift()],
    ['MikroTik has the rule disabled', 'mikrotik', 'mikrotik-rest', (gw) => (gw.mikrotikRules.ip[0].disabled = 'true')],
    ['OpenWrt lost only the forward rule', 'openwrt', 'openwrt-rpcd', (gw) => gw.nftRules!.pop()],
    ['OPNsense has the block rule disabled', 'opnsense', 'opnsense-api', (gw) => (gw.opnsenseRules[0].enabled = '0')],
    ['MikroTik has a rule for another address', 'mikrotik', 'mikrotik-rest', (gw) => (gw.mikrotikRules.ip[0]['src-address'] = '192.0.2.9')],
    ['MikroTik has a rule that accepts', 'mikrotik', 'mikrotik-rest', (gw) => (gw.mikrotikRules.ip[0].action = 'accept')],
  ];

  const check = async (fake: FakeKind, kind: string, sabotage: Sabotage[3]) => {
    const gateway = network.add(fake, 'http://gw.test');
    gateway.mikrotikRules.ip = [];
    gateway.override = (path) => (path === '/' ? { json: {} } : undefined);
    const adapter = service('gw-x', kind, 'http://gw.test');
    const target = { executionId: 'act-1', targetIp: IP, actionType: 'nftables_temp_drop' } as const;
    const gatewayResults = await applyFirewallRuleLive([adapter], target, () => ({ username: 'user', secret: 'secret' }));
    if (gatewayResults[0].status !== 'applied') throw new Error(gatewayResults[0].detail);
    const store = startWith([adapter], [block({ gatewayResults })]);
    const intact = (await store.syncIntegration('gw-x')).result.message;
    sabotage(gateway);
    const broken = (await store.syncIntegration('gw-x')).result.message;
    return { intact, broken };
  };
  const REPORTED = /regra\(s\) de firewall reconciliada\(s\)|Aviso firewall/;
  const why = 'The block drops nothing, but the sync reported no problem. Compare every field that makes the rule drop traffic.';

  it.each(detected)('tells that %s', async (_name, fake, kind, sabotage) => {
    const { intact, broken } = await check(fake, kind, sabotage);
    expect(intact).not.toMatch(REPORTED);
    expect(broken, why).toMatch(REPORTED);
  });
});

describe('a firewall block on two gateways', () => {
  it('finishes only when both confirm, and does not contact the confirmed one again', async () => {
    const openwrt = addOpenWrt();
    const opnsense = addOpnsense();
    opnsense.mode = 'offline';
    const store = startWith([OPENWRT, OPNSENSE], [block({ gatewayResults: [result('gw-a'), result('gw-b')] })]);

    await store.rollbackExecution('act-1');
    expect(get(store).status).toBe('removal_pending');
    expect(get(store).gatewayResults?.map((r) => r.status)).toEqual(['rolled_back', 'failed']);
    const calls = openwrt.calls.length;

    opnsense.mode = 'online';
    await pass(store, 31);
    expect(get(store).status).toBe('rolled_back');
    expect(openwrt.calls).toHaveLength(calls);
    expect(store.getState().devices[0].status).toBe('attention');
  });
});

it('does not let an offline gateway delay the kill switch', async () => {
  addOpenWrt();
  vi.stubGlobal('fetch', () => new Promise(() => undefined));
  const store = startWith([OPENWRT], [block({ gatewayResults: [result('gw-a')] })]);
  const state = await store.triggerKillSwitch(true);
  expect(state.context.killSwitchActive).toBe(true);
  expect(state.executions[0].status).toBe('removal_pending');
});

it('cancels a request that still awaits approval without contacting anything', async () => {
  const server = addAdguard();
  const store = startWith(
    [ADGUARD],
    [dnsBlock({ status: 'awaiting_approval', enforcementMode: 'simulated', rollbackAvailable: false })],
  );
  await store.triggerKillSwitch(true);
  expect(get(store).status).toBe('aborted_kill_switch');
  expect(server.calls).toEqual([]);
  expect(store.getState().dnsInsights[0].listStatus).toBe('blocked'); // Set by the owner, not by this request.
});

it('keeps the list status blocked when the owner already had the rule', async () => {
  const owner = addAdguard();
  const pihole = network.add('pihole', 'http://pihole.test');
  pihole.piholeRules.set(`deny/${DOMAIN}`, { enabled: true, comment: '' });
  const store = startWith(
    [ADGUARD, PIHOLE],
    [dnsBlock({ gatewayResults: [result('dns-a', 'applied', false), result('dns-b', 'applied', true)] })],
  );
  await store.rollbackExecution('act-1');
  expect(get(store).status).toBe('rolled_back');
  expect(owner.calls).toEqual([]);
  expect(pihole.piholeRules.size).toBe(0);
  expect(store.getState().dnsInsights[0].listStatus).toBe('blocked');
});

it('removes a rule again when a gateway sync re-applied it while the block was ending', async () => {
  const gateway = addOpenWrt();
  gateway.nftRules = null; // The router rebooted and lost the rule.
  const store = startWith([OPENWRT], [block({ gatewayResults: [result('gw-a')] })]);

  // The kill switch finishes its first removal before the re-applied rule reaches the router.
  let ended = false;
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    if (!ended && String(init?.body).includes('"add","rule"')) {
      ended = true;
      await store.triggerKillSwitch(true);
      await settle();
    }
    return network.fetch(url, init);
  });
  await store.syncAllIntegrations({ bypassRbac: true, trigger: 'timer' });
  expect(ended).toBe(true);
  await pass(store, 60);
  expect(get(store).status).toBe('aborted_kill_switch');
  expect(gateway.nftRules).toEqual([]);
});

describe('blocks from older versions', () => {
  it('marks a live firewall block as not confirmed on every live gateway', async () => {
    addOpenWrt();
    addOpnsense();
    const store = startWith([OPENWRT, OPNSENSE], [block()]);
    expect(get(store)).toMatchObject({ status: 'active', enforcementMode: 'live' });
    expect(get(store).gatewayResults?.map((r) => [r.gatewayId, r.status])).toEqual([
      ['gw-a', 'pending'],
      ['gw-b', 'pending'],
    ]);
    await store.rollbackExecution('act-1');
    expect(get(store).status).toBe('rolled_back');
  });

  it('keeps a live firewall block visible when no gateway is left to confirm its removal', async () => {
    const store = startWith([], [block()]);
    await store.rollbackExecution('act-1');
    expect(get(store).status).toBe('removal_pending');
  });

  it('only reads the DNS servers, and never removes the rule', async () => {
    const server = addAdguard();
    // The old enforcement mode is not reliable for DNS.
    const store = startWith([ADGUARD], [dnsBlock({ enforcementMode: 'simulated' })]);
    expect(get(store)).toMatchObject({ status: 'active', enforcementMode: 'live' });
    expect(get(store).gatewayResults).toHaveLength(1);
    expect(get(store).gatewayResults![0]).not.toHaveProperty('ruleCreated');

    await store.rollbackExecution('act-1');
    await pass(store, 65);
    expect(get(store).status).toBe('removal_pending');
    expect(server.writes).toEqual([]);

    server.adguardRules = []; // The owner removed the rule.
    await pass(store, 31);
    expect(get(store).status).toBe('rolled_back');
    expect(server.writes).toEqual([]);
  });

  it('treats other blocks as simulated', () => {
    const store = startWith([], [dnsBlock(), block({ id: 'act-2', enforcementMode: 'simulated' })]);
    for (const id of ['act-1', 'act-2']) {
      expect(get(store, id)).toMatchObject({ status: 'verified', enforcementMode: 'simulated', gatewayResults: [] });
    }
  });

  it('keeps a simulated block simulated after a DNS server is added and OpenShield restarts', async () => {
    const server = addAdguard();
    const store = startWith([ADGUARD], [dnsBlock({ enforcementMode: 'simulated', gatewayResults: [] })]);
    expect(get(store)).toMatchObject({ status: 'verified', enforcementMode: 'simulated' });
    await store.rollbackExecution('act-1');
    expect(get(store).status).toBe('rolled_back');
    expect(server.calls).toEqual([]);
  });

  it('is converted only once', () => {
    startWith([OPENWRT], [block()]);
    const state = new OpenShieldStore(persistence).getState();
    expect(state.executions[0].gatewayResults).toHaveLength(1);
  });
});

describe('manual close', () => {
  const admin = { username: 'root', role: 'admin' } as const;
  async function pendingStore() {
    addOpenWrt().mode = 'offline';
    const store = startWith([OPENWRT], [block({ gatewayResults: [result('gw-a')] })]);
    await store.rollbackExecution('act-1');
    return store;
  }

  it('finishes the block and records who confirmed the cleanup', async () => {
    const store = await pendingStore();
    store.runWithAuthUser(admin, () => store.closeExecutionManually('act-1', true));
    expect(get(store)).toMatchObject({ status: 'rolled_back', rollbackAvailable: false });
    expect(get(store).manuallyClosedBy).toContain('root');
    expect(get(store).gatewayResults![0].status).toBe('failed');
    expect(auditTypes(store)).toContain('action.closed_manually');
    expect(auditTypes(store)).not.toContain('action.rolled_back');
    const attempts = get(store).removalAttempts;
    await pass(store, 35);
    expect(get(store).removalAttempts).toBe(attempts);
  });

  it('is refused without permission, confirmation or a pending removal', async () => {
    const store = await pendingStore();
    const close = (id: string, confirmed: boolean, role: 'admin' | 'operator' = 'admin') =>
      store.runWithAuthUser({ username: 'u', role }, () => store.closeExecutionManually(id, confirmed));
    expect(() => close('act-1', true, 'operator')).toThrow(/RBAC/);
    expect(() => close('act-1', false)).toThrow(expect.objectContaining({ status: 400 }));
    expect(() => close('missing', true)).toThrow(expect.objectContaining({ status: 404 }));
    expect(get(store).status).toBe('removal_pending');
    close('act-1', true);
    expect(() => close('act-1', true)).toThrow(expect.objectContaining({ status: 409 }));
  });
});

it('lists outstanding blocks by service, address and domain', () => {
  const store = startWith(
    [OPENWRT, ADGUARD],
    [
      block({ gatewayResults: [result('gw-a')], targetIp: '2001:DB8::1' }),
      dnsBlock({ id: 'act-2', gatewayResults: [result('dns-a', 'applied', true)] }),
      block({ id: 'act-3', status: 'rolled_back', gatewayResults: [result('gw-a', 'rolled_back')] }),
      block({ id: 'act-4', enforcementMode: 'simulated', gatewayResults: [] }),
    ],
  );
  const ids = (filter?: Parameters<OpenShieldStore['listOutstandingBlocks']>[0]) =>
    store.listOutstandingBlocks(filter).map((e) => e.id);
  expect(ids()).toEqual(['act-1', 'act-2']);
  expect(ids({ serviceId: 'dns-a' })).toEqual(['act-2']);
  expect(ids({ ip: '2001:db8:0::1' })).toEqual(['act-1']);
  expect(ids({ ip: IP })).toEqual([]); // A DNS block does not block its device address.
  expect(ids({ domain: 'ADS.test ' })).toEqual(['act-2']);
});

/** A store with one open incident for a device, ready for a new block. */
function startForNewBlock(
  integrations: IntegrationAdapter[],
  { ip = IP, level = 'L2', executions = [] as ActionExecution[] } = {},
) {
  return startWith(integrations, executions, (state) => {
    state.context.globalAutonomy = 'L3';
    state.devices[0].ip = ip;
    state.devices[0].status = 'nominal';
    state.incidents[0].status = 'open';
    state.incidents[0].deviceId = 'dev-1';
    Object.assign(state.routerAccessAttempts![0], {
      srcIp: ip,
      service: 'ssh',
      siteId: 'site-home',
      status: 'observed',
      linkedIncidentId: 'inc-1',
      linkedExecutionId: undefined,
      blockedUntil: undefined,
    });
    Object.assign(state.dnsInsights[0], { listStatus: 'monitored', deviceId: 'dev-1', classification: 'tracker' });
    for (const policy of state.policies) policy.maxAutonomyLevel = level as 'L2' | 'L3';
  });
}

const propose = (store: OpenShieldStore, policyId = 'pol-iot-quarantine') =>
  store.proposePolicyAction({ incidentId: 'inc-1', policyId, ttlSeconds: 60 });
const proposeDns = (store: OpenShieldStore) => propose(store, 'pol-dns-tracker');
const first = (store: OpenShieldStore) => store.getState().executions[0];
const code = (value: string) => expect.objectContaining({ code: value, status: 409 });

const newGateway = () => network.add('openwrt', 'http://openwrt.test');

describe('protected addresses', () => {
  const ownAddress = () =>
    Object.values(os.networkInterfaces())
      .flat()
      .find((address) => address && !address.internal && !address.address.startsWith('fe80'))?.address ?? '127.0.0.1';

  it.each<[string, () => string]>([
    ['loopback', () => '127.0.0.5'],
    ['IPv6 loopback', () => '::1'],
    ['unspecified', () => '0.0.0.0'],
    ['a local interface', ownAddress],
    ['the gateway', () => '192.0.2.1'],
    ['the gateway as mapped IPv6', () => '::ffff:192.0.2.1'],
    ['the gateway as hexadecimal mapped IPv6', () => '::ffff:c000:201'],
    ['another live gateway', () => '192.0.2.2'],
    ['a listed address', () => '198.51.100.5'],
    ['a listed IPv6 address in another spelling', () => '2001:DB8:0::5'],
  ])('refuses %s without contacting a gateway', async (_name, address) => {
    vi.stubEnv('OPENSHIELD_PROTECTED_IPS', '198.51.100.5, 2001:db8::5');
    const openwrt = newGateway();
    const opnsense = network.add('opnsense', 'http://opnsense.test');
    const otherSite = { ...OPNSENSE, siteId: 'site-other' };

    const direct = startForNewBlock([OPENWRT, otherSite], { ip: address() });
    await expect(direct.blockRouterAccessAttempt('try-1')).rejects.toEqual(code('PROTECTED_ADDRESS'));
    await expect(propose(direct)).rejects.toEqual(code('PROTECTED_ADDRESS'));
    expect(direct.getState().executions).toEqual([]);
    expect(direct.getState().incidents[0].status).toBe('open');

    const approval = startForNewBlock([OPENWRT, otherSite], { ip: address(), level: 'L3' });
    const { execution } = await propose(approval);
    await expect(approval.approveL3Execution(execution.id)).rejects.toEqual(code('PROTECTED_ADDRESS'));
    expect(first(approval).status).toBe('awaiting_approval');
    expect([...openwrt.calls, ...opnsense.calls]).toEqual([]);
  });

  it('refuses when a selected gateway cannot be resolved, but ignores an unselected one', async () => {
    const gateway = newGateway();
    const otherSite = { ...OPNSENSE, siteId: 'site-other' };
    delete hosts['opnsense.test'];
    await propose(startForNewBlock([OPENWRT, otherSite]));
    expect(gateway.nftRules).not.toEqual([]);

    const calls = gateway.calls.length;
    await expect(propose(startForNewBlock([OPENWRT, OPNSENSE]))).rejects.toEqual(code('PROTECTED_ADDRESS'));
    expect(gateway.calls).toHaveLength(calls);
  });

  it('refuses private addresses in a container until protected addresses are set', async () => {
    const gateway = newGateway();
    inContainer = true;
    await expect(propose(startForNewBlock([OPENWRT], { ip: '10.77.0.9' }))).rejects.toEqual(code('PROTECTED_ADDRESS'));
    await expect(propose(startForNewBlock([OPENWRT], { ip: 'fd00::9' }))).rejects.toEqual(code('PROTECTED_ADDRESS'));
    expect(gateway.calls).toEqual([]);
    expect((await propose(startForNewBlock([OPENWRT]))).execution.status).toBe('verified');

    vi.stubEnv('OPENSHIELD_PROTECTED_IPS', '10.77.0.2');
    expect((await propose(startForNewBlock([OPENWRT], { ip: '10.77.0.9' }))).execution.status).toBe('verified');
  });

  it.each(['192.168.1.300', 'example.com', '10.0.0.0/8', '1.2.3.4,,x', '192.168.001.1', 'fe80::1%eth0'])(
    'rejects the setting %s',
    (value) => expect(() => parseProtectedIps(value)).toThrow(/OPENSHIELD_PROTECTED_IPS/),
  );
});

describe('a new block', () => {
  const paths: Array<[string, 'L2' | 'L3', (store: OpenShieldStore, dns: boolean) => Promise<unknown>]> = [
    ['propose', 'L2', (store, dns) => (dns ? proposeDns(store) : propose(store))],
    [
      'approve',
      'L3',
      async (store, dns) => {
        const { execution } = await (dns ? proposeDns(store) : propose(store));
        return store.approveL3Execution(execution.id);
      },
    ],
  ];

  it.each(paths)('is saved before the gateway is contacted (%s)', async (_name, level, run) => {
    const gateway = newGateway();
    const saved: Array<string | undefined> = [];
    gateway.override = () => {
      saved.push(persistence.loadSnapshot()?.executions[0]?.status);
      return undefined;
    };
    const store = startForNewBlock([OPENWRT], { level });
    await run(store, false);
    expect(new Set(saved)).toEqual(new Set(['applying']));
    expect(first(store)).toMatchObject({ status: 'verified', enforcementMode: 'live', rollbackAvailable: true });
    expect(store.getState().incidents[0].status).toBe('contained');
    expect(store.getState().devices[0].status).toBe('isolated');
  });

  it('marks a router attempt as blocked only after confirmation', async () => {
    const gateway = newGateway();
    gateway.mode = 'offline';
    const store = startForNewBlock([OPENWRT]);
    await expect(store.blockRouterAccessAttempt('try-1')).rejects.toThrow();
    expect(store.getState().routerAccessAttempts![0].status).toBe('observed');

    gateway.mode = 'online';
    await pass(store, 31);
    await store.blockRouterAccessAttempt('try-1');
    expect(store.getState().routerAccessAttempts![0]).toMatchObject({
      status: 'blocked',
      linkedExecutionId: first(store).id,
    });
  });

  it.each(paths)('is removed after a timeout that may have applied it (%s)', async (_name, level, run) => {
    const gateway = newGateway();
    gateway.mode = 'timeout_after_apply';
    const store = startForNewBlock([OPENWRT], { level });
    // Let the table and chains be created, and lose the reply of the rule itself.
    gateway.nftRules = [];
    gateway.mode = 'online';
    vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
      const reply = await network.fetch(url, init);
      if (String(init?.body).includes('"add","rule"')) throw new DOMException('aborted', 'AbortError');
      return reply;
    });
    await expect(run(store, false)).rejects.toThrow();
    expect(store.getState().incidents[0].status).toBe('open');
    expect(store.getState().executions).toHaveLength(1);
    expect(first(store).removalReason).toBe('apply_failed');

    await pass(store, 31);
    expect(first(store).status).toBe('rolled_back');
    expect(gateway.nftRules).toEqual([]);
    expect(store.getState().incidents[0].status).toBe('open');
  });

  it('is removed after a restart during the apply', async () => {
    const gateway = addOpenWrt();
    const store = startWith([OPENWRT], [block({ status: 'applying', gatewayResults: [result('gw-a', 'pending')] })]);
    expect(get(store)).toMatchObject({ status: 'removal_pending', removalReason: 'apply_failed' });
    await pass(store, 1);
    expect(get(store).status).toBe('rolled_back');
    expect(gateway.nftRules).toEqual([]);
  });

  const interruptions: Array<[string, (store: OpenShieldStore) => unknown, ActionExecution['status']]> = [
    ['rollback', (store) => store.rollbackExecution(first(store).id), 'rolled_back'],
    ['expiry', (store) => pass(store, 61), 'expired'],
    ['the kill switch', (store) => store.triggerKillSwitch(true), 'aborted_kill_switch'],
  ];
  it.each(interruptions)('is removed when %s comes while it is being applied', async (_name, interrupt, final) => {
    const gateway = newGateway();
    const store = startForNewBlock([OPENWRT]);
    let done = false;
    vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
      if (!done && String(init?.body).includes('"add","rule"')) {
        done = true;
        await interrupt(store);
        await settle();
        // Not final yet: the rule can still appear.
        expect(first(store).status).toBe('removal_pending');
      }
      return network.fetch(url, init);
    });
    await expect(propose(store)).rejects.toThrow();
    await pass(store, 2);
    expect(done).toBe(true);
    expect(first(store).status).toBe(final);
    expect(gateway.nftRules).toEqual([]);
    expect(store.getState().incidents[0].status).toBe('open');
  });

  it('is not started when the kill switch comes during the address check', async () => {
    const gateway = newGateway();
    const store = startForNewBlock([OPENWRT]);
    const pending = propose(store);
    await store.triggerKillSwitch(true);
    await expect(pending).rejects.toThrow(/Kill Switch/);
    expect(gateway.calls).toEqual([]);
    expect(store.getState().executions).toEqual([]);
  });

  it('is refused while the address has an outstanding block', async () => {
    const gateway = newGateway();
    const store = startForNewBlock([OPENWRT]);
    const results = await Promise.allSettled([propose(store), store.blockRouterAccessAttempt('try-1')]);
    expect(results.map((r) => r.status)).toEqual(['fulfilled', 'rejected']);
    expect((results[1] as PromiseRejectedResult).reason).toEqual(code('BLOCK_OUTSTANDING'));
    const calls = gateway.calls.length;
    await expect(propose(store)).rejects.toEqual(code('BLOCK_OUTSTANDING'));
    expect(gateway.calls).toHaveLength(calls);

    await store.rollbackExecution(first(store).id);
    expect((await propose(store)).execution.status).toBe('verified');
  });

  it('tells the user when open connections may continue', async () => {
    addOpnsense().override = (path) => (path.endsWith('/kill_states') ? { status: 403, json: {} } : undefined);
    const { execution } = await propose(startForNewBlock([OPNSENSE]));
    expect(execution.status).toBe('verified');
    expect(execution.verificationDetail).toContain('Atenção: gw-b: Conexões já abertas podem continuar');
  });

  it('names the gateway that failed when another one confirmed', async () => {
    newGateway();
    network.add('opnsense', 'http://opnsense.test').mode = 'offline';
    const { execution } = await propose(startForNewBlock([OPENWRT, OPNSENSE]));
    expect(execution.status).toBe('verified');
    expect(execution.gatewayResults?.map((r) => r.status)).toEqual(['applied', 'failed']);
    expect(execution.verificationDetail).toContain('gw-b');
  });

  describe.each(paths)('for a domain (%s)', (_name, level, run) => {
    it('is never verified when all servers fail', async () => {
      addAdguard([]).mode = 'offline';
      network.add('pihole', 'http://pihole.test').mode = 'offline';
      const store = startForNewBlock([ADGUARD, PIHOLE], { level });
      await expect(run(store, true)).rejects.toThrow();
      // No server was written to, so there is nothing to remove.
      expect(first(store)).toMatchObject({ status: 'rolled_back', removalReason: 'apply_failed' });
      expect(store.getState().incidents[0].status).toBe('open');
      expect(store.getState().dnsInsights[0].listStatus).toBe('monitored');
    });

    it('names the server that is not blocking, and removes only its own rule', async () => {
      const adguard = addAdguard(['||owner.test^']);
      network.add('pihole', 'http://pihole.test').mode = 'offline';
      const store = startForNewBlock([ADGUARD, PIHOLE], { level });
      await run(store, true);
      expect(first(store)).toMatchObject({ status: 'verified', enforcementMode: 'live' });
      expect(first(store).verificationDetail).toContain('dns-b');
      expect(store.getState().dnsInsights[0].listStatus).toBe('blocked');
      expect(store.getState().incidents[0].status).toBe('contained');

      await store.rollbackExecution(first(store).id);
      expect(first(store).status).toBe('rolled_back');
      expect(adguard.adguardRules).toEqual(['||owner.test^']);
    });

    it('is simulated without a live server', async () => {
      const store = startForNewBlock([], { level });
      await run(store, true);
      expect(first(store)).toMatchObject({ status: 'verified', enforcementMode: 'simulated', gatewayResults: [] });
      expect(store.getState().dnsInsights[0].listStatus).toBe('monitored');
      expect(store.getState().incidents[0].status).toBe('open');
    });

    it('is refused while the domain has an outstanding block', async () => {
      const server = addAdguard([]);
      const store = startForNewBlock([ADGUARD], {
        level,
        executions: [dnsBlock({ gatewayResults: [result('dns-a', 'applied', true)] })],
      });
      await expect(run(store, true)).rejects.toEqual(code('BLOCK_OUTSTANDING'));
      expect(server.calls).toEqual([]);
      if (level === 'L3') expect(first(store).status).toBe('awaiting_approval');
    });
  });

  it('saves that it owns a DNS rule before writing it', async () => {
    const server = addAdguard([]);
    let owned: boolean | undefined;
    server.override = (path) => {
      if (path.endsWith('set_rules')) owned ??= persistence.loadSnapshot()?.executions[0].gatewayResults?.[0].ruleCreated;
      return undefined;
    };
    await proposeDns(startForNewBlock([ADGUARD]));
    expect(owned).toBe(true);
  });

  it('does not write a DNS rule after the kill switch', async () => {
    const server = addAdguard([]);
    const store = startForNewBlock([ADGUARD]);
    server.override = (path) => {
      if (path.endsWith('/status') && !store.getState().context.killSwitchActive) void store.triggerKillSwitch(true);
      return undefined;
    };
    await expect(proposeDns(store)).rejects.toThrow();
    await pass(store, 2);
    expect(server.writes).toEqual([]);
    expect(first(store).status).toBe('aborted_kill_switch');
  });
});

describe('maintenance with an outstanding block', () => {
  type Change = (store: OpenShieldStore, id: string) => unknown;
  const changes: Array<[string, Change]> = [
    ['reset', (store) => store.resetWorkspace()],
    ['demo load', (store) => store.loadDemoScenario()],
    ['restore', (store) => store.restoreSanitizedBackup({ ...store.exportSanitizedBackup(), integrations: [] })],
    ['service removal', (store, id) => store.removeIntegration(id)],
    ['switch to mock', (store, id) => store.testAndSwitchIntegrationMode(id, 'mock')],
    ['switch to mock in the settings', (store, id) => store.updateIntegrationConfig(id, { mode: 'mock' })],
    ['credential clearing', (store, id) => store.updateIntegrationConfig(id, { clearSecret: true })],
    [
      'destination change',
      (store, id) => store.updateIntegrationConfig(id, { name: 'new', liveEndpointUrl: 'http://other.test' }),
    ],
    [
      'destination change in the live test',
      (store, id) => store.testAndSwitchIntegrationMode(id, 'live', 'http://other.test'),
    ],
  ];

  describe.each(kinds)('%s', (_kind, adapter, addTarget, makeBlock) => {
    it.each(changes)('%s changes nothing while the target is offline', async (_name, change) => {
      const target = addTarget();
      target.mode = 'offline';
      const store = startWith([adapter], [makeBlock()]);
      const before = store.getState();

      await expect((async () => change(store, adapter.id))()).rejects.toMatchObject({
        code: 'BLOCK_OUTSTANDING',
        status: 409,
        blockIds: ['act-1'],
      });
      const after = store.getState();
      expect(after.integrations).toEqual(before.integrations);
      expect(after.devices).toEqual(before.devices);
      expect(after.executions[0].status).toBe('removal_pending');
      expect(persistence.getServiceCredential(adapter.id)?.secret).toBe('secret');

      // The refusal does not stop later blocks or maintenance.
      target.mode = 'online';
      await change(store, adapter.id);
      expect(target.nftRules ?? []).toEqual([]);
      expect(target.adguardRules).toEqual([]);
      expect(store.getState().integrations).not.toEqual(before.integrations);
    });
  });

  it('checks the input before it removes a block', async () => {
    const gateway = addOpenWrt();
    const store = startWith([OPENWRT], [block({ gatewayResults: [result('gw-a')] })]);
    const invalid: Array<() => unknown> = [
      () => store.restoreSanitizedBackup({ version: 'other' }),
      () => store.removeIntegration('missing'),
      () => store.updateIntegrationConfig('gw-a', { name: 'new', mode: 'live', liveEndpointUrl: 'ftp://other.test' }),
      () => store.testAndSwitchIntegrationMode('gw-a', 'live', 'ftp://other.test'),
    ];
    for (const run of invalid) await expect((async () => run())()).rejects.toThrow();
    expect(gateway.calls).toEqual([]);
    expect(get(store).status).toBe('verified');
    expect(store.getState().integrations[0]).toMatchObject({ name: 'gw-a', liveEndpointUrl: OPENWRT.liveEndpointUrl });
  });

  it('does not touch blocks that the change cannot affect', async () => {
    const gateway = addOpenWrt();
    const store = startWith([OPENWRT, ADGUARD], [block({ gatewayResults: [result('gw-a')] })]);
    await store.updateIntegrationConfig('gw-a', { name: 'renamed', liveEndpointUrl: 'http://openwrt.test/ubus/' });
    await store.removeIntegration('dns-a');
    expect(gateway.calls).toEqual([]);
    expect(get(store).status).toBe('verified');
  });

  it('refuses a new block until the change is finished', async () => {
    const gateway = addOpenWrt();
    const store = startForNewBlock([OPENWRT], {
      executions: [block({ targetIp: '203.0.113.99', gatewayResults: [result('gw-a')] })],
    });
    gateway.nftRules![0].ip = '203.0.113.99';
    let release = () => {};
    const held = new Promise<void>((resolve) => (release = resolve));
    vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
      await held;
      return network.fetch(url, init);
    });
    const removal = store.removeIntegration('gw-a');
    await expect(propose(store)).rejects.toThrow(/manutenção/i);
    release();
    await removal;
    expect(gateway.nftRules).toEqual([]);
    expect(store.getState().integrations).toEqual([]);
  });

  it('stops a new block that was still being checked when the change ran', async () => {
    const gateway = newGateway();
    const store = startForNewBlock([OPENWRT]);
    const pending = propose(store);
    await store.updateIntegrationConfig('gw-a', { liveEndpointUrl: 'http://other.test' });
    await expect(pending).rejects.toThrow(/manutenção/i);
    expect(gateway.calls).toEqual([]);
    expect(store.getState().executions).toEqual([]);
  });
});

it.each(['site-home', 'site-b'])('sends a block only to the gateway of the site that saw the attacker (%s)', async (siteId) => {
  const gateways = { 'site-home': newGateway(), 'site-b': network.add('openwrt', 'http://192.0.2.2') };
  const siteB = { ...service('gw-b', 'openwrt-rpcd', 'http://192.0.2.2'), siteId: 'site-b' };
  const store = startForNewBlock([OPENWRT, siteB]);
  const { correlatedIncidentId } = store.ingestEvent({
    sourceIntegrationId: siteId === 'site-b' ? 'gw-b' : 'gw-a',
    eventType: 'threat.ioc', severity: 'high', summary: 'x', payload: { srcIp: '203.0.113.9' },
  });
  await store.proposePolicyAction({ incidentId: correlatedIncidentId!, policyId: 'pol-iot-quarantine', ttlSeconds: 60 });
  for (const [site, gateway] of Object.entries(gateways)) {
    expect((gateway.nftRules ?? []).some((rule) => rule.ip === '203.0.113.9'), site).toBe(site === siteId);
  }
});

it.each(['site-home', 'site-b'])('isolates and releases only the device of the blocked site (%s)', async (siteId) => {
  newGateway();
  network.add('openwrt', 'http://192.0.2.2');
  const siteB = { ...service('gw-b', 'openwrt-rpcd', 'http://192.0.2.2'), siteId: 'site-b' };
  const store = startForNewBlock([OPENWRT, siteB]);
  for (const site of ['site-home', 'site-b']) {
    store.addDevice({ id: site, hostname: site, ip: '192.168.1.77', segment: 'lan', siteId: site, deviceType: 'iot' });
  }
  const isolated = () => store.getState().devices.filter((d) => d.status === 'isolated').map((d) => d.id);
  const { correlatedIncidentId } = store.ingestEvent({
    sourceIntegrationId: siteId === 'site-b' ? 'gw-b' : 'gw-a',
    eventType: 'ids.alert', severity: 'high', summary: 'x', payload: { srcIp: '192.168.1.77' },
  });
  const { execution } = await store.proposePolicyAction({
    incidentId: correlatedIncidentId!, policyId: 'pol-iot-quarantine', ttlSeconds: 60,
  });
  expect(isolated()).toEqual([siteId]);

  // The device of the other site is isolated for another reason, so this release must not touch it.
  for (const device of store['state'].devices) if (device.ip === '192.168.1.77') device.status = 'isolated';
  await store.rollbackExecution(execution.id);
  expect(isolated()).toEqual([siteId === 'site-b' ? 'site-home' : 'site-b']);
});

it.each([
  ['site-b', 'ids.alert'], ['site-home', 'ids.alert'],
  ['site-b', 'router.access_attempt'], ['site-home', 'router.access_attempt'],
] as const)('does not approve a block for an address that the device left (now in %s, %s)', async (siteId, eventType) => {
  const gateways = [newGateway(), network.add('openwrt', 'http://192.0.2.2')];
  const siteB = { ...service('gw-b', 'openwrt-rpcd', 'http://192.0.2.2'), siteId: 'site-b' };
  const store = startForNewBlock([OPENWRT, siteB], { level: 'L3' });
  const discover = (site: string, ip: string) =>
    store['upsertDiscoveredDevices'](
      [{ hostname: 'laptop', ip, mac: 'AA:BB:CC:00:00:09', segment: 'lan', deviceType: 'iot' }],
      site,
    );
  discover('site-home', '192.168.1.77');
  const { correlatedIncidentId } = store.ingestEvent({
    sourceIntegrationId: 'gw-a', eventType, severity: 'high', summary: 'x', payload: { srcIp: '192.168.1.77' },
  });
  const request = { incidentId: correlatedIncidentId!, policyId: 'pol-iot-quarantine', ttlSeconds: 60 };
  const { execution } = await store.proposePolicyAction(request);
  expect(execution.status).toBe('awaiting_approval');
  vi.setSystemTime(Date.now() + 1000);
  discover(siteId, '10.0.0.20');

  await expect(store.approveL3Execution(execution.id)).rejects.toThrow('10.0.0.20');
  expect(gateways.flatMap((g) => g.nftRules ?? [])).toEqual([]);

  const again = await store.proposePolicyAction(request);
  await store.approveL3Execution(again.execution.id);
  const blocked = gateways.map((g) => (g.nftRules ?? []).map((rule) => rule.ip));
  expect(blocked).toEqual(siteId === 'site-b' ? [[], ['10.0.0.20']] : [['10.0.0.20'], []]);
});

it('keeps a device isolated when it returns to the site that blocks it', async () => {
  newGateway();
  const store = startForNewBlock([OPENWRT]);
  const discover = (site: string, ip: string) =>
    store['upsertDiscoveredDevices'](
      [{ hostname: 'laptop', ip, mac: 'AA:BB:CC:00:00:09', segment: 'lan', deviceType: 'iot' }],
      site,
    );
  const laptop = () => store.getState().devices.find((d) => d.hostname === 'laptop')!;
  discover('site-home', '192.168.1.77');
  const { correlatedIncidentId } = store.ingestEvent({
    sourceIntegrationId: 'gw-a', eventType: 'ids.alert', severity: 'high', summary: 'x', payload: { srcIp: '192.168.1.77' },
  });
  await store.proposePolicyAction({ incidentId: correlatedIncidentId!, policyId: 'pol-iot-quarantine', ttlSeconds: 3600 });
  expect(laptop().status).toBe('isolated');

  discover('site-b', '10.0.0.20');
  expect(laptop()).toMatchObject({ siteId: 'site-b', status: 'attention' });
  store['state'].devices.find((d) => d.hostname === 'laptop')!.listedAt = {};
  discover('site-home', '192.168.1.77');
  expect(laptop()).toMatchObject({ siteId: 'site-home', status: 'isolated' });
});

it.each(['L2', 'L3'] as const)('does not block a device that took the address of the target (%s)', async (level) => {
  const gateway = newGateway();
  const store = startForNewBlock([OPENWRT], { level });
  const discover = (hostname: string, mac: string) =>
    store['upsertDiscoveredDevices']([{ hostname, ip: '192.168.1.77', mac, segment: 'lan', deviceType: 'iot' }], 'site-home');
  discover('phone', 'AA:BB:CC:00:00:07');
  const { correlatedIncidentId } = store.ingestEvent({
    sourceIntegrationId: 'gw-a', eventType: 'ids.alert', severity: 'high', summary: 'x', payload: { srcIp: '192.168.1.77' },
  });
  const request = { incidentId: correlatedIncidentId!, policyId: 'pol-iot-quarantine', ttlSeconds: 60 };
  const pending = level === 'L3' ? (await store.proposePolicyAction(request)).execution : undefined;
  discover('laptop', 'AA:BB:CC:00:00:09');

  if (pending) await expect(store.approveL3Execution(pending.id)).rejects.toThrow('laptop');
  await expect(store.proposePolicyAction(request)).rejects.toThrow('laptop');
  expect(gateway.nftRules ?? []).toEqual([]);
});

describe('a block of a device', () => {
  const PHONE = 'AA:BB:CC:00:00:07';
  const LAPTOP = 'AA:BB:CC:00:00:09';
  const quarantine = (incidentId: string) => ({ incidentId, policyId: 'pol-iot-quarantine', ttlSeconds: 600 });

  function setup(level: 'L2' | 'L3' = 'L2', hasGatewayB = true) {
    const gateways = [newGateway(), network.add('openwrt', 'http://192.0.2.2')];
    const siteB = { ...service('gw-b', 'openwrt-rpcd', 'http://192.0.2.2'), siteId: 'site-b' };
    const store = startForNewBlock(hasGatewayB ? [OPENWRT, siteB] : [OPENWRT], { level });
    const state = store['state'];
    state.incidents = [];
    state.routerAccessAttempts = [];
    const discover = (hostname: string, mac: string, ip: string, siteId = 'site-home') => {
      vi.setSystemTime(Date.now() + 1000);
      store['upsertDiscoveredDevices']([{ hostname, ip, mac, segment: 'lan', deviceType: 'iot' }], siteId);
    };
    const alert = (eventType: 'ids.alert' | 'router.access_attempt', srcIp: string) => {
      vi.setSystemTime(Date.now() + 1000);
      const now = new Date().toISOString();
      if (eventType === 'router.access_attempt') {
        state.routerAccessAttempts = [{
          id: 'try', sourceIntegrationId: 'gw-a', siteId: 'site-home', srcIp, service: 'ssh', attemptsCount: 9,
          firstSeenAt: now, lastSeenAt: now, severity: 'high', status: 'observed', lastMessage: 'x', sampleLines: [],
        }];
      }
      return store.ingestEvent({
        sourceIntegrationId: 'gw-a', eventType, severity: 'high', summary: 'x', payload: { srcIp },
      }).correlatedIncidentId!;
    };
    const blocked = () => gateways.map((g) => [...new Set((g.nftRules ?? []).map((rule) => rule.ip))]);
    const device = (hostname: string) => store.getState().devices.find((d) => d.hostname === hostname)!;
    const incident = (id: string) => store.getState().incidents.find((i) => i.id === id)!;
    return { store, state, discover, alert, blocked, device, incident };
  }

  it.each(['L2', 'L3'] as const)('is refused when machines share its MAC, but the exact address can be blocked (%s)', async (level) => {
    const { store, discover, alert, blocked, incident } = setup(level);
    discover('tv', LAPTOP, '192.168.1.20');
    discover('tv', LAPTOP, '192.168.1.21');
    const id = alert('router.access_attempt', '192.168.1.21');
    const pending = level === 'L3' ? (await store.proposePolicyAction(quarantine(id))).execution : undefined;
    discover('tv', LAPTOP, '192.168.1.20');

    if (pending) await expect(store.approveL3Execution(pending.id)).rejects.toThrow('192.168.1.21');
    await expect(store.proposePolicyAction(quarantine(id))).rejects.toThrow('192.168.1.21');
    expect(blocked()).toEqual([[], []]);
    await store.blockRouterAccessAttempt('try', 600);
    expect(blocked()).toEqual([['192.168.1.21'], []]);
    expect(incident(id).status).toBe('contained');
  });

  it('is refused when one discovery lists several addresses for its MAC', async () => {
    const { store, alert, blocked } = setup();
    store['upsertDiscoveredDevices'](
      ['192.168.1.21', '192.168.1.20'].map((ip) => ({ hostname: 'tv', ip, mac: LAPTOP, segment: 'lan', deviceType: 'iot' as const })),
      'site-home',
    );
    const id = alert('ids.alert', '192.168.1.20');
    // An incident from an older version, whose event is no longer in the recent list.
    delete store['state'].incidents[0].lastSourceIp;
    store['state'].events = [];
    await expect(store.proposePolicyAction(quarantine(id))).rejects.toThrow('192.168.1.21');
    expect(blocked()).toEqual([[], []]);
  });

  it('works for a device with several addresses after the events are gone', async () => {
    const { store, state, discover, alert, blocked } = setup();
    for (const ip of ['192.168.1.20', '192.168.1.21', '192.168.1.20']) discover('nas', LAPTOP, ip);
    const id = alert('ids.alert', '192.168.1.20');
    state.events = [];
    await store.proposePolicyAction(quarantine(id));
    expect(blocked()).toEqual([['192.168.1.20'], []]);
  });

  it('uses the last alert while the router still lists the old address', async () => {
    const { store, discover, alert, blocked } = setup();
    discover('tv', LAPTOP, '192.168.1.20');
    const id = alert('ids.alert', '192.168.1.20');
    for (const ip of ['192.168.1.30', '192.168.1.20', '192.168.1.30']) discover('tv', LAPTOP, ip);
    await expect(store.proposePolicyAction(quarantine(id))).rejects.toThrow('192.168.1.20');
    expect(alert('ids.alert', '192.168.1.30')).toBe(id);
    // The last alert came from .30, so .20 is refused again.
    discover('tv', LAPTOP, '192.168.1.20');
    await expect(store.proposePolicyAction(quarantine(id))).rejects.toThrow('192.168.1.30');
    discover('tv', LAPTOP, '192.168.1.30');
    await store.proposePolicyAction(quarantine(id));
    expect(blocked()).toEqual([['192.168.1.30'], []]);
  });

  it.each(['incident', 'router attempt'])('works after the device is removed and discovered again (%s)', async (from) => {
    const { store, discover, alert, blocked, device } = setup();
    discover('laptop', LAPTOP, '192.168.1.20');
    const id = alert('router.access_attempt', '192.168.1.20');
    store.removeDevice(device('laptop').id);
    discover('laptop', LAPTOP, '192.168.1.20');
    if (from === 'incident') await store.proposePolicyAction(quarantine(id));
    else await store.blockRouterAccessAttempt('try', 600);
    expect(blocked()).toEqual([['192.168.1.20'], []]);
  });

  it('is refused if the device is discovered again with another address', async () => {
    const { store, discover, alert, blocked, device } = setup();
    discover('laptop', LAPTOP, '192.168.1.20');
    const id = alert('ids.alert', '192.168.1.20');
    store.removeDevice(device('laptop').id);
    discover('laptop', LAPTOP, '192.168.1.21');
    await expect(store.proposePolicyAction(quarantine(id))).rejects.toThrow('novo alerta');
    expect(blocked()).toEqual([[], []]);
  });

  it.each(['L2', 'L3'] as const)('is refused after its record is removed, if another device has the address (%s)', async (level) => {
    const { store, discover, alert, blocked, device } = setup(level);
    discover('phone', PHONE, '192.168.1.77');
    const id = alert('ids.alert', '192.168.1.77');
    const pending = level === 'L3' ? (await store.proposePolicyAction(quarantine(id))).execution : undefined;
    discover('laptop', LAPTOP, '192.168.1.77');
    store.removeDevice(device('phone').id);

    if (pending) await expect(store.approveL3Execution(pending.id)).rejects.toThrow('laptop');
    await expect(store.proposePolicyAction(quarantine(id))).rejects.toThrow('laptop');
    expect(blocked()).toEqual([[], []]);
  });

  it.each(['by discovery', 'by hand'])('follows a contained device that moves (%s), and keeps the old rule', async (how) => {
    const { store, state, discover, alert, blocked, device, incident } = setup();
    discover('laptop', LAPTOP, '192.168.1.77');
    discover('other', PHONE, '10.0.0.20');
    const id = alert('ids.alert', '192.168.1.77');
    const { execution } = await store.proposePolicyAction(quarantine(id));
    // As saved by an older version.
    delete state.executions.find((e) => e.id === execution.id)!.siteId;

    if (how === 'by hand') store.updateDevice(device('laptop').id, { siteId: 'site-b', ip: '10.0.0.20' });
    else discover('laptop', LAPTOP, '10.0.0.20', 'site-b');
    expect(incident(id)).toMatchObject({ siteId: 'site-b', status: 'investigating' });
    // The gateway of the old site must still restore its rule after a reboot.
    const old = state.executions.find((e) => e.id === execution.id)!;
    expect(['site-home', 'site-b'].map((site) => store['isBlockInSite'](old, site))).toEqual([true, false]);

    await store.rollbackExecution(execution.id);
    await store.proposePolicyAction(quarantine(id));
    expect(blocked()).toEqual([[], ['10.0.0.20']]);
    expect([device('laptop').status, device('other').status]).toEqual(['isolated', 'nominal']);
  });

  it('follows the device when a resolved incident is opened again', () => {
    const { store, discover, alert, incident } = setup();
    discover('laptop', LAPTOP, '192.168.1.77');
    const id = alert('ids.alert', '192.168.1.77');
    store.updateIncidentStatus(id, 'resolved');
    discover('laptop', LAPTOP, '10.0.0.20', 'site-b');
    expect(incident(id).siteId).toBe('site-home');
    store.updateIncidentStatus(id, 'open');
    expect(incident(id).siteId).toBe('site-b');
  });

  it.each([
    ['another device took it', '192.168.1.80', 'site-home', true, false],
    ['nobody has it', '192.168.1.80', 'site-home', false, false],
    ['the device moved', '10.0.0.20', 'site-b', true, false],
    ['the events are gone', '192.168.1.80', 'site-home', true, true],
  ] as const)('from an old router attempt is refused when the address changed (%s)', async (_name, ip, siteId, isReused, isEvicted) => {
    const { store, state, discover, alert, blocked, incident } = setup();
    discover('phone', PHONE, '192.168.1.77');
    const id = alert('router.access_attempt', '192.168.1.77');
    discover('phone', PHONE, ip, siteId);
    if (isReused) discover('laptop', LAPTOP, '192.168.1.77');
    if (isEvicted) state.events = [];
    await expect(store.blockRouterAccessAttempt('try', 600)).rejects.toThrow('phone');
    expect(blocked()).toEqual([[], []]);
    expect(incident(id).status).toBe('open');
  });

  it('from a router attempt still works for the device that has the address now', async () => {
    const { store, discover, alert, blocked, device } = setup();
    discover('phone', PHONE, '192.168.1.77');
    discover('phone', PHONE, '192.168.1.80');
    discover('laptop', LAPTOP, '192.168.1.77');
    alert('router.access_attempt', '192.168.1.77');
    await store.blockRouterAccessAttempt('try', 600);
    expect(blocked()).toEqual([['192.168.1.77'], []]);
    expect(device('laptop').status).toBe('isolated');
  });

  it('is refused in a site without a live gateway', async () => {
    const { store, discover, alert, blocked, device } = setup('L2', false);
    discover('laptop', LAPTOP, '192.168.1.77');
    const id = alert('ids.alert', '192.168.1.77');
    discover('laptop', LAPTOP, '10.0.0.20', 'site-b');
    await expect(store.proposePolicyAction(quarantine(id))).rejects.toThrow('site-b');
    expect(blocked()).toEqual([[], []]);
    expect(device('laptop').status).not.toBe('isolated');
  });
});

describe('a sync with a real router reply', () => {
  const LAPTOP = 'AA:BB:CC:00:00:09';
  const CABLE = 'AA:BB:CC:00:00:0A';
  const PRINTER = 'AA:BB:CC:00:00:0B';
  const HOME_IP = '192.168.1.20';
  const quarantine = (incidentId: string) => ({ incidentId, policyId: 'pol-iot-quarantine', ttlSeconds: 600 });
  type Router = { live: Array<[ip: string, mac: string, state?: string, dev?: string]>; names: Array<[mac: string, name: string, ip: string]> };

  function setup() {
    const gateways = [newGateway(), network.add('openwrt', 'http://192.0.2.2')];
    const siteB = { ...service('gw-b', 'openwrt-rpcd', 'http://192.0.2.2'), siteId: 'site-b' };
    const store = startForNewBlock([OPENWRT, siteB]);
    const state = store['state'];
    state.incidents = [];
    state.devices = [];
    state.routerAccessAttempts = [];
    const sync = async (index: number, { live, names }: Router) => {
      vi.setSystemTime(Date.now() + 60_000);
      gateways[index].override = (_path, _method, body) => {
        const [, object, method, args] = body?.params ?? [];
        const reply = (data: unknown) => ({ json: { result: [0, data] } });
        if (object === 'luci-rpc') {
          return reply(Object.fromEntries(names.map(([mac, name, ip]) => [mac, { name, ipaddrs: [ip] }])));
        }
        if (object === 'file' && method === 'exec' && args.command === 'ip') {
          const stdout = live.map(([ip, mac, state = 'REACHABLE', dev = 'br-lan']) => `${ip} dev ${dev} lladdr ${mac} ${state}\n`).join('');
          return reply({ code: 0, stdout });
        }
        return undefined;
      };
      await store.syncIntegration(index === 0 ? 'gw-a' : 'gw-b');
    };
    const alert = (srcIp: string, sourceIntegrationId = 'gw-a') => {
      vi.setSystemTime(Date.now() + 1000);
      return store.ingestEvent({
        sourceIntegrationId, eventType: 'ids.alert', severity: 'high', summary: 'x', payload: { srcIp },
      }).correlatedIncidentId!;
    };
    const block = async (id: string) => (await store.proposePolicyAction(quarantine(id))).execution;
    const blocked = () => gateways.map((g) => [...new Set((g.nftRules ?? []).map((rule) => rule.ip))]);
    const devices = (hostname: string) => state.devices.filter((d) => d.hostname === hostname);
    const incident = (id: string) => state.incidents.find((i) => i.id === id)!;
    return { store, state, gateways, sync, alert, block, blocked, devices, incident };
  }

  it.each(['is there', 'is away'])('does not give a device an old address that another one uses (device %s)', async (where) => {
    const { sync, alert, block, blocked, devices, incident } = setup();
    const names: Router['names'] = [[LAPTOP, 'laptop', HOME_IP], [PRINTER, 'printer', HOME_IP]];
    await sync(0, { live: [[HOME_IP, LAPTOP]], names });
    const id = alert(HOME_IP);
    await sync(0, { live: [[HOME_IP, PRINTER], ...(where === 'is there' ? [['192.168.1.30', LAPTOP] as [string, string]] : [])], names });
    // The printer is quiet now, so the router only remembers both.
    await sync(0, { live: [['192.168.1.99', CABLE]], names });
    expect(incident(alert(HOME_IP)).deviceHostname).toBe('printer');
    if (where === 'is there') {
      // The router remembers another address than the last live one.
      await expect(block(id)).rejects.toThrow('192.168.1.30');
      await sync(0, { live: [['192.168.1.30', LAPTOP]], names });
      await block(id);
      expect(blocked()).toEqual([['192.168.1.30'], []]);
    } else {
      await expect(block(id)).rejects.toThrow('printer');
      expect(blocked()).toEqual([[], []]);
    }
    expect(devices('printer')[0].status).not.toBe('isolated');
  });

  it('blocks a computer that changed from Wi-Fi to cable after a new alert', async () => {
    const { sync, alert, block, blocked } = setup();
    const names: Router['names'] = [[LAPTOP, 'laptop', HOME_IP], [CABLE, 'Laptop', HOME_IP]];
    await sync(0, { live: [[HOME_IP, LAPTOP]], names });
    const id = alert(HOME_IP);
    await sync(0, { live: [[HOME_IP, CABLE]], names });
    await expect(block(id)).rejects.toThrow('novo alerta');
    await block(alert(HOME_IP));
    expect(blocked()).toEqual([[HOME_IP], []]);
  });

  it('does not mix up two phones that have the same name', async () => {
    const { sync, alert, block, blocked } = setup();
    await sync(0, { live: [[HOME_IP, LAPTOP]], names: [[LAPTOP, 'iPhone', HOME_IP]] });
    const id = alert(HOME_IP);
    await sync(0, { live: [[HOME_IP, CABLE]], names: [[LAPTOP, 'iPhone', HOME_IP], [CABLE, 'iPhone', HOME_IP]] });
    await expect(block(id)).rejects.toThrow('iPhone');
    await sync(0, { live: [[HOME_IP, CABLE], ['192.168.1.30', LAPTOP]], names: [[LAPTOP, 'iPhone', '192.168.1.30']] });
    await block(id);
    expect(blocked()).toEqual([['192.168.1.30'], []]);
  });

  it.each([
    ['another device has the address', [[LAPTOP, 'laptop', '192.168.1.30'], [PRINTER, 'printer', HOME_IP]], [], '192.168.1.30'],
    ['only another device is listed', [[PRINTER, 'printer', HOME_IP]], [], undefined],
    ['the device has a new address', [[LAPTOP, 'laptop', '192.168.1.30']], [], '192.168.1.30'],
    ['the old neighbour is stale', [[LAPTOP, 'laptop', '192.168.1.30'], [PRINTER, 'printer', HOME_IP]], [[HOME_IP, LAPTOP, 'STALE']], '192.168.1.30'],
  ] as Array<[string, Router['names'], Router['live'], string | undefined]>)(
    'refuses a block until a live listing settles the address (%s)',
    async (_name, names, live, newIp) => {
      const { store, state, sync, alert, block, blocked } = setup();
      await sync(0, { live: [[HOME_IP, LAPTOP], ['192.168.1.40', PRINTER]], names: [[LAPTOP, 'laptop', HOME_IP]] });
      const id = alert(HOME_IP);
      for (const policy of state.policies) policy.maxAutonomyLevel = 'L3';
      const pending = await block(id);
      await sync(0, { live, names });
      await expect(store.approveL3Execution(pending.id)).rejects.toThrow('não aplicado');
      for (const policy of state.policies) policy.maxAutonomyLevel = 'L2';
      await expect(block(id)).rejects.toThrow('não confirma');
      expect(blocked()).toEqual([[], []]);

      await sync(0, { live: [[newIp ?? HOME_IP, LAPTOP]], names });
      await block(id);
      expect(blocked()).toEqual([[newIp ?? HOME_IP], []]);
    },
  );

  it.each(['absent', 'stale'])('still blocks a quiet device (%s)', async (row) => {
    const { sync, alert, block, blocked } = setup();
    const names: Router['names'] = [[LAPTOP, 'laptop', HOME_IP]];
    await sync(0, { live: [[HOME_IP, LAPTOP]], names });
    const id = alert(HOME_IP);
    await sync(0, { live: row === 'stale' ? [[HOME_IP, LAPTOP, 'STALE']] : [], names });
    await block(id);
    expect(blocked()).toEqual([[HOME_IP], []]);
  });

  it('moves the devices of a corrected gateway, also the quiet ones', async () => {
    const { store, state, sync, alert, block, blocked, devices, incident } = setup();
    const names: Router['names'] = [[LAPTOP, 'laptop', HOME_IP]];
    await sync(0, { live: [[HOME_IP, LAPTOP]], names });
    const id = alert(HOME_IP);
    const execution = await block(id);
    await store.updateIntegrationConfig('gw-a', { siteId: 'site-c' });
    expect(incident(id)).toMatchObject({ siteId: 'site-c', status: 'contained' });
    await store.rollbackExecution(execution.id);
    expect(devices('laptop')).toMatchObject([{ siteId: 'site-c', status: 'attention' }]);
    expect(state.devices.some((d) => d.siteId === 'site-home')).toBe(false);
    await sync(0, { live: [], names });
    await block(id);
    expect(blocked()).toEqual([[HOME_IP], []]);
  });

  it('leaves the devices of another gateway when the site of a gateway is corrected', async () => {
    const { store, state, sync, devices } = setup();
    const names: Router['names'] = [[LAPTOP, 'laptop', HOME_IP]];
    state.integrations[1].siteId = 'site-home';
    await sync(0, { live: [[HOME_IP, LAPTOP]], names });
    await store.updateIntegrationConfig('gw-b', { siteId: 'site-c' });
    expect(devices('laptop')).toMatchObject([{ siteId: 'site-home' }]);
  });

  it.each(['first', 'last'])('keeps the live address of a device that has a stale row (live row %s)', async (order) => {
    const { sync, alert, block, blocked, devices } = setup();
    await sync(0, { live: [[HOME_IP, LAPTOP]], names: [[LAPTOP, 'laptop', HOME_IP]] });
    const id = alert(HOME_IP);
    const rows: Router['live'] = [['192.168.1.30', LAPTOP], [HOME_IP, LAPTOP, 'STALE']];
    await sync(0, { live: order === 'first' ? rows : rows.reverse(), names: [[LAPTOP, 'laptop', '192.168.1.30']] });
    expect(devices('laptop')).toMatchObject([{ ip: '192.168.1.30' }]);
    // Two machines behind a repeater look the same, so only a new alert tells which address to block.
    await expect(block(id)).rejects.toThrow('vários endereços');
    await block(alert('192.168.1.30'));
    expect(blocked()).toEqual([['192.168.1.30'], []]);
  });

  it.each([
    ['another device', [[PRINTER, 'printer', HOME_IP]]],
    ['its old address', [[LAPTOP, 'laptop', '192.168.1.99']]],
  ] as Array<[string, Router['names']]>)('ignores an old name entry on a second gateway (%s)', async (_name, oldNames) => {
    const { state, sync, alert, block, blocked } = setup();
    state.integrations[1].siteId = 'site-home';
    const names: Router['names'] = [[LAPTOP, 'laptop', HOME_IP]];
    for (let i = 0; i < 3; i += 1) {
      await sync(0, { live: [[HOME_IP, LAPTOP]], names });
      await sync(1, { live: [], names: oldNames });
    }
    const id = alert(HOME_IP);
    // Once the first gateway does not see the device either, the entry counts.
    await sync(0, { live: [], names: [] });
    await sync(1, { live: [], names: oldNames });
    await expect(block(id)).rejects.toThrow('não confirma');
    await sync(0, { live: [[HOME_IP, LAPTOP]], names });
    await sync(1, { live: [], names: oldNames });
    await block(id);
    expect(blocked()).toEqual([[HOME_IP], [HOME_IP]]);
  });

  it.each([[0, 1], [1, 0]])('keeps a conflict that only one gateway of the site reports (order %i, %i)', async (...order) => {
    const { state, sync, alert, block, blocked } = setup();
    state.integrations[1].siteId = 'site-home';
    const names: Router['names'] = [[LAPTOP, 'laptop', HOME_IP]];
    await sync(0, { live: [[HOME_IP, LAPTOP]], names });
    const id = alert(HOME_IP);
    // The laptop is quiet, and only one gateway knows its new address.
    const replies: Router[] = [{ live: [], names: [[LAPTOP, 'laptop', '192.168.1.30']] }, { live: [], names }];
    for (const index of order) await sync(index, replies[index]);
    await expect(block(id)).rejects.toThrow('não confirma');
    expect(blocked()).toEqual([[], []]);
  });

  it.each(['nginx-proxy-manager', 'opnsense-api', 'openwrt-rpcd'] as const)(
    'moves the devices of a corrected gateway although a %s that lists none stays',
    async (kind) => {
      const { store, state, sync, alert, block, blocked, devices } = setup();
      const mode = kind === 'opnsense-api' ? 'live' : 'mock';
      await sync(0, { live: [[HOME_IP, LAPTOP]], names: [[LAPTOP, 'laptop', HOME_IP]] });
      const execution = await block(alert(HOME_IP));
      state.integrations.push({ ...service('other', kind, 'http://192.0.2.7'), domain: 'gateway', mode, siteId: 'site-home' });
      await store.updateIntegrationConfig('gw-a', { siteId: 'site-c' });
      expect(devices('laptop')).toMatchObject([{ siteId: 'site-c', status: 'isolated' }]);
      await store.rollbackExecution(execution.id);
      expect(blocked()).toEqual([[], []]);
      expect(devices('laptop')).toMatchObject([{ status: 'attention' }]);
    },
  );

  it.each([
    ['never synced', false, 'open'], ['synced at the wrong site', true, 'open'], ['has an active block', false, 'blocked'],
  ] as const)('keeps devices that a corrected gateway never listed (it %s)', async (_name, hasSynced, when) => {
    const { store, state, sync, alert, block, blocked, devices, incident } = setup();
    const opnsense = network.add('opnsense', 'http://192.0.2.3');
    state.integrations.push({ ...service('opn', 'opnsense-api', 'http://192.0.2.3'), siteId: 'site-home' });
    store['persistence'].setServiceCredential('opn', 'user', 'secret');
    // The OpenWrt starts at its right site for the active block, so that only OPNsense has the rule.
    if (when === 'open') state.integrations[1].siteId = 'site-home';
    state.integrations.shift();
    store['upsertDiscoveredDevices'](
      [{ hostname: 'camera', ip: HOME_IP, mac: PRINTER, segment: 'IoT', deviceType: 'iot' }], 'site-home',
    );
    const id = alert(HOME_IP, 'opn');
    if (when === 'blocked') {
      await block(id);
      await store.updateIntegrationConfig('gw-b', { siteId: 'site-home' });
    }
    if (hasSynced) await sync(1, { live: [['192.168.1.55', LAPTOP]], names: [[LAPTOP, 'office-pc', '192.168.1.55']] });
    await store.updateIntegrationConfig('gw-b', { siteId: 'site-b' });

    expect(devices('camera')).toMatchObject([{ siteId: 'site-home', status: when === 'blocked' ? 'isolated' : 'attention' }]);
    if (hasSynced) expect(devices('office-pc')).toMatchObject([{ siteId: 'site-b' }]);
    if (when === 'open') await block(id);
    expect(incident(id)).toMatchObject({ siteId: 'site-home', status: 'contained' });
    expect(blocked()).toEqual([[], []]);
    expect([...opnsense.alias]).toEqual([HOME_IP]);
  });

  it('keeps a device that another gateway of the old site also listed', async () => {
    const { store, state, sync, devices } = setup();
    state.integrations[1].siteId = 'site-home';
    const reply: Router = { live: [[HOME_IP, LAPTOP]], names: [[LAPTOP, 'laptop', HOME_IP]] };
    await sync(0, reply);
    await sync(1, reply);
    await store.updateIntegrationConfig('gw-b', { siteId: 'site-c' });
    expect(devices('laptop')).toMatchObject([{ siteId: 'site-home' }]);
  });

  it('keeps the interface and segment of an idle device', async () => {
    const { sync, devices } = setup();
    const names: Router['names'] = [[LAPTOP, 'camera', HOME_IP]];
    await sync(0, { live: [[HOME_IP, LAPTOP, 'REACHABLE', 'br-iot']], names });
    const { interfaceName, segment } = devices('camera')[0];
    expect(interfaceName).toBe('br-iot');
    for (const live of [[[HOME_IP, LAPTOP, 'STALE', 'br-iot']], []] as Array<Router['live']>) {
      await sync(0, { live, names });
      expect(devices('camera')).toMatchObject([{ interfaceName, segment }]);
    }
  });

  it.each(['moved', 'left'])('does not give an old address back from a stale row of a second gateway (device %s)', async (how) => {
    const { state, sync, alert, block, blocked, incident } = setup();
    state.integrations[1].siteId = 'site-home';
    const old: Router = { live: [[HOME_IP, LAPTOP, 'STALE']], names: [] };
    await sync(0, { live: [[HOME_IP, LAPTOP]], names: [[LAPTOP, 'laptop', HOME_IP]] });
    const id = alert(HOME_IP);
    await sync(1, old);
    const moved: Router['live'] = how === 'moved' ? [['192.168.1.30', LAPTOP]] : [];
    await sync(0, { live: [...moved, [HOME_IP, PRINTER]], names: [[PRINTER, 'printer', HOME_IP]] });
    await sync(1, old);
    expect(incident(alert(HOME_IP)).deviceHostname).toBe('printer');
    if (how === 'left') await expect(block(id)).rejects.toThrow('printer');
    else await block(id).catch(() => undefined);
    expect(blocked().flat()).not.toContain(HOME_IP);
  });

  it.each(['first', 'last'])('keeps the last live address when both rows are stale (new row %s)', async (order) => {
    const { sync, alert, block, blocked, devices } = setup();
    const names: Router['names'] = [[LAPTOP, 'laptop', '192.168.1.30']];
    await sync(0, { live: [[HOME_IP, LAPTOP]], names: [[LAPTOP, 'laptop', HOME_IP]] });
    await sync(0, { live: [['192.168.1.30', LAPTOP], [HOME_IP, LAPTOP, 'STALE']], names });
    const id = alert('192.168.1.30');
    const rows: Router['live'] = [['192.168.1.30', LAPTOP, 'STALE'], [HOME_IP, LAPTOP, 'STALE']];
    // Longer than a live listing counts as recent.
    for (let i = 0; i < 20; i += 1) await sync(0, { live: order === 'first' ? rows : [...rows].reverse(), names });
    expect(devices('laptop')).toMatchObject([{ ip: '192.168.1.30' }]);
    await block(id);
    expect(blocked()).toEqual([['192.168.1.30'], []]);
  });

  // The laptop had the address. Then the gateway that saw it goes away, and a quiet printer gets the address.
  const gone = ['is removed', 'is set to mock', 'fails to sync', 'is not synced', 'is added again'] as const;
  const arrivals = ['as a new stale row', 'as a new name entry', 'from another address', 'back from before'] as const;
  const cases = gone.flatMap((how) =>
    arrivals.flatMap((arrival) =>
      [5, 26 * 60].flatMap((minutes) => [true, false].map((hasNames) => ({ how, arrival, minutes, hasNames }))),
    ),
  );
  it.each(cases)(
    'does not block the next holder of an address (gateway $how, printer $arrival, $minutes min, names $hasNames)',
    async ({ how, arrival, minutes, hasNames }) => {
      const { store, state, gateways, sync, alert, block, blocked, incident } = setup();
      const [first, second] = how === 'is added again' ? [0, 0] : [0, 1];
      state.integrations[1].siteId = 'site-home';
      const reply = (live: Router['live'], names: Router['names']): Router => ({ live, names: hasNames ? names : [] });
      if (arrival === 'back from before') await sync(first, reply([[HOME_IP, PRINTER]], [[PRINTER, 'printer', HOME_IP]]));
      const known = arrival === 'from another address' || arrival === 'back from before';
      const old = reply(
        [[HOME_IP, LAPTOP], ...(known ? [['192.168.1.40', PRINTER] as [string, string]] : [])],
        [[LAPTOP, 'laptop', HOME_IP], ...(known ? [[PRINTER, 'printer', '192.168.1.40'] as [string, string, string]] : [])],
      );
      await sync(first, old);
      if (second !== first) await sync(second, old);
      const id = alert(HOME_IP);

      const gatewayId = second === 0 ? 'gw-a' : 'gw-b';
      if (how === 'is removed' || how === 'is added again') await store.removeIntegration(gatewayId);
      if (how === 'is set to mock') await store.updateIntegrationConfig(gatewayId, { mode: 'mock' });
      vi.setSystemTime(Date.now() + minutes * 60_000);
      if (how === 'fails to sync') {
        gateways[1].mode = 'offline';
        await store.syncIntegration('gw-b').catch(() => undefined);
      }
      const now: Router = arrival === 'as a new name entry'
        ? { live: [], names: [[PRINTER, 'printer', HOME_IP]] }
        : reply([[HOME_IP, PRINTER, 'STALE']], [[PRINTER, 'printer', HOME_IP]]);
      // The gateway that was added again answers as the second one, under a new ID.
      await sync(how === 'is added again' ? 1 : 0, now);

      await expect(block(id)).rejects.toThrow('Bloqueio não aplicado');
      expect(blocked()).toEqual([[], []]);
      if (arrival === 'as a new stale row') {
        const fresh = alert(HOME_IP, how === 'is added again' ? 'gw-b' : 'gw-a');
        expect(incident(fresh)).not.toMatchObject({ deviceHostname: 'laptop' });
        gateways[1].mode = 'online';
        await block(fresh);
        expect(blocked().flat()).toContain(HOME_IP);
      }
    },
  );

  it('ignores the name entries of a removed gateway', async () => {
    const { store, state, sync, alert, block, blocked } = setup();
    state.integrations[1].siteId = 'site-home';
    const names: Router['names'] = [[LAPTOP, 'laptop', HOME_IP]];
    await sync(0, { live: [[HOME_IP, LAPTOP]], names });
    await sync(1, { live: [], names: [[LAPTOP, 'laptop', '192.168.1.30']] });
    const id = alert(HOME_IP);
    await expect(block(id)).rejects.toThrow('não confirma');
    await store.removeIntegration('gw-b');
    await sync(0, { live: [[HOME_IP, LAPTOP, 'STALE']], names });
    await block(id);
    expect(blocked()).toEqual([[HOME_IP], []]);
  });

  it('takes a new address that the router only lists as stale', async () => {
    const { sync, devices } = setup();
    await sync(0, { live: [[HOME_IP, LAPTOP]], names: [[LAPTOP, 'laptop', HOME_IP]] });
    const rows: Router['live'] = [['192.168.1.30', LAPTOP, 'STALE'], [HOME_IP, LAPTOP, 'STALE']];
    for (let i = 0; i < 2; i += 1) await sync(0, { live: rows, names: [[LAPTOP, 'laptop', '192.168.1.30']] });
    expect(devices('laptop')).toMatchObject([{ ip: '192.168.1.30' }]);
  });

  it('does not move the devices when the gateway is replaced by another router', async () => {
    const { store, sync, devices } = setup();
    await sync(0, { live: [[HOME_IP, LAPTOP]], names: [[LAPTOP, 'laptop', HOME_IP]] });
    await store.updateIntegrationConfig('gw-a', { siteId: 'site-c', liveEndpointUrl: 'http://192.0.2.9/ubus' });
    expect(devices('laptop')).toMatchObject([{ siteId: 'site-home' }]);
  });

  it('still adds a device that the router only remembers', async () => {
    const { sync, devices } = setup();
    await sync(0, { live: [], names: [[LAPTOP, 'laptop', HOME_IP]] });
    expect(devices('laptop')).toMatchObject([{ ip: HOME_IP, siteId: 'site-home' }]);
  });

  it.each(['is gone', 'is stale'])('moves a device back although the other router remembers it (its row %s)', async (row) => {
    const old = (ip: string): Router['live'] => (row === 'is stale' ? [[ip, LAPTOP, 'STALE']] : []);
    const { sync, alert, block, blocked, devices, incident } = setup();
    const homeNames: Router['names'] = [[LAPTOP, 'laptop', HOME_IP]];
    const officeNames: Router['names'] = [[LAPTOP, 'laptop', '10.0.0.5']];
    await sync(0, { live: [[HOME_IP, LAPTOP]], names: homeNames });
    await sync(0, { live: [], names: homeNames });
    await sync(1, { live: [['10.0.0.5', LAPTOP]], names: officeNames });
    for (let i = 0; i < 20; i += 1) await sync(0, { live: old(HOME_IP), names: homeNames });
    expect(devices('laptop')).toMatchObject([{ siteId: 'site-b', ip: '10.0.0.5' }]);
    const id = alert('10.0.0.5', 'gw-b');
    for (let i = 0; i < 20; i += 1) {
      await sync(0, { live: [[HOME_IP, LAPTOP]], names: homeNames });
      await sync(1, { live: old('10.0.0.5'), names: officeNames });
    }
    expect(devices('laptop')).toMatchObject([{ siteId: 'site-home', ip: HOME_IP }]);
    expect(incident(id).siteId).toBe('site-home');
    await block(id);
    expect(blocked()).toEqual([[HOME_IP], []]);
  });

  it('blocks the same address at two sites, but only once on each gateway', async () => {
    const { store, sync, alert, block, blocked, devices } = setup();
    await sync(0, { live: [[HOME_IP, LAPTOP]], names: [[LAPTOP, 'laptop', HOME_IP]] });
    await sync(1, { live: [[HOME_IP, PRINTER]], names: [[PRINTER, 'printer', HOME_IP]] });
    const home = alert(HOME_IP);
    const [first] = await Promise.all([block(home), block(alert(HOME_IP, 'gw-b'))]);
    expect(blocked()).toEqual([[HOME_IP], [HOME_IP]]);
    await expect(block(home)).rejects.toEqual(code('BLOCK_OUTSTANDING'));

    await store.rollbackExecution(first.id);
    expect(blocked()).toEqual([[], [HOME_IP]]);
    expect([devices('laptop')[0].status, devices('printer')[0].status]).toEqual(['attention', 'isolated']);
  });

  it('keeps and restores a block when the site of its gateway is corrected', async () => {
    const { store, state, gateways, sync, alert, block, blocked, devices, incident } = setup();
    const reply: Router = { live: [[HOME_IP, LAPTOP]], names: [[LAPTOP, 'laptop', HOME_IP]] };
    await sync(0, reply);
    const id = alert(HOME_IP);
    const execution = await block(id);
    await store.updateIntegrationConfig('gw-a', { siteId: 'site-c' });
    gateways[0].nftRules = null;
    await sync(0, reply);
    expect(blocked()).toEqual([[HOME_IP], []]);
    expect(incident(id)).toMatchObject({ siteId: 'site-c', status: 'contained' });
    expect(devices('laptop')).toMatchObject([{ siteId: 'site-c', status: 'isolated' }]);

    await store.rollbackExecution(execution.id);
    expect(blocked()).toEqual([[], []]);
    expect(state.devices.some((d) => d.status === 'isolated')).toBe(false);
  });

  it.each(['incident', 'router attempt'])('blocks an external address after the site of its gateway is corrected (%s)', async (from) => {
    const { store, state, block, blocked, incident } = setup();
    const now = new Date().toISOString();
    state.routerAccessAttempts = [{
      id: 'try', sourceIntegrationId: 'gw-a', siteId: 'site-home', srcIp: '203.0.113.9', service: 'ssh', attemptsCount: 9,
      firstSeenAt: now, lastSeenAt: now, severity: 'high', status: 'observed', lastMessage: 'x', sampleLines: [],
    }];
    const report = (sourceIntegrationId: string, srcIp: string) => store.ingestEvent({
      sourceIntegrationId, eventType: 'router.access_attempt', severity: 'high', summary: 'x', payload: { srcIp },
    }).correlatedIncidentId!;
    const id = report('gw-a', '203.0.113.9');
    const other = report('gw-b', '203.0.113.10');
    await store.updateIntegrationConfig('gw-a', { siteId: 'site-c' });
    expect([incident(id).siteId, incident(other).siteId]).toEqual(['site-c', 'site-b']);
    if (from === 'incident') await block(id);
    else await store.blockRouterAccessAttempt('try', 600);
    expect(blocked()).toEqual([['203.0.113.9'], []]);
  });
});

describe('a manual DNS change', () => {
  const manual: Array<[string, (store: OpenShieldStore, listStatus: 'blocked' | 'allowed') => Promise<unknown>]> = [
    ['add', (store, listStatus) => store.addDnsInsight({ domain: DOMAIN.toUpperCase(), listStatus })],
    ['update', (store, listStatus) => store.updateDnsListStatus('ins-1', listStatus)],
  ];

  it.each(manual)('is refused for a domain with an outstanding block (%s)', async (_name, run) => {
    const server = addAdguard();
    const store = startWith([ADGUARD], [dnsBlock({ gatewayResults: [result('dns-a', 'applied', true)] })]);
    await expect(run(store, 'allowed')).rejects.toEqual(code('BLOCK_OUTSTANDING'));
    expect(server.calls).toEqual([]);
    expect(store.getState().dnsInsights[0].listStatus).toBe('blocked');
  });

  it.each(manual)('cannot block while the kill switch is active, but can allow (%s)', async (_name, run) => {
    const server = addAdguard([]);
    const store = startWith([ADGUARD], []);
    await store.triggerKillSwitch(true);
    await expect(run(store, 'blocked')).rejects.toMatchObject({ status: 403 });
    expect(server.calls).toEqual([]);
    await run(store, 'allowed');
    expect(server.adguardRules).toEqual([`@@||${DOMAIN}^`]);
  });

  it.each(manual.flatMap(([name, run]) => [[name, 'first', run], [name, 'last', run]] as const))(
    'records each server when one fails (%s, %s server offline)',
    async (_name, position, run) => {
      const server = addAdguard([]);
      network.add('pihole', 'http://pihole.test').mode = 'offline';
      const store = startWith(position === 'first' ? [PIHOLE, ADGUARD] : [ADGUARD, PIHOLE], []);
      const before = store.getState();
      await expect(run(store, 'allowed')).rejects.toThrow(/dns-b: falhou/);
      expect(server.adguardRules).toEqual([`@@||${DOMAIN}^`]);
      const after = store.getState();
      expect(after.dnsInsights).toEqual(before.dnsInsights);
      expect(after.auditLog).toHaveLength(before.auditLog.length + 1);
      expect(after.auditLog[0]).toMatchObject({ outcome: 'denied', targetId: DOMAIN });
      expect(after.auditLog[0].detail).toMatch(/dns-a: liberação confirmado\(a\)/);
    },
  );

  it.each(['blocked', 'allowed'] as const)('removes the rule when a domain is added again as monitored (%s)', async (before) => {
    const server = addAdguard([]);
    const store = startWith([ADGUARD], []);
    await store.addDnsInsight({ domain: DOMAIN, listStatus: before });
    expect(server.adguardRules).toHaveLength(1);
    await store.addDnsInsight({ domain: DOMAIN });
    expect(server.adguardRules).toEqual([]);
    expect(store.getState().dnsInsights[0].listStatus).toBe('monitored');
  });

  it('keeps the status when the server does not remove the rule, and leaves it alone for a new domain', async () => {
    const server = addAdguard();
    server.mode = 'offline';
    const store = startWith([ADGUARD], []);
    await expect(store.addDnsInsight({ domain: DOMAIN })).rejects.toThrow(/dns-a: falhou/);
    expect(store.getState().dnsInsights[0].listStatus).toBe('blocked');
    const calls = server.calls.length;
    await store.addDnsInsight({ domain: 'new.test' });
    expect(server.calls).toHaveLength(calls);
  });
});
