import dns from 'node:dns/promises';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { parseProtectedIps } from '../server/protectedAddresses.ts';
import { OpenShieldStore } from '../server/openshieldStore.ts';
import { SqlitePersistence } from '../server/persistence.ts';
import type {
  ActionExecution,
  GatewayEnforcementDetail,
  IntegrationAdapter,
  WorkspaceState,
} from '../src/types/openshield.ts';
import { FakeNetwork } from './helpers/fakeGateways.ts';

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
  state.devices = [{ id: 'dev-1', hostname: 'cam', ip: IP, status: 'isolated' }] as WorkspaceState['devices'];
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
