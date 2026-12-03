import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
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

beforeEach(() => {
  // Only the clock is fake, so requests to the fake gateways still finish by themselves.
  vi.useFakeTimers({ toFake: ['Date'], now: START });
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openshield-containment-'));
  persistence = new SqlitePersistence(path.join(dir, 'openshield.sqlite3'));
  network = new FakeNetwork();
  vi.stubGlobal('fetch', network.fetch);
});

afterEach(async () => {
  await settle();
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
