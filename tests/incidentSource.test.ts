import { afterEach, expect, it, vi } from 'vitest';
import type { NetworkDevice, OpenShieldEventV1, WorkspaceState } from '../src/types/openshield.ts';
import { SqlitePersistence } from '../server/persistence.ts';
import { OpenShieldStore } from '../server/openshieldStore.ts';
import { buildNetworkAnomalyAlerts } from '../src/lib/anomalyAlerts.ts';
import { deriveDeviceHealth } from '../src/lib/deviceHealth.ts';

afterEach(() => vi.useRealTimers());

function createStore() {
  const persistence = new SqlitePersistence(':memory:');
  const store = new OpenShieldStore(persistence);
  store.registerManualIntegration({
    id: 'gw', name: 'Gateway', kind: 'openwrt-rpcd', domain: 'gateway', mode: 'mock', liveEndpointUrl: '',
  });
  const ingest = (eventType: OpenShieldEventV1['eventType'], payload: Record<string, unknown>, deviceId?: string) =>
    store.ingestEvent({ sourceIntegrationId: 'gw', eventType, severity: 'high', summary: 'x', payload, deviceId });
  const target = async (incidentId: string | null) => {
    const { execution } = await store.proposePolicyAction({ incidentId: incidentId ?? '', policyId: 'pol-iot-quarantine' });
    return execution.targetIp;
  };
  return { store, persistence, ingest, target };
}

it.each(['router.access_attempt', 'threat.ioc'] as const)('keeps similar addresses in separate incidents (%s)', async (type) => {
  const { store, ingest, target } = createStore();
  const first = ingest(type, { srcIp: '203.0.113.12' }).correlatedIncidentId;
  const second = ingest(type, { srcIp: '203.0.113.1' }).correlatedIncidentId;
  expect(second).not.toBe(first);
  expect(ingest(type, { srcIp: '::ffff:203.0.113.12' }).correlatedIncidentId).toBe(first);
  expect(store.getState().incidents).toHaveLength(2);
  expect(await target(first)).toBe('203.0.113.12');
  expect(await target(second)).toBe('203.0.113.1');
});

it('still knows the target after the event left the recent list', async () => {
  const { store, ingest, target } = createStore();
  const id = ingest('threat.ioc', { srcIp: '203.0.113.12' }).correlatedIncidentId;
  for (let i = 0; i < 101; i += 1) await store.syncIntegration('gw');
  expect(await target(id)).toBe('203.0.113.12');
});

it('joins the events of a known device, but not an attack from another address', async () => {
  const { store, ingest, target } = createStore();
  store['upsertDiscoveredDevices'](
    [{ id: 'cam', hostname: 'cam', ip: '192.168.1.50', segment: 'lan', deviceType: 'iot' }],
    'site-home',
  );
  const device = ingest('ids.alert', { srcIp: '192.168.1.50' }).correlatedIncidentId;
  expect(ingest('router.access_attempt', { srcIp: '192.168.1.50' }).correlatedIncidentId).toBe(device);
  const attack = ingest('router.access_attempt', { srcIp: '203.0.113.9' }, 'cam').correlatedIncidentId;
  expect(attack).not.toBe(device);
  expect(await target(device)).toBe('192.168.1.50');
  expect(await target(attack)).toBe('203.0.113.9');
});

it('uses the first event of an incident that an older version merged', async () => {
  const { persistence, ingest, target, store } = createStore();
  const first = ingest('threat.ioc', { srcIp: '203.0.113.12' });
  const second = ingest('threat.ioc', { srcIp: '203.0.113.1' });
  const state = store.getState();
  const merged = state.incidents.find((i) => i.id === first.correlatedIncidentId)!;
  delete merged.srcIp;
  merged.deviceId = 'dev-lan-unknown';
  merged.eventIds.push(second.event.eventId);
  persistence.saveSnapshot({ ...state, incidents: [merged] });
  const older = new OpenShieldStore(persistence);
  const { execution } = await older.proposePolicyAction({ incidentId: merged.id, policyId: 'pol-iot-quarantine' });
  expect(execution.targetIp).toBe('203.0.113.12');
  expect(await target(second.correlatedIncidentId)).toBe('203.0.113.1');
});

it('links a router attempt in the dashboard only to its own incident', () => {
  const { store, ingest } = createStore();
  const id = ingest('router.access_attempt', { srcIp: '203.0.113.12' }).correlatedIncidentId;
  const link = (srcIp: string) => {
    const state: WorkspaceState = store.getState();
    state.events = [];
    state.routerAccessAttempts = [{
      id: 'rtr', sourceIntegrationId: 'gw', siteId: state.context.activeSiteId, srcIp, service: 'ssh', attemptsCount: 9,
      firstSeenAt: new Date().toISOString(), lastSeenAt: new Date().toISOString(), severity: 'critical',
      status: 'observed', lastMessage: 'x', sampleLines: [],
    }];
    return JSON.stringify(buildNetworkAnomalyAlerts(state)).includes(String(id));
  };
  expect(link('203.0.113.12')).toBe(true);
  expect(link('203.0.113.1')).toBe(false);
});

it('does not use the latency of a service with a similar address', () => {
  const { store } = createStore();
  const state = store.getState();
  Object.assign(state.integrations[0], {
    domain: 'dns', liveEndpointUrl: 'http://192.168.1.12/', status: 'connected', lastLatencyMs: 77,
  });
  const latency = (ip: string) =>
    deriveDeviceHealth(
      { id: ip, hostname: '(sem-nome)', ip, deviceType: 'iot', lastSeenAt: new Date().toISOString() } as NetworkDevice,
      state,
    ).latencyMs;
  expect(latency('192.168.1.12')).toBe(77);
  expect(latency('192.168.1.1')).not.toBe(77);
});

it('blocks a router attempt of a known device in its existing incident', async () => {
  const { store, ingest } = createStore();
  store['upsertDiscoveredDevices'](
    [{ id: 'cam', hostname: 'cam', ip: '192.168.1.50', segment: 'lan', deviceType: 'iot' }],
    'site-home',
  );
  // An attack from another address, reported by the same device, is a different incident.
  const attack = ingest('router.access_attempt', { srcIp: '203.0.113.9' }, 'cam').correlatedIncidentId;
  const own = ingest('router.access_attempt', { srcIp: '192.168.1.50' }).correlatedIncidentId;
  store['state'].routerAccessAttempts = [{
    id: 'rtr', sourceIntegrationId: 'gw', siteId: 'site-home', srcIp: '192.168.1.50', service: 'ssh', attemptsCount: 9,
    firstSeenAt: new Date().toISOString(), lastSeenAt: new Date().toISOString(), severity: 'high',
    status: 'observed', lastMessage: 'x', sampleLines: [],
  }];
  const { execution, state } = await store.blockRouterAccessAttempt('rtr');
  expect(own).not.toBe(attack);
  expect(execution).toMatchObject({ incidentId: own, targetIp: '192.168.1.50' });
  expect(state.incidents).toHaveLength(2);
});

it.each(['indicator', 'externalIndicator'])('separates threats that only have an %s', async (field) => {
  const { store, ingest, target } = createStore();
  const first = ingest('threat.ioc', { [field]: '203.0.113.12' }).correlatedIncidentId;
  const second = ingest('threat.ioc', { [field]: '198.51.100.7' }).correlatedIncidentId;
  expect(second).not.toBe(first);
  expect(await target(first)).toBe('203.0.113.12');
  expect(await target(second)).toBe('198.51.100.7');
  const domain = ingest('threat.ioc', { [field]: 'evil.test' }).correlatedIncidentId;
  expect(store.getState().incidents.find((i) => i.id === domain)?.srcIp).toBeUndefined();
});

it('blocks the threat, not the unknown client that contacted it', async () => {
  const { store, ingest, target } = createStore();
  const payload = { clientIp: '192.168.1.50', externalIndicator: '203.0.113.12' };
  const unknown = ingest('threat.ioc', payload).correlatedIncidentId;
  expect(await target(unknown)).toBe('203.0.113.12');
  // A known client keeps its own incident.
  store['upsertDiscoveredDevices'](
    [{ id: 'cam', hostname: 'cam', ip: '192.168.1.50', segment: 'lan', deviceType: 'iot' }],
    'site-home',
  );
  const known = ingest('threat.ioc', payload).correlatedIncidentId;
  expect(known).not.toBe(unknown);
  expect(await target(known)).toBe('192.168.1.50');
});

it('continues the incident of an address after its device is discovered', async () => {
  const { store, ingest, target } = createStore();
  const before = ingest('ids.alert', { srcIp: '192.168.1.50' }).correlatedIncidentId;
  store['upsertDiscoveredDevices'](
    [{ id: 'cam', hostname: 'cam', ip: '192.168.1.50', segment: 'lan', deviceType: 'iot' }],
    'site-home',
  );
  expect(ingest('ids.alert', { srcIp: '192.168.1.50' }).correlatedIncidentId).toBe(before);
  expect(await target(before)).toBe('192.168.1.50');
});

it('ignores a source that is not an address, but keeps ranges apart', () => {
  const { store, ingest } = createStore();
  const srcIpOf = (srcIp: string, indicator?: string) => {
    const id = ingest('threat.ioc', { srcIp, indicator }).correlatedIncidentId;
    return store.getState().incidents.find((i) => i.id === id)?.srcIp;
  };
  expect(srcIpOf('unknown', '203.0.113.12')).toBe('203.0.113.12');
  expect(srcIpOf('unknown')).toBeUndefined();
  expect(srcIpOf('198.51.100.0/24')).toBe('198.51.100.0/24');
  expect(srcIpOf('192.0.2.0/24')).toBe('192.0.2.0/24');
});

it.each(['router.access_attempt', 'threat.ioc'] as const)('ignores the port of a source address (%s)', async (type) => {
  const { ingest, target } = createStore();
  const first = ingest(type, { srcIp: '203.0.113.5:4022' }).correlatedIncidentId;
  const second = ingest(type, { srcIp: '::ffff:198.51.100.8:4022' }).correlatedIncidentId;
  expect(second).not.toBe(first);
  expect(ingest(type, { srcIp: '203.0.113.5:9999' }).correlatedIncidentId).toBe(first);
  expect(await target(first)).toBe('203.0.113.5');
  expect(await target(second)).toBe('198.51.100.8');
});

it.each([true, false])('links the alert of a device to its own incident (own incident first: %s)', (ownFirst) => {
  const { store, ingest } = createStore();
  store['upsertDiscoveredDevices'](
    [{ id: 'cam', hostname: 'cam', ip: '192.168.1.50', segment: 'lan', deviceType: 'iot' }],
    'site-home',
  );
  const own = () => ingest('router.access_attempt', { srcIp: '192.168.1.50' }).correlatedIncidentId;
  const attack = () => ingest('router.access_attempt', { srcIp: '203.0.113.9' }, 'cam').correlatedIncidentId;
  const [first, second] = ownFirst ? [own(), attack()] : [attack(), own()];
  const [ownId, attackId] = ownFirst ? [first, second] : [second, first];
  const link = (srcIp: string) => {
    const state = store.getState();
    state.events = [];
    state.routerAccessAttempts = [{
      id: 'rtr', sourceIntegrationId: 'gw', siteId: state.context.activeSiteId, srcIp, service: 'ssh', attemptsCount: 9,
      firstSeenAt: new Date().toISOString(), lastSeenAt: new Date().toISOString(), severity: 'critical',
      status: 'observed', lastMessage: 'x', sampleLines: [],
    }];
    return JSON.stringify(buildNetworkAnomalyAlerts(state));
  };
  expect(link('192.168.1.50')).toContain(ownId);
  expect(link('203.0.113.9')).toContain(attackId);
});

function createTwoSites() {
  const { store } = createStore();
  store.registerManualIntegration({
    id: 'gw-b', name: 'Gateway B', kind: 'openwrt-rpcd', domain: 'gateway', mode: 'mock', liveEndpointUrl: '', siteId: 'site-b',
  });
  const at = (sourceIntegrationId: string, eventType: OpenShieldEventV1['eventType'], srcIp: string, deviceId?: string) => {
    const { correlatedIncidentId } = store.ingestEvent({
      sourceIntegrationId, eventType, severity: 'high', summary: 'x', payload: { srcIp }, deviceId,
    });
    return store.getState().incidents.find((i) => i.id === correlatedIncidentId)!;
  };
  return { store, at };
}

it.each(['router.access_attempt', 'threat.ioc', 'ids.alert'] as const)('gives an incident the site of its source (%s)', (type) => {
  const { at } = createTwoSites();
  const b = at('gw-b', type, '203.0.113.9');
  const a = at('gw', type, '203.0.113.9');
  expect([a.siteId, b.siteId]).toEqual(['site-home', 'site-b']);
  expect(a.id).not.toBe(b.id);
  expect(at('gw-b', type, '203.0.113.9').id).toBe(b.id);
});

it('does not assign an event to a device of another site with the same address', () => {
  const { store, at } = createTwoSites();
  store['upsertDiscoveredDevices'](
    [{ id: 'cam', hostname: 'cam', ip: '192.168.1.50', segment: 'lan', deviceType: 'iot' }],
    'site-home',
  );
  expect(at('gw', 'ids.alert', '192.168.1.50')).toMatchObject({ deviceId: 'cam', siteId: 'site-home' });
  expect(at('gw-b', 'ids.alert', '192.168.1.50')).toMatchObject({ deviceId: 'src-192.168.1.50', siteId: 'site-b' });
  // An explicit ID names the device, wherever the source is. An external attacker belongs to the source.
  expect(at('gw-b', 'ids.alert', '192.168.1.50', 'cam')).toMatchObject({ deviceId: 'cam', siteId: 'site-home' });
  expect(at('gw-b', 'router.access_attempt', '203.0.113.9', 'cam')).toMatchObject({ deviceId: 'cam', siteId: 'site-b' });
});

it('keeps router attempts, their blocks and their alerts in the site of the router', async () => {
  const { store } = createTwoSites();
  for (const sourceIntegrationId of ['gw', 'gw-b']) {
    store.ingestRouterLogs({ sourceIntegrationId, entries: [{ srcIp: '203.0.113.9', service: 'ssh', attemptsCount: 9 }] });
  }
  store['state'].context.profile = 'business';
  const state = store.getState();
  const siteOf = (id?: string | null) => state.incidents.find((i) => i.id === id)?.siteId;
  expect(state.routerAccessAttempts!.map((a) => a.siteId).sort()).toEqual(['site-b', 'site-home']);

  state.events = [];
  for (const attempt of state.routerAccessAttempts!) {
    const [alert] = buildNetworkAnomalyAlerts({ ...state, routerAccessAttempts: [attempt] });
    expect(siteOf(alert.linkedIncidentId)).toBe(attempt.siteId);
    const { execution } = await store.blockRouterAccessAttempt(attempt.id);
    expect(siteOf(execution.incidentId)).toBe(attempt.siteId);
  }
  expect(store.getState().incidents).toHaveLength(2);
});

it('updates only the devices of the site that sent the telemetry', () => {
  const { store, at } = createTwoSites();
  const add = (id: string, siteId: string) =>
    store.addDevice({ id, hostname: 'cam', ip: '192.168.1.50', segment: 'lan', siteId, deviceType: 'iot' });
  const device = (id: string) => store.getState().devices.find((d) => d.id === id)!;
  const query = (domain: string) =>
    store.ingestEvent({
      sourceIntegrationId: 'gw-b', eventType: 'dns.query', severity: 'low', summary: 'x',
      payload: { srcIp: '192.168.1.50', domain, action: 'blocked' },
    });
  const insight = (domain: string) => ({
    id: domain, domain, category: 'Telemetria & Rastreador' as const, classification: 'tracker' as const, queriesCount: 40, blockedCount: 40,
    lastQueriedAt: new Date().toISOString(), listStatus: 'monitored' as const,
    deviceId: 'lan-client', deviceHostname: 'cam', deviceIp: '192.168.1.50',
  });

  add('cam-a', 'site-home');
  const before = device('cam-a');
  // Site B has no such device yet, so nothing may be credited to site A.
  at('gw-b', 'ids.alert', '192.168.1.50');
  query('early.test');
  store['upsertDnsInsights']([insight('sync.test')], 'site-b', [{ ip: '192.168.1.50', hostname: 'cam', queries: 40, blocked: 40 }]);
  expect(device('cam-a')).toEqual(before);

  add('cam-b', 'site-b');
  at('gw-b', 'ids.alert', '192.168.1.50');
  store['upsertDnsInsights']([insight('sync.test')], 'site-b');
  expect(device('cam-a')).toEqual(before);
  expect(device('cam-b').riskScore).toBeGreaterThan(before.riskScore);
  expect(device('cam-b').blockedQueries24h).toBeGreaterThanOrEqual(40);

  // A later sync of site A must not add the entries of site B.
  store['upsertDnsInsights']([{ ...insight('a.test'), queriesCount: 1, blockedCount: 0 }], 'site-home');
  expect(device('cam-a')).toMatchObject({ dnsQueries24h: before.dnsQueries24h + 1, blockedQueries24h: before.blockedQueries24h });
});

it('refuses to remove a site that still has integrations', async () => {
  const { store } = createStore();
  store.addSite({ name: 'Casa 2', profile: 'residential' });
  const site = store.getState().context.sites.find((s) => s.name === 'Casa 2')!;
  store.registerManualIntegration({
    id: 'gw-2', name: 'Gateway 2', kind: 'openwrt-rpcd', domain: 'gateway', mode: 'mock', liveEndpointUrl: '', siteId: site.id,
  });
  expect(() => store.removeSite(site.id)).toThrow(/Gateway 2/);
  expect(store.getState().context.sites).toContainEqual(site);
  await store.removeIntegration('gw-2');
  expect(store.removeSite(site.id).context.sites).not.toContainEqual(site);
});

const discover = (store: OpenShieldStore, siteId: string, hostname: string, ip: string, mac?: string) =>
  store['upsertDiscoveredDevices']([{ hostname, ip, mac, segment: hostname, deviceType: 'iot' }], siteId);
const LAPTOP = 'AA:BB:CC:00:00:09';
const PHONE = 'AA:BB:CC:00:00:07';

it('moves the open incidents of a device with it to another site', async () => {
  const { store, at } = createTwoSites();
  discover(store, 'site-home', 'laptop', '192.168.1.20', LAPTOP);
  const own = at('gw', 'ids.alert', '192.168.1.20');
  const attack = at('gw', 'router.access_attempt', '203.0.113.9', own.deviceId);
  store['state'].devices[0].status = 'isolated';

  discover(store, 'site-b', 'laptop', '10.0.0.20', LAPTOP);
  const siteOf = (id: string) => store.getState().incidents.find((i) => i.id === id)?.siteId;
  expect([siteOf(own.id), siteOf(attack.id)]).toEqual(['site-b', 'site-home']);
  expect(store.getState().devices).toMatchObject([{ siteId: 'site-b', ip: '10.0.0.20', status: 'attention' }]);
  expect(at('gw-b', 'ids.alert', '10.0.0.20').id).toBe(own.id);
  const { execution } = await store.proposePolicyAction({ incidentId: own.id, policyId: 'pol-iot-quarantine' });
  expect(execution.targetIp).toBe('10.0.0.20');
});

it.each(['known', 'new'])('separates a %s device that takes the address of another one', (kind) => {
  const { store, at } = createTwoSites();
  discover(store, 'site-home', 'phone', '192.168.1.20', PHONE);
  if (kind === 'known') discover(store, 'site-home', 'laptop', '192.168.1.30', LAPTOP);
  discover(store, 'site-home', 'laptop', '192.168.1.20', LAPTOP);

  const devices = () => store.getState().devices;
  expect(devices()).toHaveLength(2);
  const laptop = devices().find((d) => d.mac === LAPTOP)!;
  expect(laptop).toMatchObject({ hostname: 'laptop', ip: '192.168.1.20', segment: 'laptop' });
  expect(devices().find((d) => d.mac === PHONE)).toMatchObject({ hostname: 'phone', segment: 'phone' });
  expect(at('gw', 'ids.alert', '192.168.1.20').deviceId).toBe(laptop.id);
});

it.each(['aa-bb-cc-00-00-09', 'aabb.cc00.0009', 'Não informado', '?'])('keeps one record for a device added by hand (MAC %s)', (mac) => {
  const { store } = createTwoSites();
  store.addDevice({ hostname: 'laptop', ip: '192.168.1.20', mac, segment: 'lan', siteId: 'site-home', deviceType: 'iot' });
  discover(store, 'site-home', 'laptop', '192.168.1.20', LAPTOP);
  discover(store, 'site-home', 'laptop', '192.168.1.20');
  expect(store.getState().devices).toHaveLength(1);
});

it('does not move a device back while its old router still lists it', () => {
  vi.useFakeTimers({ toFake: ['Date'] });
  const { store } = createTwoSites();
  const minutes = (n: number) => vi.setSystemTime(Date.now() + n * 60_000);
  const home = () => discover(store, 'site-home', 'laptop', '192.168.1.20', LAPTOP);
  const siteB = () => discover(store, 'site-b', 'laptop', '10.0.0.20', LAPTOP);
  const place = () => store.getState().devices.map((d) => `${d.siteId} ${d.ip}`);

  home();
  minutes(1);
  siteB();
  for (let i = 0; i < 30; i += 1) {
    minutes(1);
    home();
    expect(place()).toEqual(['site-b 10.0.0.20']);
    siteB();
  }
  // Site B stops listing it, while the old router never stopped.
  for (let i = 0; i < 16; i += 1) {
    minutes(1);
    home();
  }
  expect(place()).toEqual(['site-home 192.168.1.20']);
  // It appears again at site B.
  siteB();
  expect(place()).toEqual(['site-b 10.0.0.20']);
});

it('fills in the source of an attack that an older version saved without it, only once', async () => {
  const { store, persistence, ingest } = createStore();
  discover(store, 'site-home', 'laptop', '192.168.1.20', LAPTOP);
  const { id } = store.getState().devices[0];
  const attack = ingest('router.access_attempt', { srcIp: '203.0.113.9' }, id).correlatedIncidentId;
  const own = ingest('router.access_attempt', { srcIp: '192.168.1.20' }).correlatedIncidentId;
  const state = store.getState();
  delete state.incidents.find((i) => i.id === attack)!.srcIp;
  delete state.incidentSourcesFilled;
  persistence.saveSnapshot(state);

  const sources = (s: OpenShieldStore) =>
    [attack, own].map((incidentId) => s.getState().incidents.find((i) => i.id === incidentId)?.srcIp);
  const upgraded = new OpenShieldStore(persistence);
  expect(sources(upgraded)).toEqual(['203.0.113.9', undefined]);

  // After that, a new address of the device does not turn its own incident into an external attack.
  discover(upgraded, 'site-home', 'laptop', '192.168.1.99', LAPTOP);
  persistence.saveSnapshot(upgraded.getState());
  const restarted = new OpenShieldStore(persistence);
  expect(sources(restarted)).toEqual(['203.0.113.9', undefined]);
  const { execution } = await restarted.proposePolicyAction({ incidentId: own!, policyId: 'pol-iot-quarantine' });
  expect(execution.targetIp).toBe('192.168.1.99');
});

it.each(['wg-1', undefined])('follows a WireGuard peer to a new address (ID %s)', (id) => {
  const { store, at } = createTwoSites();
  const sync = (hostname: string, ip: string, key: string, peerId = id) =>
    store['upsertDiscoveredDevices']([{ id: peerId, hostname, ip, mac: `WG:${key}`, segment: 'vpn', deviceType: 'mobile' }], 'site-home');
  sync('peer', '10.8.0.2', 'aBcDeFgHiJkL');
  sync('peer', '10.8.0.9', 'aBcDeFgHiJkL');
  const [peer, ...others] = store.getState().devices;
  expect(others).toEqual([]);
  expect(peer.ip).toBe('10.8.0.9');
  expect(at('gw', 'ids.alert', '10.8.0.9').deviceId).toBe(peer.id);

  sync('other', '10.8.0.9', 'zYxWvUtSrQpO', id && 'wg-2');
  expect(store.getState().devices.map((d) => d.hostname).sort()).toEqual(['other', 'peer']);
});

it.each(['by hand', 'by discovery'])('moves the incidents of a device and audits the move (%s)', (how) => {
  const { store, at } = createTwoSites();
  discover(store, 'site-home', 'laptop', '192.168.1.20', LAPTOP);
  const own = at('gw', 'ids.alert', '192.168.1.20');
  store['state'].devices[0].status = 'isolated';
  if (how === 'by hand') store.updateDevice(own.deviceId, { siteId: 'site-b', ip: '10.0.0.20' });
  else discover(store, 'site-b', 'laptop', '10.0.0.20', LAPTOP);

  const state = store.getState();
  expect(state.incidents.find((i) => i.id === own.id)?.siteId).toBe('site-b');
  expect(state.devices[0]).toMatchObject({ siteId: 'site-b', ip: '10.0.0.20', status: 'attention' });
  const moves = state.auditLog.filter((e) => e.eventType === 'device.updated' && e.detail.includes('mudou do site'));
  expect(moves).toHaveLength(1);
  expect(moves[0].detail).toMatch(/192\.168\.1\.20.*site-b.*10\.0\.0\.20/);
});
