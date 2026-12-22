import { expect, it } from 'vitest';
import type { NetworkDevice, OpenShieldEventV1, WorkspaceState } from '../src/types/openshield.ts';
import { SqlitePersistence } from '../server/persistence.ts';
import { OpenShieldStore } from '../server/openshieldStore.ts';
import { buildNetworkAnomalyAlerts } from '../src/lib/anomalyAlerts.ts';
import { deriveDeviceHealth } from '../src/lib/deviceHealth.ts';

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
