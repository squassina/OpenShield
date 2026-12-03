import { afterEach, describe, expect, it, vi } from 'vitest';
import { checkEvent, repairEvent } from '../server/eventInput.ts';
import type { OpenShieldEventV1 } from '../src/types/openshield.ts';
import { MonitoringStore, service } from './helpers/monitoringStore.ts';

let lab: MonitoringStore;
afterEach(() => lab?.close());

const IDS = service('ids', 'suricata-eve');
const alert = (eventId: string, patch: Record<string, unknown> = {}) => ({
  eventId,
  sourceIntegrationId: 'ids',
  eventType: 'ids.alert',
  severity: 'high',
  summary: 'Port scan',
  payload: { srcIp: '203.0.113.7' },
  ...patch,
});
const alerts = (count: number, patch?: Record<string, unknown>) =>
  Array.from({ length: count }, (_, i) => alert(`ev-${i}`, patch));

/** Everything that an event can change. */
const monitoringState = () => {
  const state = lab.store.getState();
  return {
    events: state.events,
    incidents: state.incidents,
    devices: state.devices,
    dnsInsights: state.dnsInsights,
    routerAccessAttempts: state.routerAccessAttempts,
    auditLog: state.auditLog,
    metrics: state.metrics,
    executions: state.executions,
    integrations: state.integrations,
  };
};

describe('event batches', () => {
  it('saves and updates the screen once for 500 events', () => {
    lab = new MonitoringStore([IDS]);
    const results = lab.store.ingestEvents(alerts(500));

    expect(new Set(results.map((r) => r.status))).toEqual(new Set(['accepted']));
    expect(lab.log).toEqual(['save', 'update']);
    lab.reopen();
    expect(lab.store.getState().metrics.eventsIngestedTotal).toBe(500);
    expect(lab.persistence.hasEventId('ev-499')).toBe(true);
  });

  it('sends messages only after the commit, and saves their results together', async () => {
    lab = new MonitoringStore([IDS]);
    lab.sendAlerts();
    lab.store.ingestEvents(alerts(5));
    await vi.waitFor(() => expect(lab.count('update')).toBe(2));

    const messages = lab.count('message');
    expect(messages).toBeGreaterThan(0);
    expect(lab.log.slice(0, 2).sort()).toEqual(['save', 'update']);
    expect(lab.log.slice(2, 2 + messages)).toEqual(Array(messages).fill('message'));
    expect(lab.log.slice(2 + messages)).toEqual(['save', 'update']);
    expect(lab.store.getState().notificationHistory).toHaveLength(messages);
  });

  it.each(['event', 'workspace'])('changes nothing and sends no message when saving the %s fails', async (failing) => {
    lab = new MonitoringStore([IDS], {
      devices: [
        { id: 'cam', hostname: 'cam', ip: '192.0.2.9', mac: '', siteId: 'home', riskScore: 10, status: 'nominal', dnsQueries24h: 0, blockedQueries24h: 0 },
      ] as never,
    });
    lab.sendAlerts();
    lab.store.ingestEvents([alert('before')]);
    await vi.waitFor(() => expect(lab.count('update')).toBe(2));
    const before = monitoringState();
    lab.log.length = 0;

    const batch = [
      alert('a'),
      alert('b', { deviceId: 'cam' }),
      alert('c', { eventType: 'dns.query', deviceId: 'cam', payload: { domain: 'ads.test', action: 'blocked' } }),
      alert('unknown', { sourceIntegrationId: 'nobody' }),
      alert('d'),
    ];
    const { persistEvent, saveSnapshot } = lab.persistence;
    if (failing === 'event') {
      lab.persistence.persistEvent = (event) => {
        if (event.eventId === 'd') throw new Error('disk full');
        return persistEvent.call(lab.persistence, event);
      };
    } else {
      lab.persistence.saveSnapshot = () => {
        throw new Error('disk full');
      };
    }
    expect(() => lab.store.ingestEvents(batch)).toThrow('disk full');
    await new Promise((resolve) => setTimeout(resolve, 20));

    expect(lab.log).toEqual([]);
    expect(monitoringState()).toEqual(before);
    expect(lab.persistence.hasEventId('a')).toBe(false);

    // The sender can repeat the same batch.
    Object.assign(lab.persistence, { persistEvent, saveSnapshot });
    const statuses = lab.store.ingestEvents(batch).map((r) => r.status);
    expect(statuses).toEqual(['accepted', 'accepted', 'accepted', 'rejected', 'accepted']);
  });

  it('keeps block changes that were not saved yet when a batch fails', () => {
    const block = { id: 'act-1', status: 'applying', actionType: 'dry_run_only', incidentId: 'x' };
    lab = new MonitoringStore([IDS]);
    const { state } = lab.store as unknown as { state: { executions: unknown[] } };
    state.executions.push(block);
    lab.persistence.saveSnapshot = () => {
      throw new Error('disk full');
    };
    expect(() => lab.store.ingestEvents([alert('a')])).toThrow('disk full');
    expect(state.executions[0]).toBe(block);
  });

  it('saves an uploaded router log once', () => {
    lab = new MonitoringStore();
    const line = (ip: number) =>
      `Jan  1 00:00:00 router dropbear[1]: Bad password attempt for root from 203.0.113.${ip}:4000`;
    const result = lab.store.ingestRouterLogs({
      sourceIntegrationId: 'gw-home',
      rawLog: [1, 2, 3, 4].map(line).join('\n'),
    });
    expect(result.eventsIngested).toBe(4);
    expect(lab.log).toEqual(['save', 'update']);
  });

  it('changes nothing when an uploaded router log cannot be saved', () => {
    lab = new MonitoringStore();
    const before = monitoringState();
    lab.persistence.saveSnapshot = () => {
      throw new Error('disk full');
    };
    expect(() =>
      lab.store.ingestRouterLogs({
        sourceIntegrationId: 'gw-home',
        entries: [{ srcIp: '203.0.113.7', service: 'ssh', attemptsCount: 6 }],
      }),
    ).toThrow('disk full');
    expect(monitoringState()).toEqual(before);
  });
});

describe('event checks', () => {
  const error = (patch: Record<string, unknown>) => {
    const result = checkEvent(alert('ev-1', patch), 'live');
    return 'error' in result ? result.error.split(':')[0] : null;
  };

  it('returns a clean event with defaults', () => {
    const result = checkEvent(
      {
        sourceIntegrationId: 'ids',
        eventType: 'ids.alert',
        severity: 'low',
        summary: '  text  ',
        occurredAt: '2026-01-01T10:00:00+02:00',
        deviceId: null,
        dataSource: 'mock',
        extra: 'dropped',
      },
      'live',
    );
    expect(result).toEqual({
      event: {
        eventId: expect.stringMatching(/^ev-.+/),
        schemaVersion: 'openshield.event.v1',
        sourceIntegrationId: 'ids',
        eventType: 'ids.alert',
        severity: 'low',
        summary: 'text',
        occurredAt: '2026-01-01T08:00:00.000Z',
        deviceId: undefined,
        dataSource: 'live',
        payload: {},
      },
    });
  });

  it('names the first invalid field', () => {
    const inAnHour = new Date(Date.now() + 3_600_000).toISOString();
    const inTwoDays = new Date(Date.now() + 48 * 3_600_000).toISOString();
    const cases: Array<[string, unknown, boolean]> = [
      ['eventId', 'x'.repeat(200), true],
      ['eventId', 'x'.repeat(201), false],
      ['eventId', '', false],
      ['eventId', 7, false],
      ['schemaVersion', 'openshield.event.v2', false],
      ['sourceIntegrationId', undefined, false],
      ['sourceIntegrationId', {}, false],
      ['eventType', 'other', false],
      ['eventType', ['ids.alert'], false],
      ['severity', 'urgent', false],
      ['summary', undefined, false],
      ['summary', '   ', false],
      ['summary', 'x'.repeat(2000), true],
      ['summary', 'x'.repeat(2001), false],
      ['occurredAt', 'yesterday', false],
      ['occurredAt', 1767225600000, false],
      ['occurredAt', inAnHour, true],
      ['occurredAt', inTwoDays, false],
      ['deviceId', 'x'.repeat(201), false],
      ['deviceId', {}, false],
      ['payload', [], false],
      ['payload', 'text', false],
    ];
    for (const [field, value, valid] of cases) {
      expect([field, value, error({ [field]: value })]).toEqual([field, value, valid ? null : field]);
    }
    for (const value of [null, 'text', 7, []]) {
      expect(checkEvent(value, 'live')).toMatchObject({ eventId: null, error: expect.any(String) });
    }
  });

  it('repairs alerts that were read from a service', () => {
    const event = alert('ev-1') as unknown as OpenShieldEventV1;
    const repaired = repairEvent({ ...event, summary: 'x'.repeat(5000), deviceId: 'd'.repeat(300), occurredAt: 'bad' });
    expect(repaired.summary).toHaveLength(2000);
    expect(repaired.deviceId).toHaveLength(200);
    expect(Math.abs(Date.parse(repaired.occurredAt) - Date.now())).toBeLessThan(5000);

    const future = repairEvent({ ...event, occurredAt: '2999-01-01T00:00:00.000Z' });
    expect(Date.parse(future.occurredAt)).toBeLessThan(Date.now() + 5000);
    const valid = { ...event, occurredAt: '2026-01-01T08:00:00.000Z' };
    expect(repairEvent(valid)).toEqual(valid);
  });
});

describe('US1 DNS data', () => {
  const HOUR = 3_600_000;
  const PIHOLE = service('pihole', 'pihole-v6');
  const ADGUARD = service('adguard', 'adguard-home');
  const device = (id: string, ip: string, patch: Record<string, unknown> = {}) => ({
    id, hostname: id, ip, mac: '', siteId: 'home', riskScore: 10, status: 'nominal', dnsQueries24h: 0, blockedQueries24h: 0, ...patch,
  });
  const CAM = device('cam', '192.0.2.9');
  const TV = device('tv', '192.0.2.10');
  const entry = (id: string, domain: string, patch: Record<string, unknown> = {}) => ({
    id, domain, category: 'Telemetria & Rastreador', classification: 'tracker', deviceId: 'cam', deviceHostname: 'cam',
    deviceIp: CAM.ip, queriesCount: 400, blockedCount: 400, listStatus: 'blocked', lastQueriedAt: '2026-01-01T00:00:00Z', ...patch,
  });
  const dnsBlock = (domain: string) => ({
    id: 'act-1', incidentId: 'none', policyId: 'none', targetLabel: domain, targetDomain: domain, actionType: 'dns_block_domain',
    status: 'verified', rollbackAvailable: true, enforcementMode: 'live', ttlSeconds: 3600, expiresAt: new Date(Date.now() + HOUR).toISOString(),
    gatewayResults: [{ gatewayId: 'pihole', gatewayName: 'pihole', enforcementMode: 'live', status: 'applied', ruleCreated: true, detail: '' }],
  });

  const start = (patch: Record<string, unknown> = {}, services = [PIHOLE, ADGUARD]) => {
    lab = new MonitoringStore(services, { devices: [CAM, TV], ...patch } as never);
    const pihole = lab.network.add('pihole', 'http://pihole.test');
    const adguard = lab.network.add('adguard', 'http://adguard.test');
    for (const { id } of services) {
      if (id === 'pihole') lab.persistence.setServiceCredential(id, '', 'secret');
    }
    return { pihole, adguard };
  };
  type Row = [count: number, blocked: boolean, domain?: string, ip?: string];
  const rows = <T>(list: Row[], row: (blocked: boolean, domain: string, ip: string) => T): T[] =>
    list.flatMap(([count, blocked, domain = 'site.test', ip = CAM.ip]) => Array.from({ length: count }, () => row(blocked, domain, ip)));
  const piholeRows = (...list: Row[]) =>
    rows(list, (blocked, domain, ip) => ({ domain, client: { ip }, status: blocked ? 'GRAVITY' : 'FORWARDED', time: 1_767_225_600 }));
  const adguardRows = (...list: Row[]) =>
    rows(list, (blocked, domain, ip) => ({
      question: { name: domain }, client: ip, reason: blocked ? 'FilteredBlackList' : 'NotFilteredNotFound', time: '2026-01-01T00:00:00Z',
    }));
  const sync = (id: string) => lab.store.syncIntegration(id);
  const dev = (id = 'cam') => lab.store.getState().devices.find((d) => d.id === id)!;
  const entries = (domain = 'site.test') => lab.store.getState().dnsInsights.filter((d) => d.domain === domain);
  const counts = (id = 'cam') => [dev(id).dnsQueries24h, dev(id).blockedQueries24h];

  afterEach(() => vi.useRealTimers());

  it('counters, risk and status fall with the next reading', async () => {
    const { pihole } = start();
    lab.store.ingestEvents([
      alert('bad', { sourceIntegrationId: 'pihole', eventType: 'dns.query', deviceId: 'cam', payload: { domain: 'bad.test' } }),
    ]);
    lab.store.updateIncidentStatus(lab.store.getState().incidents[0].id, 'resolved');
    pihole.piholeQueries = piholeRows([400, true]);
    await sync('pihole');
    expect(counts()).toEqual([400, 400]);
    expect(dev()).toMatchObject({ riskScore: 62, status: 'attention' });

    pihole.piholeQueries = piholeRows([3, false]);
    await sync('pihole');
    expect(counts()).toEqual([3, 0]);
    expect(dev()).toMatchObject({ riskScore: 27, status: 'nominal' });
  });

  it('counters add two servers, and lose the readings of a removed service', async () => {
    const { pihole, adguard } = start();
    pihole.piholeQueries = piholeRows([5, true]);
    adguard.adguardQueries = adguardRows([7, false]);
    await sync('pihole');
    await sync('adguard');
    expect(counts()).toEqual([12, 5]);
    expect(entries()).toMatchObject([{ queriesCount: 12, blockedCount: 5 }]);

    await lab.store.removeIntegration('pihole');
    expect(counts()).toEqual([7, 0]);
    expect(dev().riskScore).toBe(10);
    expect(entries()).toMatchObject([{ queriesCount: 7, blockedCount: 0, listStatus: 'monitored' }]);
  });

  it('counters ignore readings older than 24 hours', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const { pihole, adguard } = start();
    pihole.piholeQueries = piholeRows([5, true]);
    adguard.adguardQueries = adguardRows([7, false]);
    await sync('pihole');
    vi.setSystemTime(Date.now() + 25 * HOUR);
    await sync('adguard');
    expect(counts()).toEqual([7, 0]);
    expect(entries()).toMatchObject([{ queriesCount: 7, blockedCount: 0, listStatus: 'monitored' }]);
  });

  it('counters of a device missing from the next sync fall to 0, but a failed read changes nothing', async () => {
    const { pihole } = start();
    pihole.piholeQueries = piholeRows([5, true]);
    await sync('pihole');
    pihole.override = (path) => (path === '/api/queries' ? { status: 500 } : undefined);
    await sync('pihole');
    expect(counts()).toEqual([5, 5]);

    pihole.override = undefined;
    pihole.piholeQueries = piholeRows([4, false, 'other.test', TV.ip]);
    await sync('pihole');
    expect(counts()).toEqual([0, 0]);
    expect(counts('tv')).toEqual([4, 0]);
  });

  it('events add to the reading of their service, and it starts again after 24 hours', () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    start();
    let next = 0;
    const query = (action: string, count: number) =>
      lab.store.ingestEvents([
        alert(`q-${next++}`, { sourceIntegrationId: 'pihole', eventType: 'dns.query', severity: 'info', deviceId: 'cam', payload: { domain: 'site.test', action, count } }),
      ]);
    query('blocked', 4);
    vi.setSystemTime(Date.now() + 20 * HOUR);
    query('allowed', 2);
    expect(counts()).toEqual([6, 4]);
    expect(entries()).toMatchObject([{ queriesCount: 6, blockedCount: 4, listStatus: 'blocked' }]);
    vi.setSystemTime(Date.now() + 5 * HOUR);
    query('allowed', 1);
    expect(counts()).toEqual([1, 0]);
    expect(entries()).toMatchObject([{ queriesCount: 1, blockedCount: 0, listStatus: 'monitored' }]);
  });

  it('example values stay until the first reading of the device', async () => {
    const { pihole } = start({ devices: [{ ...CAM, riskScore: 84, dnsQueries24h: 1290, blockedQueries24h: 312 }, TV] });
    pihole.piholeQueries = piholeRows([4, false, 'site.test', TV.ip]);
    await sync('pihole');
    expect(dev()).toMatchObject({ riskScore: 84, dnsQueries24h: 1290, blockedQueries24h: 312 });
    pihole.piholeQueries = piholeRows([4, false]);
    await sync('pihole');
    expect(dev()).toMatchObject({ riskScore: 10, dnsQueries24h: 4, blockedQueries24h: 0 });
  });

  it('risk follows the open incidents of the device', () => {
    start({}, [IDS]);
    lab.store.ingestEvents([alert('a', { deviceId: 'cam' })]);
    expect(dev()).toMatchObject({ riskScore: 78, status: 'attention' });
    const { id } = lab.store.getState().incidents[0];
    lab.store.updateIncidentStatus(id, 'investigating');
    expect(dev().riskScore).toBe(78);
    lab.store.updateIncidentStatus(id, 'false_positive');
    expect(dev()).toMatchObject({ riskScore: 10, status: 'nominal' });
    lab.store.updateIncidentStatus(id, 'open');
    expect(dev()).toMatchObject({ riskScore: 78, status: 'attention' });
  });

  it('a status set by a person at low risk stays, and isolated never changes', async () => {
    const { pihole } = start({ devices: [{ ...CAM, status: 'attention' }, { ...TV, status: 'isolated' }] }, [PIHOLE, IDS]);
    pihole.piholeQueries = piholeRows([2, false], [2, false, 'site.test', TV.ip]);
    await sync('pihole');
    expect(dev().status).toBe('attention');
    lab.store.ingestEvents([alert('a', { deviceId: 'tv' })]);
    expect(dev('tv')).toMatchObject({ riskScore: 78, status: 'isolated' });
    lab.store.updateIncidentStatus(lab.store.getState().incidents[0].id, 'resolved');
    expect(dev('tv')).toMatchObject({ riskScore: 10, status: 'isolated' });
  });

  it.each(['pihole-v6', 'suricata-eve'])('a simulated %s sync changes no real device', async (kind) => {
    start({}, [service('sim', kind, { mode: 'mock' })]);
    const before = lab.store.getState().devices;
    await sync('sim');
    const state = lab.store.getState();
    expect(state.devices).toEqual(before);
    expect(state.events[0].deviceId).toBeUndefined();
    expect(state.incidents.some((i) => i.deviceId === 'cam')).toBe(false);
    expect(state.dnsInsights.length > 0).toBe(kind === 'pihole-v6');
    for (const item of state.dnsInsights) {
      expect(item.dataSource).toBe('mock');
      expect(before.some((d) => d.id === item.deviceId || d.ip === item.deviceIp)).toBe(false);
    }
  });

  it('a domain that is now allowed becomes monitored with lower counts', async () => {
    const { pihole } = start();
    pihole.piholeQueries = piholeRows([40, true]);
    await sync('pihole');
    expect(entries()).toMatchObject([{ queriesCount: 40, blockedCount: 40, listStatus: 'blocked', classification: 'tracker' }]);
    pihole.piholeQueries = piholeRows([2, false]);
    await sync('pihole');
    expect(entries()).toMatchObject([
      { queriesCount: 2, blockedCount: 0, listStatus: 'monitored', classification: 'benign', category: 'Serviço Local' },
    ]);
  });

  it.each([[['pihole', 'adguard']], [['adguard', 'pihole']]])('two servers with different results keep it blocked: %s', async (order) => {
    const { pihole, adguard } = start();
    pihole.piholeQueries = piholeRows([3, true]);
    adguard.adguardQueries = adguardRows([4, false]);
    for (const id of [...order, ...order]) await sync(id);
    expect(entries()).toMatchObject([{ queriesCount: 7, blockedCount: 3, listStatus: 'blocked' }]);
  });

  it('labels and classes chosen by a person stay, also for new devices, until they choose monitored', async () => {
    const { pihole } = start();
    pihole.piholeQueries = piholeRows([3, true]);
    await sync('pihole');
    await lab.store.updateDnsListStatus(entries()[0].id, 'allowed');
    await lab.store.addDnsInsight({ domain: 'mine.test', classification: 'tracker', listStatus: 'blocked', deviceHostname: 'cam' });
    pihole.piholeQueries = piholeRows([3, true], [2, true, 'site.test', TV.ip], [2, false, 'mine.test']);
    await sync('pihole');
    expect(entries().map((d) => d.listStatus)).toEqual(['allowed', 'allowed']);
    expect(entries('mine.test')).toMatchObject([{ queriesCount: 2, listStatus: 'blocked', classification: 'tracker' }]);

    await lab.store.updateDnsListStatus(entries()[0].id, 'monitored');
    await sync('pihole');
    expect(entries().map((d) => d.listStatus)).toEqual(['blocked', 'blocked']);
  });

  it('the label of an unfinished temporary block stays until the block is removed', async () => {
    const { pihole } = start({ executions: [dnsBlock('site.test')] });
    pihole.piholeQueries = piholeRows([2, false]);
    await sync('pihole');
    expect(entries()).toMatchObject([{ blockedCount: 0, listStatus: 'blocked' }]);
    await lab.store.rollbackExecution('act-1');
    await vi.waitFor(() => expect(lab.store.getState().executions[0].status).toBe('rolled_back'));
    expect(entries()).toMatchObject([{ listStatus: 'monitored' }]);
  });

  it('the first start removes old automatic entries and keeps labels set by a person', async () => {
    start();
    await lab.store.addDnsInsight({ domain: 'added.test', listStatus: 'blocked' });
    await lab.store.addDnsInsight({ domain: 'undone.test', listStatus: 'blocked' });
    await lab.store.addDnsInsight({ domain: 'undone.test', listStatus: 'monitored' });
    const state = lab.store.getState();
    Object.assign(state, {
      executions: [dnsBlock('temporary.test')],
      dnsInsights: [
        entry('dns-live-1', 'added.test'),
        entry('dns-live-2', 'undone.test'),
        entry('dns-live-3', 'allowed.test', { listStatus: 'allowed' }),
        entry('dns-live-4', 'temporary.test'),
        entry('dns-live-5', 'wrong.test'),
        entry('dns-live-6', 'new.test', { readings: {} }),
        entry('dns-mock-cam-x', 'simulated.test'),
        entry('dns-mock-x', 'labelled.test', { dataSource: 'mock', readings: {} }),
        entry('dns-1', 'example.test'),
      ],
    });
    // More recent records than the workspace keeps in memory.
    for (let i = 0; i < 260; i += 1) {
      lab.persistence.appendAudit({ ...state.auditLog[0], id: `later-${i}`, eventType: 'context.updated' });
    }
    lab.persistence.saveSnapshot(state);

    for (let i = 0; i < 2; i += 1) {
      lab.reopen();
      const left = lab.store.getState().dnsInsights;
      expect(left.map((d) => [d.domain, d.manualStatus])).toEqual([
        ['added.test', 'blocked'],
        ['allowed.test', 'allowed'],
        ['temporary.test', undefined],
        ['new.test', undefined],
        ['labelled.test', undefined],
        ['example.test', undefined],
      ]);
      expect(lab.persistence.loadSnapshot()!.dnsInsights).toEqual(left);
    }
  });

  it('the list keeps labels set by a person when it is full', async () => {
    const { pihole } = start({
      dnsInsights: [
        ...Array.from({ length: 249 }, (_, i) => entry(`dns-ev-${i}`, `old-${i}.test`, { lastQueriedAt: '2025-01-01T00:00:00Z' })),
        entry('dns-mine', 'mine.test', { listStatus: 'allowed', lastQueriedAt: '2024-01-01T00:00:00Z' }),
      ],
    });
    pihole.piholeQueries = piholeRows([1, false, 'a.test'], [1, false, 'b.test']);
    await sync('pihole');
    expect(lab.store.getState().dnsInsights).toHaveLength(250);
    lab.store.ingestEvents([
      alert('q', { sourceIntegrationId: 'pihole', eventType: 'dns.query', severity: 'info', deviceId: 'cam', payload: { domain: 'c.test' } }),
    ]);
    expect(lab.store.getState().dnsInsights).toHaveLength(250);
    expect([entries('mine.test'), entries('a.test'), entries('b.test')].map((list) => list.length)).toEqual([1, 1, 1]);
  });
});
