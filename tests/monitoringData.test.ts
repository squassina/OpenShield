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
