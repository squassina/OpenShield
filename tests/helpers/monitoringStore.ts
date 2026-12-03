import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { vi } from 'vitest';
import { OpenShieldStore } from '../../server/openshieldStore.ts';
import { SqlitePersistence } from '../../server/persistence.ts';
import type { IntegrationAdapter, WorkspaceState } from '../../src/types/openshield.ts';
import { FakeNetwork } from './fakeGateways.ts';

const ALERT_URL = 'http://alerts.test/hook';

export function service(id: string, kind: string, patch: Partial<IntegrationAdapter> = {}): IntegrationAdapter {
  const domains: Record<string, IntegrationAdapter['domain']> = {
    'openwrt-rpcd': 'gateway',
    'pihole-v6': 'dns',
    'adguard-home': 'dns',
    'technitium-dns': 'dns',
  };
  return {
    id,
    name: id,
    kind,
    domain: domains[kind] ?? 'ids',
    description: '',
    protocolVersion: 'openshield.adapter.v1',
    mode: 'live',
    liveEndpointUrl: `http://${id}.test`,
    timeoutMs: 1000,
    status: 'connected',
    lastHeartbeatAt: new Date().toISOString(),
    capabilities: [],
    outboxQueueCount: 0,
    outboxCapacity: 10000,
    siteId: 'home',
    ...patch,
  };
}

/**
 * A store with a temporary database, the sites `home` (open on screen) and `office`, and one gateway
 * per site. All requests go to `network`, except alert messages, which are only recorded.
 */
export class MonitoringStore {
  readonly network = new FakeNetwork();
  /** Workspace saves, screen updates and alert messages, in order. */
  readonly log: Array<'save' | 'update' | 'message'> = [];
  persistence!: SqlitePersistence;
  store!: OpenShieldStore;
  private readonly dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openshield-monitoring-'));

  constructor(services: IntegrationAdapter[] = [], patch: Partial<WorkspaceState> = {}) {
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) !== ALERT_URL) return this.network.fetch(input, init);
      this.log.push('message');
      return new Response('{}');
    });
    this.reopen();
    const state = this.store.getState();
    state.context.sites = [
      { id: 'home', name: 'Home', profile: 'residential' },
      { id: 'office', name: 'Office', profile: 'business' },
    ];
    state.context.activeSiteId = 'home';
    state.integrations = [
      service('gw-home', 'openwrt-rpcd'),
      service('gw-office', 'openwrt-rpcd', { siteId: 'office' }),
      ...services,
    ];
    this.persistence.saveSnapshot(Object.assign(state, patch));
    this.reopen();
    this.log.length = 0;
  }

  /** Reads the database again, as after a restart. */
  reopen(): void {
    this.persistence = new SqlitePersistence(path.join(this.dir, 'openshield.sqlite3'));
    this.store = new OpenShieldStore(this.persistence);
    const save = this.persistence.saveSnapshot.bind(this.persistence);
    this.persistence.saveSnapshot = (state) => {
      this.log.push('save');
      save(state);
    };
    this.store.subscribe(() => this.log.push('update'));
  }

  sendAlerts(): void {
    this.store.addNotificationDestination({
      name: 'Alerts',
      type: 'webhook',
      target: ALERT_URL,
      minSeverity: 'medium',
      triggers: ['critical_incident', 'ai_anomaly', 'endpoint_offline'],
    });
    this.log.length = 0;
  }

  count(entry: 'save' | 'update' | 'message'): number {
    return this.log.filter((item) => item === entry).length;
  }

  close(): void {
    vi.unstubAllGlobals();
    fs.rmSync(this.dir, { recursive: true, force: true });
  }
}
