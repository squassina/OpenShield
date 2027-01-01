import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { OpenShieldStore } from '../server/openshieldStore.ts';
import { SqlitePersistence } from '../server/persistence.ts';
import { SERVICE_CATALOG } from '../src/components/serviceCatalog.tsx';
import type { ActionExecution, IntegrationAdapter, NotificationDestination } from '../src/types/openshield.ts';

const { smtp } = vi.hoisted(() => ({ smtp: [] as Array<{ host: string; auth?: { user: string; pass: string } }> }));
vi.mock('nodemailer', () => ({
  default: {
    createTransport: (options: (typeof smtp)[number]) => {
      smtp.push(options);
      return { sendMail: async () => ({ messageId: 'x' }), close: () => undefined };
    },
  },
}));

const SECRET = 'saved-secret';
const NEW_SECRET = 'new-secret';

let dir: string;
let persistence: SqlitePersistence;
let requests: Array<{ origin: string; text: string }>;
let onRequest: () => unknown;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openshield-credentials-'));
  persistence = new SqlitePersistence(path.join(dir, 'openshield.sqlite3'));
  requests = [];
  smtp.length = 0;
  onRequest = () => undefined;
  for (const name of Object.keys(process.env)) if (name.startsWith('OPENSHIELD_')) vi.stubEnv(name, '');
  vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
    const headers = Object.entries((init.headers ?? {}) as Record<string, string>).map(([name, value]) =>
      value.startsWith('Basic ') ? `${name}: ${atob(value.slice(6))}` : `${name}: ${value}`,
    );
    requests.push({ origin: new URL(url).origin, text: [url, ...headers, init.body ?? ''].join('\n') });
    await onRequest();
    // A successful ubus login, and an empty reply for everything else.
    return Response.json({ result: [0, { ubus_rpc_session: 'session', stdout: '', code: 0 }] });
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  fs.rmSync(dir, { recursive: true, force: true });
});

const service = (kind: string, liveEndpointUrl: string) =>
  ({
    id: 'svc',
    name: 'svc',
    kind,
    domain: kind === 'openwrt-rpcd' || kind === 'opnsense-api' ? 'gateway' : 'dns',
    mode: 'live',
    liveEndpointUrl,
    siteId: 'site-home',
    status: 'connected',
    capabilities: [],
  }) as unknown as IntegrationAdapter;

function startWith(integrations: IntegrationAdapter[], notifications: NotificationDestination[] = []) {
  const state = new OpenShieldStore(persistence).getState();
  Object.assign(state, { integrations, notifications, executions: [] });
  persistence.saveSnapshot(state);
  return new OpenShieldStore(persistence);
}

const received = (origin: string, secret: string) =>
  requests.some((request) => request.origin === origin && request.text.includes(secret));
const sync = (store: OpenShieldStore) => store.syncAllIntegrations({ bypassRbac: true, trigger: 'timer' });
const saved = (id = 'svc') => persistence.getServiceCredential(id);

describe('a saved service credential', () => {
  const OLD = 'http://pihole.test';
  const start = () => {
    persistence.setServiceCredential('svc', 'saved-user', SECRET);
    return startWith([service('pihole-v6', OLD)]);
  };
  const moved = [
    ['protocol', 'https://pihole.test'],
    ['host', 'http://other.test'],
    ['port', 'http://pihole.test:8080'],
  ];
  const changes: Array<[string, (store: OpenShieldStore, url: string) => unknown]> = [
    // The settings form always sends the displayed username.
    ['settings', (store, url) => store.updateIntegrationConfig('svc', { liveEndpointUrl: url, username: 'saved-user' })],
    ['live test', (store, url) => store.testAndSwitchIntegrationMode('svc', 'live', url)],
    [
      'restore',
      (store, url) =>
        store.restoreSanitizedBackup({ ...store.exportSanitizedBackup(), integrations: [{ ...service('pihole-v6', url) }] }),
    ],
  ];

  describe.each(changes)('with a change through %s', (_name, change) => {
    it.each(moved)('is deleted and not sent when the %s changes', async (_part, url) => {
      const store = start();
      await change(store, url);
      await sync(store);
      expect(saved()).toBeNull();
      expect(requests.some((request) => request.origin === new URL(url).origin)).toBe(true);
      expect(received(new URL(url).origin, SECRET)).toBe(false);
      expect(store.getState().integrations[0]).toMatchObject({ hasCredential: false });
    });

    it.each(['http://PIHOLE.test:80/', 'http://pihole.test/api'])('is kept for the same destination (%s)', async (url) => {
      const store = start();
      await change(store, url);
      await sync(store);
      expect(saved()).toMatchObject({ username: 'saved-user', secret: SECRET });
      expect(received(OLD, SECRET)).toBe(true);
    });
  });

  it('is replaced by a new secret in the same request, without the old username', async () => {
    const store = start();
    await store.updateIntegrationConfig('svc', { liveEndpointUrl: 'http://other.test', secret: NEW_SECRET });
    await sync(store);
    expect(saved()).toMatchObject({ username: '', secret: NEW_SECRET });
    expect(received('http://other.test', NEW_SECRET)).toBe(true);
    expect(received('http://other.test', SECRET)).toBe(false);
  });

  it('keeps the saved credential when a live test on a moved destination fails', async () => {
    const store = start();
    onRequest = async () => {
      throw new Error('network unavailable');
    };

    await store.testAndSwitchIntegrationMode('svc', 'live', 'http://other.test');

    expect(saved()).toMatchObject({ username: 'saved-user', secret: SECRET });
    expect(store.getState().integrations[0].liveEndpointUrl).toBe(OLD);
  });

  it('is deleted when a restored backup has no such service, or lists it twice', async () => {
    const store = start();
    const backup = store.exportSanitizedBackup();
    await store.restoreSanitizedBackup({
      ...backup,
      integrations: [{ ...service('pihole-v6', OLD) }, { ...service('pihole-v6', 'http://other.test') }],
    });
    expect(saved()).toBeNull();

    persistence.setServiceCredential('svc', '', SECRET);
    const other = startWith([service('pihole-v6', OLD)]);
    await other.restoreSanitizedBackup({ ...backup, integrations: [] });
    expect(saved()).toBeNull();
  });

  it.each(Array.from({ length: 24 }, (_, n) => n + 1))(
    'is not mixed up when the destination changes during request %i of a resync',
    async (n) => {
      persistence.setServiceCredential('svc', 'saved-user', SECRET);
      const state = new OpenShieldStore(persistence).getState();
      state.integrations = [service('openwrt-rpcd', 'http://router.test/ubus')];
      // The stub lists no rule, so the resync applies this block again.
      state.executions = ['act-1', 'act-2'].map((id, i) => ({
        id, targetIp: `203.0.113.${i + 1}`, targetLabel: id, actionType: 'nftables_temp_drop', enforcementMode: 'live',
        status: 'verified', ttlSeconds: 600, expiresAt: new Date(Date.now() + 600_000).toISOString(),
        persistentUci: false, gatewayResults: [{ gatewayId: 'svc', gatewayName: 'svc', status: 'applied' }],
      })) as unknown as ActionExecution[];
      persistence.saveSnapshot(state);
      const store = new OpenShieldStore(persistence);
      let count = 0;
      onRequest = async () => {
        count += 1;
        if (count !== n) return;
        const patch = { liveEndpointUrl: 'http://other.test/ubus', secret: NEW_SECRET };
        // Refused with BLOCK_OUTSTANDING when a rule is being written.
        await store.updateIntegrationConfig('svc', patch).catch(() => undefined);
      };
      await sync(store);
      expect(received('http://other.test', SECRET)).toBe(false);
      expect(received('http://router.test', NEW_SECRET)).toBe(false);
    },
  );
});

describe('a credential from the deployment settings', () => {
  const HOME = 'http://home.test:8443';
  const services: Array<[string, string, Record<string, string>]> = [
    ['openwrt-rpcd', '/ubus', { OPENSHIELD_OPENWRT_URL: HOME, OPENSHIELD_OPENWRT_USERNAME: 'env-user', OPENSHIELD_OPENWRT_PASSWORD: SECRET }],
    ['openwrt-rpcd', '/api/v1', { OPENSHIELD_NODE_URL: HOME, OPENSHIELD_INGEST_TOKEN: SECRET }],
    ['pihole-v6', '', { OPENSHIELD_PIHOLE_URL: HOME, OPENSHIELD_PIHOLE_PASSWORD: SECRET }],
    ['adguard-home', '', { OPENSHIELD_ADGUARD_URL: HOME, OPENSHIELD_ADGUARD_USERNAME: 'env-user', OPENSHIELD_ADGUARD_PASSWORD: SECRET }],
    ['opnsense-api', '/api', { OPENSHIELD_OPNSENSE_URL: HOME, OPENSHIELD_OPNSENSE_KEY: 'env-user', OPENSHIELD_OPNSENSE_SECRET: SECRET }],
    ['crowdsec-lapi', '', { OPENSHIELD_CROWDSEC_URL: HOME, OPENSHIELD_CROWDSEC_API_KEY: SECRET }],
  ];
  const run = async (kind: string, url: string, env: Record<string, string>) => {
    for (const [name, value] of Object.entries(env)) vi.stubEnv(name, value);
    const store = startWith([service(kind, url)]);
    await sync(store);
    return [received(new URL(url).origin, SECRET), store.getState().integrations[0].hasCredential];
  };

  describe.each(services)('for %s%s', (kind, route, env) => {
    it('is sent to its own destination', async () => {
      expect(await run(kind, HOME + route, env)).toEqual([true, true]);
    });

    it.each(['https://home.test:8443', 'http://other.test:8443', 'http://home.test'])('is not sent to %s', async (url) => {
      expect(await run(kind, url + route, env)).toEqual([false, false]);
    });

    it('is not sent when its URL is not set', async () => {
      const withoutUrl = Object.fromEntries(Object.entries(env).filter(([name]) => !name.endsWith('_URL')));
      expect(await run(kind, HOME + route, withoutUrl)).toEqual([false, false]);
    });
  });
});

describe('a saved alert credential', () => {
  const destination = (patch: Partial<NotificationDestination>) =>
    ({
      id: 'n1', name: 'n1', enabled: true, minSeverity: 'high', triggers: ['critical_incident'], createdAt: '', ...patch,
    }) as NotificationDestination;
  const webhook = destination({ type: 'webhook', target: 'http://hook.test/a' });
  const email = destination({ type: 'email', target: 'me@home.test', smtpHost: 'smtp.test', smtpPort: 587, smtpSecure: false });
  const telegram = destination({ type: 'telegram', target: '1' });
  type Patch = Parameters<OpenShieldStore['updateNotificationDestination']>[1];
  const update = async (dest: NotificationDestination, patch: Patch) => {
    persistence.setServiceCredential('notif:n1', 'saved-user', SECRET);
    const store = startWith([], [dest]);
    store.updateNotificationDestination('n1', patch);
    await store.testNotificationDestination('n1');
    return saved('notif:n1');
  };

  it.each<[string, NotificationDestination, Patch]>([
    ['webhook host', webhook, { target: 'http://other.test/a' }],
    ['webhook protocol', webhook, { target: 'https://hook.test/a' }],
    ['webhook port', webhook, { target: 'http://hook.test:81/a' }],
    ['SMTP host', email, { smtpHost: 'other.test', username: 'saved-user' }],
    ['SMTP port', email, { smtpPort: 25, username: 'saved-user' }],
    ['SMTP security mode', email, { smtpSecure: true, username: 'saved-user' }],
  ])('is deleted and not sent when the %s changes', async (_name, dest, patch) => {
    expect(await update(dest, patch)).toBeNull();
    expect(requests.length + smtp.length).toBe(1);
    expect(requests.some((request) => request.text.includes(SECRET))).toBe(false);
    expect(smtp.some((options) => options.auth)).toBe(false);
  });

  it.each<[string, NotificationDestination, Patch]>([
    ['webhook path', webhook, { target: 'http://hook.test/b' }],
    ['e-mail recipient', email, { target: 'you@home.test' }],
    ['e-mail with the same server', email, { smtpHost: 'SMTP.test', smtpPort: 587, smtpSecure: false }],
    ['Telegram chat', telegram, { target: '2' }],
  ])('is kept when only the %s changes', async (_name, dest, patch) => {
    expect(await update(dest, patch)).toMatchObject({ username: 'saved-user', secret: SECRET });
  });

  it('is replaced by a new secret in the same request', async () => {
    expect(await update(webhook, { target: 'http://other.test/a', secret: NEW_SECRET })).toMatchObject({
      username: '',
      secret: NEW_SECRET,
    });
    expect(received('http://other.test', NEW_SECRET)).toBe(true);
  });
});

describe('the connection test', () => {
  for (const { kind } of SERVICE_CATALOG) {
    it(`sends a request that the sync of ${kind} also sends`, async () => {
      const origin = 'http://svc.test';
      const store = startWith([service(kind, origin)]);
      persistence.setServiceCredential('svc', 'user', 'secret-1');
      await sync(store);
      const synced = requests.map((request) => request.text);
      requests = [];
      await store.testAndSwitchIntegrationMode('svc', 'live', origin);
      expect(
        requests.some((request) => synced.includes(request.text)),
        `The test of ${kind} proves nothing about its sync. Add it to readLiveService.`,
      ).toBe(true);
    });
  }
});
