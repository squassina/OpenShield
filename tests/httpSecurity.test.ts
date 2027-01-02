import fs from 'node:fs';
import { request } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { OpenShieldStore } from '../server/openshieldStore.ts';
import { SqlitePersistence } from '../server/persistence.ts';
import type { WorkspaceState } from '../src/types/openshield.ts';
import { startTestServer, type TestServer } from './helpers/testServer.ts';

const PASSWORD = 'StrongPass!123';
const TOKEN = 'test-ingest-token';
const SOURCE = 'ids-test';

type Headers = Record<string, string>;

/** node:http instead of fetch, because fetch does not allow setting Host. */
function send(
  server: TestServer,
  method: string,
  path: string,
  body?: unknown,
  headers: Headers = {},
): Promise<{ status: number; cookie: string; json: any }> {
  const payload = typeof body === 'string' ? body : JSON.stringify(body ?? {});
  return new Promise((resolve, reject) => {
    const req = request(
      server.url + path,
      { method, headers: { 'Content-Type': 'application/json', ...headers } },
      (res) => {
        let text = '';
        res.on('data', (chunk) => (text += chunk));
        res.on('end', () => {
          let json: any = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Not a JSON reply.
          }
          resolve({
            status: res.statusCode ?? 0,
            cookie: res.headers['set-cookie']?.[0]?.split(';')[0] ?? '',
            json,
          });
        });
      },
    );
    req.on('error', reject);
    // Node sends a DELETE body without a length, which the server cannot parse.
    req.end(method === 'GET' || method === 'DELETE' ? undefined : payload);
  });
}

async function login(server: TestServer, username: string): Promise<Headers> {
  const res = await send(server, 'POST', '/api/v1/auth/login', { username, password: PASSWORD });
  expect(res.status).toBe(200);
  return { Cookie: res.cookie };
}

async function registerSource(server: TestServer, headers: Headers = {}): Promise<void> {
  const res = await send(
    server,
    'POST',
    '/api/v1/integrations',
    { id: SOURCE, name: 'IDS', domain: 'ids', kind: 'suricata-eve', liveEndpointUrl: '' },
    headers,
  );
  expect(res.status).toBeLessThan(300);
}

const event = {
  schemaVersion: 'openshield.event.v1',
  sourceIntegrationId: SOURCE,
  eventType: 'ids.alert',
  severity: 'low',
  summary: 'test',
};
const ingestEvents = (server: TestServer, headers: Headers = {}) =>
  send(server, 'POST', '/api/v1/ingest/events', { events: [event] }, headers);
const ingestLogs = (server: TestServer, headers: Headers = {}) =>
  send(
    server,
    'POST',
    `/api/v1/ingest/router-logs?sourceIntegrationId=${SOURCE}`,
    'Jan  1 00:00:00 router dropbear[1]: Bad password attempt for root from 203.0.113.9:4000',
    { 'Content-Type': 'text/plain', ...headers },
  );

describe('login off, no ingest token', () => {
  let server: TestServer;
  beforeAll(async () => {
    server = await startTestServer({ APP_URL: 'https://shield.example' });
    await registerSource(server);
  });
  afterAll(() => server?.stop());

  it('keeps ingestion open and returns only the processing result', async () => {
    const events = await ingestEvents(server);
    expect(events.status).toBe(201);
    expect(Object.keys(events.json).sort()).toEqual(['count', 'statuses']);
    expect(events.json.statuses[0]).toMatchObject({ status: 'accepted' });

    const logs = await ingestLogs(server);
    expect(logs.status).toBe(202);
    expect(Object.keys(logs.json).sort()).toEqual(['acceptedEntries', 'eventsIngested']);
    expect(logs.json.acceptedEntries).toBe(1);
  });

  it('refuses cross-site changes and leaves the workspace unchanged', async () => {
    const ownHost = new URL(server.url).host;
    for (const origin of ['https://evil.example', 'null', 'not a url', `ftp://${ownHost}`, 'http://127.0.0.1:1']) {
      const res = await send(server, 'POST', '/api/v1/workspace/reset', {}, { Origin: origin });
      expect(res.status, origin).toBe(403);
      expect(res.json.code).toBe('CROSS_ORIGIN');
    }
    const upperCase = await send(server, 'POST', '/API/v1/workspace/reset', {}, { Origin: 'null' });
    expect(upperCase.status).toBe(403);

    const state = await send(server, 'GET', '/api/v1/state');
    expect(state.json.integrations.map((i: { id: string }) => i.id)).toContain(SOURCE);
  });

  it('checks the origin before reading the body', async () => {
    const res = await send(server, 'POST', '/api/v1/workspace/restore', '{broken', {
      Origin: 'https://evil.example',
    });
    expect(res.status).toBe(403);
  });

  it('accepts changes without Origin, from the same host and from APP_URL', async () => {
    const ownOrigins: Headers[] = [
      {},
      { Origin: server.url },
      { Origin: 'https://shield.example' },
      // HTTPS proxy that keeps Host, with the default port written out.
      { Origin: 'https://proxy.example', Host: 'proxy.example:443' },
    ];
    for (const headers of ownOrigins) {
      const res = await send(server, 'PATCH', '/api/v1/context', { profile: 'residential' }, headers);
      expect(res.status, JSON.stringify(headers)).toBe(200);
    }
  });
});

describe('login off, ingest token configured', () => {
  let server: TestServer;
  beforeAll(async () => {
    server = await startTestServer({ OPENSHIELD_INGEST_TOKEN: TOKEN });
    await registerSource(server);
  });
  afterAll(() => server?.stop());

  it('requires the token in either header', async () => {
    expect((await ingestEvents(server)).status).toBe(401);
    expect((await ingestLogs(server)).status).toBe(401);
    expect((await ingestEvents(server, { 'X-OpenShield-Ingest-Token': 'wrong' })).status).toBe(401);
    expect((await ingestEvents(server, { 'X-OpenShield-Ingest-Token': TOKEN })).status).toBe(201);
    expect((await ingestLogs(server, { Authorization: `Bearer ${TOKEN}` })).status).toBe(202);
  });

  it('does not let a differently cased path skip the token', async () => {
    const res = await send(server, 'POST', '/api/v1/INGEST/events', { events: [event] });
    expect(res.status).toBe(401);
  });
});

for (const token of ['', TOKEN]) {
  describe(`environment admin, ${token ? 'with' : 'without'} ingest token`, () => {
    let server: TestServer;
    let admin: Headers;
    beforeAll(async () => {
      server = await startTestServer({
        OPENSHIELD_ADMIN_PASSWORD: PASSWORD,
        OPENSHIELD_INGEST_TOKEN: token,
      });
      admin = await login(server, 'admin');
      await registerSource(server, admin);
      for (const role of ['operator', 'auditor']) {
        const res = await send(
          server,
          'POST',
          '/api/v1/auth/users',
          { username: role, role, password: PASSWORD },
          admin,
        );
        expect(res.status).toBe(201);
      }
    });
    afterAll(() => server?.stop());

    it('refuses anonymous and auditor ingestion', async () => {
      const auditor = await login(server, 'auditor');
      for (const ingest of [ingestEvents, ingestLogs]) {
        expect((await ingest(server)).status).toBe(401);
        expect((await ingest(server, { 'X-OpenShield-Ingest-Token': 'wrong' })).status).toBe(401);
        expect((await ingest(server, auditor)).status).toBe(401);
      }
    });

    it('accepts operator and admin sessions', async () => {
      expect((await ingestEvents(server, admin)).status).toBe(201);
      expect((await ingestLogs(server, await login(server, 'operator'))).status).toBe(202);
    });

    it('accepts a token only when it is configured', async () => {
      const res = await ingestEvents(server, { 'X-OpenShield-Ingest-Token': TOKEN });
      expect(res.status).toBe(token ? 201 : 401);
    });

    it('does not let a differently cased path skip login', async () => {
      const list = await send(server, 'GET', '/api/v1/auth/USERS');
      expect(list.status).toBe(401);
      const create = await send(server, 'POST', '/api/v1/auth/Users', {
        username: 'intruder',
        role: 'admin',
        password: PASSWORD,
      });
      expect(create.status).toBe(401);
    });
  });
}

describe('initial setup', () => {
  const setup = (server: TestServer, username: string) =>
    send(server, 'POST', '/api/v1/auth/setup', { username, password: PASSWORD });

  it('is refused when the environment defines an admin', async () => {
    const server = await startTestServer({ OPENSHIELD_ADMIN_PASSWORD: PASSWORD });
    try {
      const res = await setup(server, 'intruder');
      expect(res.status).toBe(400);
      expect(res.cookie).toBe('');
      const users = await send(server, 'GET', '/api/v1/auth/users', undefined, await login(server, 'admin'));
      expect(users.json.users).toEqual([]);
    } finally {
      await server.stop();
    }
  });

  it('works once when login is required and no admin exists', async () => {
    const server = await startTestServer({ OPENSHIELD_AUTH_REQUIRED: 'true' });
    try {
      expect((await send(server, 'GET', '/api/v1/state')).status).toBe(401);
      expect((await setup(server, 'owner')).status).toBe(201);
      const second = await setup(server, 'intruder');
      expect(second.status).toBe(400);
      expect(second.cookie).toBe('');
    } finally {
      await server.stop();
    }
  });
});

describe('webhook URLs', () => {
  const HOST = 'https://hooks.slack.test';
  const URL_WITH_TOKEN = `${HOST}/services/webhook-token`;
  let server: TestServer;
  let admin: Headers;
  let auditor: Headers;
  beforeAll(async () => {
    server = await startTestServer({ OPENSHIELD_ADMIN_PASSWORD: PASSWORD });
    admin = await login(server, 'admin');
    await send(server, 'POST', '/api/v1/auth/users', { username: 'auditor', role: 'auditor', password: PASSWORD }, admin);
    auditor = await login(server, 'auditor');
    const added = await send(
      server, 'POST', '/api/v1/notifications', { name: 'Slack', type: 'webhook', target: URL_WITH_TOKEN }, admin,
    );
    expect(added.status).toBeLessThan(300);
  });
  afterAll(() => server?.stop());

  /** Opens the live stream, and returns a function that waits for its next state. */
  async function openStream(headers: Headers) {
    const controller = new AbortController();
    const res = await fetch(`${server.url}/api/v1/stream`, { headers, signal: controller.signal });
    const reader = res.body!.pipeThrough(new TextDecoderStream()).getReader();
    let buffer = '';
    const next = async (): Promise<WorkspaceState> => {
      while (!buffer.includes('\n\n')) {
        const { value, done } = await reader.read();
        if (done) throw new Error('The stream ended.');
        buffer += value;
      }
      const end = buffer.indexOf('\n\n');
      const message = buffer.slice(0, end);
      buffer = buffer.slice(end + 2);
      return message.startsWith('data: ') ? JSON.parse(message.slice(6)) : next();
    };
    return { next, close: () => controller.abort() };
  }

  it('are complete for an administrator, and only the server for an auditor', async () => {
    const target = async (headers: Headers) =>
      (await send(server, 'GET', '/api/v1/state', undefined, headers)).json.notifications[0].target;
    expect(await target(admin)).toBe(URL_WITH_TOKEN);
    expect(await target(auditor)).toBe(HOST);
  });

  it('stay hidden in live updates that another user causes', async () => {
    const streams = [await openStream(auditor), await openStream(admin)];
    try {
      const read = () => Promise.all(streams.map(async (s) => (await s.next()).notifications?.[0]));
      expect((await read()).map((dest) => dest?.target)).toEqual([HOST, URL_WITH_TOKEN]);
      const { id } = (await send(server, 'GET', '/api/v1/state', undefined, admin)).json.notifications[0];
      await send(server, 'PATCH', `/api/v1/notifications/${id}`, { name: 'Renamed' }, admin);
      expect(await read()).toMatchObject([{ name: 'Renamed', target: HOST }, { name: 'Renamed', target: URL_WITH_TOKEN }]);
    } finally {
      streams.forEach((stream) => stream.close());
    }
  });
});

describe('failed logins', () => {
  let server: TestServer;
  beforeAll(async () => {
    server = await startTestServer({ OPENSHIELD_ADMIN_PASSWORD: PASSWORD });
  });
  afterAll(() => server.stop());

  it('are limited, without ending open sessions or filling the audit trail', async () => {
    const attempt = (password: string, headers: Headers = {}) =>
      send(server, 'POST', '/api/v1/auth/login', { username: 'admin', password }, headers);
    const session = await login(server, 'admin');
    for (let i = 0; i < 9; i++) expect((await attempt('wrong')).status).toBe(401);
    // A successful login does not start a new count
    await login(server, 'admin');
    expect((await attempt('wrong')).status).toBe(401);

    const refused = await attempt(PASSWORD, { 'X-Forwarded-For': '198.51.100.9' });
    expect(refused.status).toBe(429);
    expect(refused.json.code).toBe('TOO_MANY_ATTEMPTS');
    expect(refused.cookie).toBe('');
    const audit = await send(server, 'GET', '/api/v1/audit?eventType=auth.login&outcome=denied', undefined, session);
    expect(audit.status).toBe(200);
    expect(audit.json.totalMatched).toBe(10);
    expect(audit.json.entries[0].detail).toContain('bloqueadas temporariamente');
  });
});

describe('manual close of a block', () => {
  let server: TestServer;
  let dir: string;
  beforeAll(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openshield-close-'));
    const dbPath = path.join(dir, 'openshield.sqlite3');
    const persistence = new SqlitePersistence(dbPath);
    const state = new OpenShieldStore(persistence).getState();
    state.context.profile = 'business';
    state.executions = ['act-1', 'act-2'].map((id) => ({
      id,
      status: id === 'act-1' ? 'removal_pending' : 'expired',
      removalReason: 'expired',
      // Far in the future, so the server never tries to contact the gateway.
      nextRemovalAt: '2999-01-01T00:00:00.000Z',
      enforcementMode: 'live',
      actionType: 'nftables_temp_drop',
      gatewayResults: [{ gatewayId: 'gone', gatewayName: 'gone', enforcementMode: 'live', status: 'failed', detail: '' }],
    })) as WorkspaceState['executions'];
    persistence.saveSnapshot(state);
    server = await startTestServer({ OPENSHIELD_DB_PATH: dbPath });
  });
  afterAll(async () => {
    await server.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('returns the documented status codes', async () => {
    const close = (id: string, confirmManualCleanup?: unknown) =>
      send(server, 'POST', `/api/v1/actions/${id}/close`, { confirmManualCleanup });
    const setRole = (simulatedRole: string) => send(server, 'PATCH', '/api/v1/context', { simulatedRole });

    await setRole('operator');
    expect((await close('act-1', true)).status).toBe(403);
    await setRole('admin');
    expect((await close('act-1')).status).toBe(400);
    expect((await close('act-1', 'true')).status).toBe(400);
    expect((await close('missing', true)).status).toBe(404);
    expect((await close('act-2', true)).status).toBe(409);
    const closed = await close('act-1', true);
    expect(closed.status).toBe(200);
    expect(closed.json.executions[0].status).toBe('expired');
    expect((await close('act-1', true)).status).toBe(409);
  });
});

describe('block refusals', () => {
  it('does not start with an invalid protected address', async () => {
    await expect(startTestServer({ OPENSHIELD_PROTECTED_IPS: '192.168.1.300' })).rejects.toThrow(
      /OPENSHIELD_PROTECTED_IPS.*192\.168\.1\.300/,
    );
  });

  it('returns 409 with a code for protected addresses and duplicate blocks on every route', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openshield-refusal-'));
    const dbPath = path.join(dir, 'openshield.sqlite3');
    const persistence = new SqlitePersistence(dbPath);
    const state = new OpenShieldStore(persistence).getState();
    state.context.globalAutonomy = 'L3';
    state.integrations = [
      // Nothing listens on this port, and every block below is refused before a gateway call.
      { id: 'gw', name: 'gw', kind: 'openwrt-rpcd', domain: 'gateway', mode: 'live', liveEndpointUrl: 'http://127.0.0.1:9/ubus' },
    ] as WorkspaceState['integrations'];
    const targets = { protected: '198.51.100.5', duplicate: '203.0.113.7' };
    state.devices = Object.entries(targets).map(([id, ip]) => ({ id, hostname: id, ip })) as WorkspaceState['devices'];
    state.incidents = Object.keys(targets).map((id) => ({
      id, deviceId: id, deviceHostname: id, status: 'open', eventIds: [], riskFactors: [], title: id,
    })) as unknown as WorkspaceState['incidents'];
    state.routerAccessAttempts = Object.entries(targets).map(([id, srcIp]) => ({
      id, srcIp, service: 'ssh', status: 'observed', linkedIncidentId: id,
    })) as WorkspaceState['routerAccessAttempts'];
    const base = { enforcementMode: 'live', actionType: 'nftables_temp_drop', ttlSeconds: 60 };
    state.executions = [
      { ...base, id: 'old', targetIp: targets.duplicate, status: 'verified', expiresAt: '2999-01-01T00:00:00.000Z', gatewayResults: [{ gatewayId: 'gw', status: 'applied' }] },
      ...Object.entries(targets).map(([id, targetIp]) => ({ ...base, id: `l3-${id}`, incidentId: id, targetIp, status: 'awaiting_approval', enforcementMode: 'simulated' })),
    ] as WorkspaceState['executions'];
    persistence.saveSnapshot(state);

    const server = await startTestServer({ OPENSHIELD_DB_PATH: dbPath, OPENSHIELD_PROTECTED_IPS: targets.protected });
    try {
      for (const [id, code] of [['protected', 'PROTECTED_ADDRESS'], ['duplicate', 'BLOCK_OUTSTANDING']]) {
        const replies = [
          await send(server, 'POST', '/api/v1/actions/propose', { incidentId: id, policyId: 'pol-iot-quarantine' }),
          await send(server, 'POST', `/api/v1/actions/l3-${id}/approve`),
          await send(server, 'POST', `/api/v1/router-access/${id}/block`),
        ];
        expect(replies.map((r) => [r.status, r.json.code])).toEqual(Array(3).fill([409, code]));
      }

      // The gateway is unreachable, so maintenance cannot confirm that the old block is gone.
      for (const [method, route, body] of [
        ['POST', '/api/v1/workspace/reset'],
        ['POST', '/api/v1/workspace/load-demo'],
        ['DELETE', '/api/v1/integrations/gw'],
        ['PATCH', '/api/v1/integrations/gw/config', { clearSecret: true }],
        ['PATCH', '/api/v1/integrations/gw/mode', { mode: 'mock' }],
      ] as Array<[string, string, unknown?]>) {
        const reply = await send(server, method, route, body);
        expect([route, reply.status, reply.json.code, reply.json.blockIds]).toEqual([route, 409, 'BLOCK_OUTSTANDING', ['old']]);
      }
    } finally {
      await server.stop();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('accepts a request without a body', async () => {
    const server = await startTestServer();
    try {
      const res = await fetch(`${server.url}/api/v1/simulator/node-outage`, { method: 'POST' });
      expect(res.status).toBe(200);
    } finally {
      await server.stop();
    }
  });
});
