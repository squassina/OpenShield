import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthService } from '../server/auth.ts';
import { OpenShieldStore } from '../server/openshieldStore.ts';
import { SqlitePersistence } from '../server/persistence.ts';
import { startTestServer } from './helpers/testServer.ts';

const SECRET = 'router-password-çã-1234567890';
const OTHER_KEY = Buffer.alloc(32, 7).toString('base64');

let dir: string;
let dbPath: string;
let keyPath: string;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openshield-encryption-'));
  dbPath = path.join(dir, 'openshield.sqlite3');
  keyPath = path.join(dir, 'credentials.key');
  vi.stubEnv('OPENSHIELD_CREDENTIALS_KEY', '');
});

afterEach(() => {
  vi.unstubAllEnvs();
  fs.rmSync(dir, { recursive: true, force: true });
});

/** Everything SQLite wrote, including the WAL. */
const bytesOnDisk = () =>
  Buffer.concat(fs.readdirSync(dir).filter((f) => f.includes('sqlite3')).map((f) => fs.readFileSync(path.join(dir, f))));

function query(sql: string) {
  const db = new DatabaseSync(dbPath);
  try {
    return db.prepare(sql).all();
  } finally {
    db.close();
  }
}

/** A database as the previous version left it: plaintext secrets and no schema version. */
function createOldDatabase(secrets: Record<string, string>) {
  const db = new DatabaseSync(dbPath);
  db.exec(`PRAGMA journal_mode = WAL;
    CREATE TABLE service_credentials (integration_id TEXT PRIMARY KEY, username TEXT NOT NULL DEFAULT '',
      secret TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL);`);
  const insert = db.prepare("INSERT INTO service_credentials VALUES (?, 'root', ?, '2026-01-01')");
  for (const [id, secret] of Object.entries(secrets)) insert.run(id, secret);
  insert.run('removed', `${SECRET}-removed`);
  db.exec("DELETE FROM service_credentials WHERE integration_id = 'removed'");
  db.close();
}

describe('saved credentials', () => {
  it('are encrypted on disk and readable after a restart', () => {
    new SqlitePersistence(dbPath).setServiceCredential('gw', 'root', SECRET);
    expect(bytesOnDisk().includes(SECRET)).toBe(false);
    expect(new SqlitePersistence(dbPath).getServiceCredential('gw')).toMatchObject({ username: 'root', secret: SECRET });
    expect(fs.statSync(keyPath).mode & 0o777).toBe(0o600);
  });

  it('keep the saved secret when only the username changes, and keep an empty secret empty', () => {
    const persistence = new SqlitePersistence(dbPath);
    persistence.setServiceCredential('gw', 'root', SECRET);
    persistence.setServiceCredential('gw', 'admin', '');
    persistence.setServiceCredential('open', 'user', '');
    expect(persistence.getServiceCredential('gw')).toMatchObject({ username: 'admin', secret: SECRET });
    expect(persistence.getServiceCredential('open')?.secret).toBe('');
  });

  it('cannot be moved to another service', () => {
    const persistence = new SqlitePersistence(dbPath);
    persistence.setServiceCredential('gw', 'root', SECRET);
    query("UPDATE service_credentials SET integration_id = 'attacker'");
    expect(() => persistence.getServiceCredential('attacker')).toThrow(/não pôde ser lida/);
  });
});

describe('upgrade of a plaintext database', () => {
  it('encrypts every secret once and leaves no plaintext behind', () => {
    // Looks like Base64, so a guess based on the value would be wrong
    const base64Secret = Buffer.alloc(40, 1).toString('base64');
    createOldDatabase({ gw: SECRET, dns: base64Secret, open: '' });
    expect(bytesOnDisk().includes(SECRET)).toBe(true);

    for (let start = 0; start < 2; start++) {
      const persistence = new SqlitePersistence(dbPath);
      expect(persistence.getServiceCredential('gw')).toMatchObject({ username: 'root', secret: SECRET });
      expect(persistence.getServiceCredential('dns')?.secret).toBe(base64Secret);
      expect(persistence.getServiceCredential('open')?.secret).toBe('');
      expect(bytesOnDisk().includes(SECRET)).toBe(false);
      expect(bytesOnDisk().includes(base64Secret)).toBe(false);
    }
    expect(query('PRAGMA user_version')).toEqual([{ user_version: 4 }]);
  });

  it('changes nothing when the key is invalid', () => {
    createOldDatabase({ gw: SECRET });
    vi.stubEnv('OPENSHIELD_CREDENTIALS_KEY', 'too-short');
    expect(() => new SqlitePersistence(dbPath)).toThrow(/OPENSHIELD_CREDENTIALS_KEY.*32 bytes/);
    expect(query('SELECT secret FROM service_credentials')).toEqual([{ secret: SECRET }]);
  });
});

describe('credentials key', () => {
  it('comes from the environment without creating a file', () => {
    vi.stubEnv('OPENSHIELD_CREDENTIALS_KEY', OTHER_KEY);
    new SqlitePersistence(dbPath).setServiceCredential('gw', 'root', SECRET);
    expect(fs.existsSync(keyPath)).toBe(false);
    expect(new SqlitePersistence(dbPath).getServiceCredential('gw')?.secret).toBe(SECRET);
  });

  it('can move from the file to the environment', () => {
    new SqlitePersistence(dbPath).setServiceCredential('gw', 'root', SECRET);
    vi.stubEnv('OPENSHIELD_CREDENTIALS_KEY', fs.readFileSync(keyPath, 'utf8'));
    fs.rmSync(keyPath);
    expect(new SqlitePersistence(dbPath).getServiceCredential('gw')?.secret).toBe(SECRET);
  });

  it('is never replaced when it is lost', () => {
    new SqlitePersistence(dbPath).setServiceCredential('gw', 'root', SECRET);
    fs.rmSync(keyPath);
    expect(() => new SqlitePersistence(dbPath)).toThrow(/não foi encontrada/);
    expect(fs.existsSync(keyPath)).toBe(false);
  });

  it('stops the server with a clear message when it is wrong', async () => {
    new SqlitePersistence(dbPath).setServiceCredential('gw', 'root', SECRET);
    const start = startTestServer({ OPENSHIELD_DB_PATH: dbPath, OPENSHIELD_CREDENTIALS_KEY: OTHER_KEY });
    await expect(start).rejects.toThrow(/"gw" não pôde ser lida.*OPENSHIELD_CREDENTIALS_KEY/);
  });
});

describe('webhook URLs', () => {
  const TOKEN = 'T000/B000/webhook-token-(1)';
  const URL_WITH_TOKEN = `https://hooks.slack.test/services/${TOKEN}`;
  const addWebhook = (store: OpenShieldStore) =>
    store.addNotificationDestination({ name: 'Slack', type: 'webhook', target: URL_WITH_TOKEN }).notifications![0];

  it('are encrypted on disk, absent from the audit trail, and complete after a restart', () => {
    const store = new OpenShieldStore(new SqlitePersistence(dbPath));
    addWebhook(store);
    expect(store.getState().auditLog[0].detail).toContain('(webhook -> https://hooks.slack.test)');
    expect(bytesOnDisk().includes(TOKEN)).toBe(false);
    const restarted = new OpenShieldStore(new SqlitePersistence(dbPath));
    expect(restarted.getState().notifications?.[0].target).toBe(URL_WITH_TOKEN);
  });

  it('follow an edit, a removal and a workspace reset', async () => {
    const store = new OpenShieldStore(new SqlitePersistence(dbPath));
    const { id } = addWebhook(store);
    const saved = () => query("SELECT integration_id FROM service_credentials WHERE integration_id LIKE 'notif-url:%'");
    store.updateNotificationDestination(id, { target: 'https://hooks.slack.test/new' });
    expect(new SqlitePersistence(dbPath).loadSnapshot()?.notifications?.[0].target).toBe('https://hooks.slack.test/new');
    store.removeNotificationDestination(id);
    expect(saved()).toEqual([]);

    addWebhook(store);
    expect(saved()).toHaveLength(1);
    await store.resetWorkspace();
    expect(saved()).toEqual([]);
  });

  it('are not repeated in a delivery error', async () => {
    const store = new OpenShieldStore(new SqlitePersistence(dbPath));
    const target = `https://user:pass@hooks.slack.test/${TOKEN}`;
    const { id } = store.addNotificationDestination({ name: 'x', type: 'webhook', target }).notifications![0];
    const { status, message } = await store.testNotificationDestination(id);
    expect(status).toBe('failed');
    expect(message).not.toContain(TOKEN);
  });

  it('and the stored session secret leave no plaintext after an upgrade', () => {
    const persistence = new SqlitePersistence(dbPath);
    const { id } = addWebhook(new OpenShieldStore(persistence));
    persistence.setServiceCredential('gw', 'root', SECRET);
    // Back to what schema version 2 stored
    const state = persistence.loadSnapshot()!;
    const oldDetail = `Destino de alerta "Slack" (webhook -> ${URL_WITH_TOKEN}) configurado para severidade >= high.`;
    state.auditLog.find((entry) => entry.eventType === 'notification.added')!.detail = oldDetail;
    const db = new DatabaseSync(dbPath);
    db.prepare('UPDATE workspace_snapshot SET payload = ?').run(JSON.stringify(state));
    db.prepare("UPDATE audit_trail SET detail = ? WHERE event_type = 'notification.added'").run(oldDetail);
    db.exec(`DELETE FROM service_credentials WHERE integration_id LIKE 'notif-url:%';
      CREATE TABLE auth_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      INSERT INTO auth_meta VALUES ('session_signing_secret', 'old-session-secret');
      PRAGMA user_version = 2;`);
    db.close();
    expect(bytesOnDisk().includes(TOKEN)).toBe(true);

    const upgraded = new SqlitePersistence(dbPath);
    expect(upgraded.loadSnapshot()?.notifications).toMatchObject([{ id, target: URL_WITH_TOKEN }]);
    expect(upgraded.getServiceCredential('gw')?.secret).toBe(SECRET);
    expect(upgraded.queryAudit({ eventType: 'notification.added' }).entries[0].detail).toBe(
      'Destino de alerta "Slack" (webhook -> https://hooks.slack.test) configurado para severidade >= high.',
    );
    expect(bytesOnDisk().includes(TOKEN)).toBe(false);
    expect(bytesOnDisk().includes('old-session-secret')).toBe(false);
  });
});

describe('sessions', () => {
  it('survive a restart, and end when the credentials key changes', () => {
    vi.stubEnv('OPENSHIELD_CREDENTIALS_KEY', OTHER_KEY);
    const user = { username: 'admin', role: 'admin' } as Parameters<AuthService['buildSessionCookieHeader']>[0];
    const cookie = new AuthService(new SqlitePersistence(dbPath)).buildSessionCookieHeader(user, false).split(';')[0];
    expect(new AuthService(new SqlitePersistence(dbPath)).authenticateFromCookie(cookie)).toMatchObject({ role: 'admin' });
    vi.stubEnv('OPENSHIELD_CREDENTIALS_KEY', Buffer.alloc(32, 8).toString('base64'));
    expect(new AuthService(new SqlitePersistence(dbPath)).authenticateFromCookie(cookie)).toBeNull();
  });
});
