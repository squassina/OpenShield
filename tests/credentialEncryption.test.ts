import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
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
    expect(query('PRAGMA user_version')).toEqual([{ user_version: 2 }]);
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
