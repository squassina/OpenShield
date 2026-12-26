import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const KEY_VARIABLE = 'OPENSHIELD_CREDENTIALS_KEY';
const KEY_FILE = 'credentials.key';
const IV_BYTES = 12;
const TAG_BYTES = 16;

function parseKey(raw: string, source: string): Buffer {
  if (!/^[A-Za-z0-9+/]{43}=$/.test(raw)) {
    throw new Error(`${source} deve conter 32 bytes em Base64. Gere um valor com: openssl rand -base64 32`);
  }
  return Buffer.from(raw, 'base64');
}

/**
 * Reads the key from the environment, or from a file next to the database.
 * `mayCreate` is false once encrypted credentials exist, because a new key could never read them.
 */
export function loadCredentialKey(dbFilePath: string, mayCreate: boolean): Buffer {
  const fromEnv = process.env[KEY_VARIABLE]?.trim();
  if (fromEnv) return parseKey(fromEnv, KEY_VARIABLE);
  if (dbFilePath === ':memory:') return crypto.randomBytes(32);

  const keyPath = path.join(path.dirname(dbFilePath), KEY_FILE);
  if (fs.existsSync(keyPath)) return parseKey(fs.readFileSync(keyPath, 'utf8').trim(), keyPath);
  if (!mayCreate) {
    throw new Error(
      `A chave das credenciais salvas não foi encontrada. Restaure ${keyPath} ou defina ${KEY_VARIABLE} com a chave original.`,
    );
  }
  const key = crypto.randomBytes(32);
  // On disk before any credential depends on it
  fs.writeFileSync(keyPath, `${key.toString('base64')}\n`, { flag: 'wx', mode: 0o600, flush: true });
  return key;
}

/** Signs sessions without storing another secret. A new credentials key ends every session. */
export function deriveSessionSecret(key: Buffer): string {
  return Buffer.from(crypto.hkdfSync('sha256', key, '', 'openshield-session', 32)).toString('hex');
}

/** `integrationId` is authenticated, so a value copied to another service cannot be read there. */
export function encryptSecret(key: Buffer, integrationId: string, secret: string): string {
  if (secret === '') return '';
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(integrationId, 'utf8'));
  const data = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), data]).toString('base64');
}

export function decryptSecret(key: Buffer, integrationId: string, stored: string): string {
  if (stored === '') return '';
  try {
    const raw = Buffer.from(stored, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(0, IV_BYTES), {
      authTagLength: TAG_BYTES,
    });
    decipher.setAAD(Buffer.from(integrationId, 'utf8'));
    decipher.setAuthTag(raw.subarray(IV_BYTES, IV_BYTES + TAG_BYTES));
    return Buffer.concat([decipher.update(raw.subarray(IV_BYTES + TAG_BYTES)), decipher.final()]).toString('utf8');
  } catch (err) {
    throw new Error(
      `A credencial salva de "${integrationId}" não pôde ser lida. Use a chave original em ${KEY_VARIABLE} ou no arquivo ${KEY_FILE}.`,
      { cause: err },
    );
  }
}
