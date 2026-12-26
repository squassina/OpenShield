import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const root = path.resolve(import.meta.dirname, '..');
const git = (...args: string[]) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();

const compose = fs.readFileSync(path.join(root, 'docker-compose.yml'), 'utf8');
const [nodeService, rest] = compose.split(/^  openshield-frontend:$/m);
const mainService = rest.split(/^volumes:$/m)[0];

describe('docker-compose.yml', () => {
  it.each([
    'OPENSHIELD_AUTH_REQUIRED',
    'OPENSHIELD_ADMIN_USERNAME',
    'OPENSHIELD_ADMIN_PASSWORD',
    'OPENSHIELD_SESSION_SECRET',
    'OPENSHIELD_INGEST_TOKEN',
    'OPENSHIELD_CREDENTIALS_KEY',
    'OPENSHIELD_PROTECTED_IPS',
    'APP_URL',
    'OPENSHIELD_OPNSENSE_URL',
    'OPENSHIELD_OPNSENSE_KEY',
    'OPENSHIELD_OPNSENSE_SECRET',
    'OPENSHIELD_CROWDSEC_URL',
    'OPENSHIELD_CROWDSEC_API_KEY',
  ])('passes %s to the main service', (name) => {
    expect(mainService).toContain(`\n      ${name}: \${${name}:-}\n`);
  });

  it('gives the companion node the same token, and publishes it only on this host by default', () => {
    expect(nodeService).toContain('\n      OPENSHIELD_INGEST_TOKEN: ${OPENSHIELD_INGEST_TOKEN:-}\n');
    expect(nodeService.match(/^    ports:\n((?: {6}- .*\n)+)/m)?.[1]).toBe(
      '      - "${OPENSHIELD_NODE_BIND:-127.0.0.1}:${OPENSHIELD_NODE_PORT:-8000}:8000"\n',
    );
  });
});

describe('private files', () => {
  it('are not tracked by git', () => {
    expect(git('ls-files', '--', 'public/assets/aistudio', '.openshield-data')).toBe('');
  });

  it('cannot be added by accident when the database runs in the repository', () => {
    // --no-index checks the ignore rule itself, even for a file that is already tracked.
    const ignored = () => git('check-ignore', '--no-index', '.openshield-data/openshield.sqlite3');
    expect(ignored).not.toThrow();
  });
});
