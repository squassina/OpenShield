import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const root = path.resolve(import.meta.dirname, '..');
const git = (...args: string[]) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();

const compose = fs.readFileSync(path.join(root, 'docker-compose.yml'), 'utf8');
const mainService = compose.split(/^  openshield-frontend:$/m)[1].split(/^volumes:$/m)[0];

describe('docker-compose.yml', () => {
  it.each([
    'OPENSHIELD_AUTH_REQUIRED',
    'OPENSHIELD_ADMIN_USERNAME',
    'OPENSHIELD_ADMIN_PASSWORD',
    'OPENSHIELD_SESSION_SECRET',
    'OPENSHIELD_INGEST_TOKEN',
    'OPENSHIELD_PROTECTED_IPS',
    'APP_URL',
  ])('passes %s to the main service', (name) => {
    expect(mainService).toContain(`\n      ${name}: \${${name}:-}\n`);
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
