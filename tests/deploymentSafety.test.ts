import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const compose = fs.readFileSync(path.resolve(import.meta.dirname, '../docker-compose.yml'), 'utf8');
const mainService = compose.split(/^  openshield-frontend:$/m)[1].split(/^volumes:$/m)[0];

describe('docker-compose.yml', () => {
  it.each([
    'OPENSHIELD_AUTH_REQUIRED',
    'OPENSHIELD_ADMIN_USERNAME',
    'OPENSHIELD_ADMIN_PASSWORD',
    'OPENSHIELD_SESSION_SECRET',
    'OPENSHIELD_INGEST_TOKEN',
    'APP_URL',
  ])('passes %s to the main service', (name) => {
    expect(mainService).toContain(`\n      ${name}: \${${name}:-}\n`);
  });
});
