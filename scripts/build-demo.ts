/**
 * Turns the built interface into a static, read-only demo for GitHub Pages.
 *
 * Usage: npm run build -- --base=/OpenShield/ && node scripts/build-demo.ts
 *
 * Starts OpenShield with a temporary database, loads the built-in demo scenario, records what the interface reads,
 * and adds the recording to dist/index.html. No real service is contacted.
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const INDEX = path.join(ROOT, 'dist/index.html');
const PORT = '3987';
const BASE = `http://127.0.0.1:${PORT}`;
const READS = ['/api/v1/auth/status', '/api/v1/state', '/api/v1/system/env-status', '/api/v1/audit'];

const html = fs.readFileSync(INDEX, 'utf8');
if (html.includes('openshield-demo')) throw new Error('dist already contains the demo. Run the build again first.');

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openshield-demo-'));
// Only these variables reach the server, so nothing from the machine can end up in a public page.
const server = spawn(process.execPath, ['server.ts'], {
  cwd: ROOT,
  env: {
    PATH: process.env.PATH,
    NODE_ENV: 'production',
    PORT,
    OPENSHIELD_DB_PATH: path.join(dataDir, 'demo.sqlite3'),
    DOTENV_CONFIG_PATH: path.join(dataDir, 'no-env-file'),
  },
  stdio: ['ignore', 'ignore', 'inherit'],
});

async function read(url: string, options?: RequestInit): Promise<Response> {
  const response = await fetch(BASE + url, options);
  if (!response.ok) throw new Error(`${url} answered ${response.status}`);
  return response;
}

try {
  for (let attempt = 0; ; attempt += 1) {
    try {
      await read('/api/health');
      break;
    } catch (error) {
      if (attempt === 60 || server.exitCode !== null) throw error;
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
  }
  await read('/api/v1/workspace/load-demo', { method: 'POST' });

  const responses: Record<string, unknown> = {};
  for (const url of READS) responses[url] = await (await read(url)).json();
  const recordedAt = new Date().toISOString();
  // Fixed values instead of the build machine's own figures.
  responses['/api/v1/system/host-metrics'] = {
    hostname: 'demo',
    platform: 'linux',
    arch: 'x64',
    nodeVersion: process.version,
    uptimeSeconds: 86_400,
    collectedAt: recordedAt,
    cpu: { usagePct: 12.5, cores: 4, model: 'Demo CPU', loadAvg1m: 0.5, loadAvg5m: 0.4, loadAvg15m: 0.3 },
    memory: {
      totalBytes: 8_589_934_592,
      usedBytes: 2_147_483_648,
      availableBytes: 6_442_450_944,
      usagePct: 25,
      processRssBytes: 157_286_400,
    },
    storage: {
      mountPath: '/data',
      totalBytes: 64_424_509_440,
      usedBytes: 12_884_901_888,
      availableBytes: 51_539_607_552,
      usagePct: 20,
      dbFileBytes: 229_376,
    },
  };

  const demo = { recordedAt, responses, metrics: await (await read('/metrics')).text() };
  const data = JSON.stringify(demo).replaceAll('<', '\\u003c');
  const shim = fs.readFileSync(path.join(ROOT, 'scripts/demo-shim.js'), 'utf8');
  const tags = `<head>\n<script type="application/json" id="openshield-demo">${data}</script>\n<script>${shim}</script>`;
  if (!html.includes('<head>')) throw new Error('dist/index.html has no <head>');
  fs.writeFileSync(INDEX, html.replace('<head>', () => tags));
  console.log(`Demo written to ${path.relative(ROOT, INDEX)}`);
} finally {
  server.kill();
  fs.rmSync(dataDir, { recursive: true, force: true });
}
