import { once } from 'node:events';
import fs from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { expect, it } from 'vitest';
import { OpenShieldStore } from '../server/openshieldStore.ts';
import { SqlitePersistence } from '../server/persistence.ts';
import type { ActionExecution, IntegrationAdapter } from '../src/types/openshield.ts';
import { startTestServer } from './helpers/testServer.ts';

const RULE = '||ads.test^';

it.each(['expired', 'rolled_back'] as const)('finishes removing a block (%s) before it stops', async (ending) => {
  let rules = [RULE];
  let firstRequest = () => {};
  const removing = new Promise<void>((resolve) => (firstRequest = resolve));
  const adguard = createServer(async (req, res) => {
    firstRequest();
    let body = '';
    for await (const chunk of req) body += chunk;
    await new Promise((resolve) => setTimeout(resolve, 300));
    if (req.url === '/control/filtering/set_rules') rules = JSON.parse(body).rules;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ enabled: true, user_rules: rules }));
  }).listen(0, '127.0.0.1');
  await once(adguard, 'listening');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openshield-shutdown-'));
  const dbPath = path.join(dir, 'openshield.sqlite3');
  const persistence = new SqlitePersistence(dbPath);
  const state = new OpenShieldStore(persistence).getState();
  state.integrations = [
    {
      id: 'dns-a',
      name: 'dns-a',
      kind: 'adguard-home',
      domain: 'dns',
      mode: 'live',
      liveEndpointUrl: `http://127.0.0.1:${(adguard.address() as AddressInfo).port}`,
      siteId: 'site-home',
      status: 'connected',
      capabilities: [],
    },
  ] as unknown as IntegrationAdapter[];
  state.executions = [
    {
      id: 'act-1',
      targetLabel: 'test block',
      targetDomain: 'ads.test',
      enforcementMode: 'live',
      actionType: 'dns_block_domain',
      status: 'verified',
      ttlSeconds: 60,
      expiresAt: new Date(Date.now() + (ending === 'expired' ? 0 : 600_000)).toISOString(),
      createdAt: new Date().toISOString(),
      rollbackAvailable: true,
      gatewayResults: [
        { gatewayId: 'dns-a', gatewayName: 'dns-a', enforcementMode: 'live', status: 'applied', detail: '', ruleCreated: true },
      ],
    },
  ] as unknown as ActionExecution[];
  persistence.saveSnapshot(state);
  persistence.setServiceCredential('dns-a', 'user', 'secret');

  const server = await startTestServer({ OPENSHIELD_DB_PATH: dbPath });
  try {
    // An open dashboard must not hold the server back.
    const dashboard = await fetch(`${server.url}/api/v1/stream`);
    expect(dashboard.status).toBe(200);
    const rollback =
      ending === 'rolled_back'
        ? fetch(`${server.url}/api/v1/actions/act-1/rollback`, { method: 'POST' }).then((res) => res.status)
        : undefined;
    await removing;

    expect(await server.terminate()).toBe(0);
    if (rollback) expect(await rollback).toBe(200);
    expect(rules).toEqual([]);
    const saved = new OpenShieldStore(new SqlitePersistence(dbPath)).getState();
    expect(saved.executions.find((e) => e.id === 'act-1')?.status).toBe(ending);
  } finally {
    await server.stop();
    adguard.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
