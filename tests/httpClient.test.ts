import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, expect, it } from 'vitest';
import type { NotificationDestination } from '../src/types/openshield.ts';
import { boundedFetchJson, boundedFetchText } from '../server/adapters/httpClient.ts';
import { deliverNotification } from '../server/notifier.ts';

let servers: http.Server[] = [];
let leaked: Array<{ headers: http.IncomingHttpHeaders }> = [];
let redirecting: string;

async function listen(handler: http.RequestListener): Promise<string> {
  const server = http.createServer(handler);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

beforeEach(async () => {
  leaked = [];
  const other = await listen((req, res) => {
    leaked.push({ headers: req.headers });
    res.end('{}');
  });
  redirecting = await listen((_req, res) => res.writeHead(307, { location: `${other}/?token=abc` }).end());
});
afterEach(async () => {
  await Promise.all(servers.map((server) => new Promise((resolve) => server.close(resolve))));
  servers = [];
});

const secrets = { method: 'POST' as const, headers: { 'X-Api-Key': 'key' }, body: '{"password":"secret"}' };

it.each([
  ['JSON', boundedFetchJson],
  ['text', boundedFetchText],
])('does not send credentials to the target of a redirect (%s)', async (_name, request) => {
  const error = await request(redirecting, secrets).then(() => null, (err: Error) => err);
  expect(error?.message).toMatch(/redirecionou para http:\/\/127\.0\.0\.1:\d+\. /);
  expect(error?.message).not.toContain('abc');
  expect(leaked).toEqual([]);
});

it('reports a redirected webhook as failed, and keeps its token', async () => {
  const destination = { id: 'n', name: 'n', type: 'webhook', target: redirecting } as NotificationDestination;
  const outcome = await deliverNotification(
    destination,
    { trigger: 'kill_switch', severity: 'high', title: 't', summary: 's', occurredAt: new Date().toISOString() },
    { secret: 'token' },
  );
  expect(outcome.status).toBe('failed');
  expect(leaked).toEqual([]);
});
