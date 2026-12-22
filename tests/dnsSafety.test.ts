import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { GatewayEnforcementDetail, IntegrationAdapter } from '../src/types/openshield.ts';
import { addTemporaryDnsBlock, pushDnsRuleLive, removeTemporaryDnsBlock } from '../server/adapters/dnsAdapters.ts';
import { FakeNetwork, type FakeGateway } from './helpers/fakeGateways.ts';

const OWNER_RULES = ['||owner-blocked.test^', '@@||owner-allowed.test^', '! owner comment'];

describe('AdGuard Home custom rules', () => {
  let adguard: FakeGateway;
  beforeEach(() => {
    const network = new FakeNetwork();
    adguard = network.add('adguard', 'http://adguard.test');
    adguard.adguardRules = [...OWNER_RULES];
    vi.stubGlobal('fetch', network.fetch);
  });
  afterEach(() => vi.unstubAllGlobals());

  const push = (status: 'blocked' | 'allowed' | 'monitored') =>
    pushDnsRuleLive('adguard-home', 'AdGuard', 'http://adguard.test', 'ads.test', status, {
      username: 'user',
      secret: 'secret',
    });

  const failedReads: Array<[string, () => { status?: number; json?: unknown }]> = [
    ['a timeout', () => { throw new DOMException('This operation was aborted', 'AbortError'); }],
    ['an HTTP error', () => ({ status: 500 })],
    ['an HTTP error with a list', () => ({ status: 401, json: { user_rules: [] } })],
    ['a missing list', () => ({ json: {} })],
    ['a list of the wrong type', () => ({ json: { user_rules: '||a.test^' } })],
  ];

  it.each(failedReads)('are not touched after %s', async (_name, reply) => {
    adguard.override = (path) => (path === '/control/filtering/status' ? reply() : undefined);
    for (const status of ['blocked', 'allowed', 'monitored'] as const) {
      await expect(push(status)).rejects.toThrow();
    }
    expect(adguard.calls.map((call) => call.path)).not.toContain('/control/filtering/set_rules');
    expect(adguard.adguardRules).toEqual(OWNER_RULES);
  });

  it('are kept when a rule is added and removed', async () => {
    await push('blocked');
    expect(adguard.adguardRules).toEqual([...OWNER_RULES, '||ads.test^']);
    await push('monitored');
    expect(adguard.adguardRules).toEqual(OWNER_RULES);
  });

  it.each([[[]], [null]])('may be empty (%j)', async (empty) => {
    adguard.adguardRules = [];
    adguard.override = (path) =>
      path === '/control/filtering/status' && adguard.writes.length === 0 ? { json: { user_rules: empty } } : undefined;
    await push('blocked');
    expect(adguard.adguardRules).toEqual(['||ads.test^']);
  });
});

type RuleState = 'blocked' | 'allowed' | 'disabled';
const servers: Array<{
  kind: string;
  fake: 'pihole' | 'adguard' | 'technitium';
  set: (server: FakeGateway, state: RuleState) => void;
  isBlocked: (server: FakeGateway) => boolean;
  isDelete: (path: string, method: string, body: any) => boolean;
  isRead: (path: string, method: string) => boolean;
}> = [
  {
    kind: 'pihole-v6',
    fake: 'pihole',
    set: (s, state) =>
      s.piholeRules.set(`${state === 'allowed' ? 'allow' : 'deny'}/ads.test`, {
        enabled: state !== 'disabled',
        comment: 'owner',
      }),
    isBlocked: (s) => s.piholeRules.has('deny/ads.test'),
    isDelete: (path, method) => method === 'DELETE' && path.includes('/domains/'),
    isRead: (path, method) => method === 'GET' && path.includes('/domains/'),
  },
  {
    kind: 'adguard-home',
    fake: 'adguard',
    set: (s, state) => s.adguardRules.push(state === 'allowed' ? '@@||ads.test^' : '||ads.test^'),
    isBlocked: (s) => s.adguardRules.includes('||ads.test^'),
    isDelete: (path, _method, body) => path.endsWith('set_rules') && !body.rules.includes('||ads.test^'),
    isRead: (path) => path.endsWith('/filtering/status'),
  },
  {
    kind: 'technitium-dns',
    fake: 'technitium',
    set: (s, state) => (state === 'allowed' ? s.technitiumAllowed : s.technitiumBlocked).add('ads.test'),
    isBlocked: (s) => s.technitiumBlocked.has('ads.test'),
    isDelete: (path) => path.endsWith('/blocked/delete'),
    isRead: (path) => path.endsWith('/list'),
  },
];

describe.each(servers)('temporary block on $kind', ({ kind, fake, set, isBlocked, isDelete, isRead }) => {
  let server: FakeGateway;
  beforeEach(() => {
    const network = new FakeNetwork();
    server = network.add(fake, 'http://dns.test');
    vi.stubGlobal('fetch', network.fetch);
  });
  afterEach(() => vi.unstubAllGlobals());

  const adapter = { id: 'dns', name: 'DNS', kind, liveEndpointUrl: 'http://dns.test' } as IntegrationAdapter;
  const credentials = { username: 'user', secret: 'secret' };
  const add = (beforeWrite = () => {}, domain = 'ads.test') =>
    addTemporaryDnsBlock(adapter, domain, credentials, beforeWrite);
  const remove = (result: GatewayEnforcementDetail, domain = 'ads.test') =>
    removeTemporaryDnsBlock(adapter, domain, result, credentials);

  it('is announced before the write, and removed afterwards', async () => {
    const beforeWrite = vi.fn(() => expect(server.writes).toEqual([]));
    const result = await add(beforeWrite);
    expect(result).toMatchObject({ status: 'applied', ruleCreated: true });
    expect(beforeWrite).toHaveBeenCalledOnce();
    expect(isBlocked(server)).toBe(true);

    expect((await remove(result)).status).toBe('rolled_back');
    expect(isBlocked(server)).toBe(false);
    // A rule that is already gone is confirmed without another write.
    const writes = server.writes.length;
    expect((await remove(result)).status).toBe('rolled_back');
    expect(server.writes).toHaveLength(writes);
  });

  it("keeps the owner's block", async () => {
    set(server, 'blocked');
    const result = await add();
    expect(result).toMatchObject({ status: 'applied', ruleCreated: false });
    await remove(result);
    expect(isBlocked(server)).toBe(true);
    expect(server.writes).toEqual([]);
  });

  it("never overrides the owner's allow rule", async () => {
    set(server, 'allowed');
    expect(await add()).toMatchObject({ status: 'failed', ruleCreated: false });
    expect(server.writes).toEqual([]);
  });

  it('changes nothing when the current rules cannot be read', async () => {
    server.override = (path, method) => (isRead(path, method) ? { status: 500 } : undefined);
    expect(await add()).toMatchObject({ status: 'failed', ruleCreated: false });
    expect(server.writes).toEqual([]);
  });

  it('counts a lost reply as possibly created', async () => {
    server.mode = 'timeout_after_apply';
    expect(await add()).toMatchObject({ status: 'failed', ruleCreated: true });
  });

  it('is not confirmed as removed after an error', async () => {
    const result = await add();
    const errors = [{ status: 500 }, { json: {} }, { json: { status: 'error', errorMessage: 'no access' } }];
    for (const reply of errors) {
      server.override = (path, method, body) => (isDelete(path, method, body) ? reply : undefined);
      expect((await remove(result)).status).toBe('failed');
      server.override = (path, method) => (isRead(path, method) ? reply : undefined);
      expect((await remove(result)).status).toBe('failed');
    }
    expect(isBlocked(server)).toBe(true);
  });

  it('is only read when the creator of the rule is unknown', async () => {
    const { ruleCreated: _unknown, ...older } = await add();
    const writes = server.writes.length;
    expect((await remove(older)).status).toBe('failed');
    expect(server.writes).toHaveLength(writes);
    expect(isBlocked(server)).toBe(true);
  });

  it('does not lose simultaneous changes', async () => {
    const [first, second] = await Promise.all([add(), add(undefined, 'two.test')]);
    await Promise.all([
      remove(first),
      remove(second, 'two.test'),
      pushDnsRuleLive(kind, 'DNS', 'http://dns.test/', 'manual.test', 'blocked', credentials),
    ]);
    expect(server.adguardRules).toEqual(fake === 'adguard' ? ['||manual.test^'] : []);
    expect([...server.piholeRules.keys()]).toEqual(fake === 'pihole' ? ['deny/manual.test'] : []);
    expect([...server.technitiumBlocked]).toEqual(fake === 'technitium' ? ['manual.test'] : []);
  });
});

it('leaves a disabled Pi-hole rule alone', async () => {
  const network = new FakeNetwork();
  const server = network.add('pihole', 'http://dns.test');
  server.piholeRules.set('deny/ads.test', { enabled: false, comment: 'owner' });
  vi.stubGlobal('fetch', network.fetch);
  const adapter = { id: 'dns', name: 'DNS', kind: 'pihole-v6', liveEndpointUrl: 'http://dns.test' } as IntegrationAdapter;
  const result = await addTemporaryDnsBlock(adapter, 'ads.test', { secret: 'secret' }, () => {});
  vi.unstubAllGlobals();
  expect(result).toMatchObject({ status: 'failed', ruleCreated: false });
  expect(server.writes).toEqual([]);
});

describe.each(servers)("the owner's choice on $kind", ({ kind, fake, set, isBlocked, isDelete, isRead }) => {
  let server: FakeGateway;
  beforeEach(() => {
    const network = new FakeNetwork();
    server = network.add(fake, 'http://dns.test');
    vi.stubGlobal('fetch', network.fetch);
  });
  afterEach(() => vi.unstubAllGlobals());

  const push = (status: 'blocked' | 'allowed' | 'monitored') =>
    pushDnsRuleLive(kind, 'DNS', 'http://dns.test', 'ads.test', status, { username: 'user', secret: 'secret' });
  const isAllowed = () =>
    server.piholeRules.has('allow/ads.test') ||
    server.adguardRules.includes('@@||ads.test^') ||
    server.technitiumAllowed.has('ads.test');

  it('replaces the opposite rule', async () => {
    for (const status of ['blocked', 'allowed', 'blocked', 'monitored', 'allowed', 'monitored'] as const) {
      await push(status);
      expect([isBlocked(server), isAllowed()]).toEqual([status === 'blocked', status === 'allowed']);
    }
  });

  it('is not reported as done when the server refuses it', async () => {
    const refusals = [{ status: 500 }, { json: { status: 'invalid-token' } }];
    for (const reply of refusals) {
      server.override = (path, method) => (isRead(path, method) ? undefined : reply);
      await expect(push('blocked')).rejects.toThrow();
    }
    server.override = undefined;
    set(server, 'blocked');
    for (const reply of refusals) {
      server.override = (path, method, body) => (isDelete(path, method, body) ? reply : undefined);
      await expect(push('monitored')).rejects.toThrow();
      expect(isBlocked(server)).toBe(true);
    }
  });
});

it.each([['blocked', 'deny'], ['allowed', 'allow']] as const)('enables a disabled Pi-hole rule (%s)', async (status, list) => {
  const network = new FakeNetwork();
  const server = network.add('pihole', 'http://dns.test');
  server.piholeRules.set(`${list}/ads.test`, { enabled: false, comment: 'owner' });
  vi.stubGlobal('fetch', network.fetch);
  await pushDnsRuleLive('pihole-v6', 'DNS', 'http://dns.test', 'ads.test', status, { secret: 'secret' });
  vi.unstubAllGlobals();
  expect(server.piholeRules.get(`${list}/ads.test`)?.enabled).toBe(true);
});

it.each(['blocked', 'monitored'] as const)('changes nothing on AdGuard if a custom allow rule prevents "%s"', async (status) => {
  const network = new FakeNetwork();
  const server = network.add('adguard', 'http://dns.test');
  const rules = ['||ads.test^', '@@||ads.test^', '@@||ads.test^$important'];
  server.adguardRules = [...rules];
  vi.stubGlobal('fetch', network.fetch);
  await expect(
    pushDnsRuleLive('adguard-home', 'DNS', 'http://dns.test', 'ads.test', status, { username: 'u', secret: 's' }),
  ).rejects.toThrow('@@||ads.test^$important');
  vi.unstubAllGlobals();
  expect(server.adguardRules).toEqual(rules);
  expect(server.writes).toEqual([]);
});
