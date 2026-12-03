import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { pushDnsRuleLive } from '../server/adapters/dnsAdapters.ts';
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
    adguard.override = (path) =>
      path === '/control/filtering/status' ? { json: { user_rules: empty } } : undefined;
    await push('blocked');
    expect(adguard.adguardRules).toEqual(['||ads.test^']);
  });
});
