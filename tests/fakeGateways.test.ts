import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { pushDnsRuleLive } from '../server/adapters/dnsAdapters.ts';
import { applyFirewallRuleLive, rollbackFirewallRuleLive } from '../server/adapters/firewallAdapter.ts';
import type { IntegrationAdapter } from '../src/types/openshield.ts';
import { FakeNetwork } from './helpers/fakeGateways.ts';

// Proves that the fakes speak the same protocol as the real adapters.
let network: FakeNetwork;
beforeEach(() => {
  network = new FakeNetwork();
  vi.stubGlobal('fetch', network.fetch);
});
afterEach(() => vi.unstubAllGlobals());

const credentials = { username: 'user', secret: 'secret' };
const gatewayAdapter = (kind: string, liveEndpointUrl: string) =>
  ({ id: kind, name: kind, kind, domain: 'gateway', mode: 'live', liveEndpointUrl }) as IntegrationAdapter;

it('applies and removes a block on OpenWrt and OPNsense', async () => {
  const openwrt = network.add('openwrt', 'http://openwrt.test');
  const opnsense = network.add('opnsense', 'http://opnsense.test');
  const gateways = [
    gatewayAdapter('openwrt-rpcd', 'http://openwrt.test/ubus'),
    gatewayAdapter('opnsense-api', 'http://opnsense.test/api'),
  ];
  const block = { executionId: 'act-1', targetIp: '203.0.113.7', persistentUci: true };

  const applied = await applyFirewallRuleLive(
    gateways,
    { ...block, actionType: 'nftables_temp_drop' },
    () => credentials,
  );
  expect(applied.map((result) => result.status)).toEqual(['applied', 'applied']);
  expect(openwrt.nftRules?.map((rule) => rule.chain)).toEqual(['input', 'forward']);
  expect(openwrt.uciSections.size).toBe(1);
  expect([...opnsense.alias]).toEqual(['203.0.113.7']);

  await rollbackFirewallRuleLive(
    gateways,
    { ...block, gatewayResults: applied },
    () => credentials,
  );
  expect(openwrt.nftRules).toEqual([]);
  expect(openwrt.uciSections.size).toBe(0);
  expect(opnsense.alias.size).toBe(0);
});

it.each([
  ['pihole', 'pihole-v6', (gw: any) => gw.piholeRules.has('deny/ads.test')],
  ['adguard', 'adguard-home', (gw: any) => gw.adguardRules.includes('||ads.test^')],
  ['technitium', 'technitium-dns', (gw: any) => gw.technitiumBlocked.has('ads.test')],
] as const)('adds and removes a domain on %s', async (fake, kind, isBlocked) => {
  const server = network.add(fake, 'http://dns.test');
  const push = (status: 'blocked' | 'monitored') =>
    pushDnsRuleLive(kind, 'DNS', 'http://dns.test', 'ads.test', status, credentials);

  await push('blocked');
  expect(isBlocked(server)).toBe(true);
  await push('monitored');
  expect(isBlocked(server)).toBe(false);
});

it('simulates offline, lost replies and unknown hosts', async () => {
  const server = network.add('adguard', 'http://dns.test');
  const push = (url: string) => pushDnsRuleLive('adguard-home', 'DNS', url, 'ads.test', 'blocked', credentials);

  server.mode = 'timeout_after_apply';
  await expect(push('http://dns.test')).rejects.toThrow(/Timeout/);
  expect(server.adguardRules).toEqual(['||ads.test^']);

  server.mode = 'offline';
  await expect(push('http://dns.test')).rejects.toThrow();
  await expect(push('http://other.test')).rejects.toThrow();
});

// Without this, a request that forgets its credential passes every test and fails on the real device.
it.each([
  ['openwrt', '/ubus', { params: ['no-session', 'file', 'exec', { command: 'nft', params: ['add', 'table', 'inet', 'openshield'] }] }],
  ['opnsense', '/api/firewall/filter/search_rule', {}],
  ['mikrotik', '/rest/system/resource', undefined],
  ['pihole', '/api/stats/summary', undefined],
  ['adguard', '/control/status', undefined],
  ['technitium', '/api/blocked/list', undefined],
] as const)('refuses a request without a credential on %s', async (fake, path, body) => {
  network.add(fake, 'http://gw.test');
  const res = await network.fetch(`http://gw.test${path}`, { method: body ? 'POST' : 'GET', body: body && JSON.stringify(body) });
  const json = (await res.json()) as { result?: [number]; status?: string };
  // ubus and Technitium refuse with HTTP 200.
  const refused = [401, 403].includes(res.status) || json.result?.[0] === 6 || json.status === 'invalid-token';
  expect(refused, `The fake ${fake} accepts requests that the real one refuses. Check the credential in fakeGateways.ts.`).toBe(true);
});
