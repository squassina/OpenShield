import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const root = path.resolve(import.meta.dirname, '..');
const files = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard', 'server.ts', 'server', 'src'], {
  cwd: root,
  encoding: 'utf8',
})
  .split('\n')
  .filter((file) => /\.tsx?$/.test(file) && fs.existsSync(path.join(root, file)));

const RAW_FETCH = /(?<![\w.])(?:globalThis\.)?fetch\(/g;
const IP_AS_TEXT = /\b(\w+)\.includes\(\s*(?:\w+\.)*\w*(?:ip|Ip|IP)\s*\)/g;
const EMPTY_CATCH = /\bcatch\s*(?:\([^)]*\)\s*)?\{(?:\s|\/\/[^\n]*)*\}|\.catch\(\(\w*\) => (?:\{\s*\}|undefined|null)\)/g;
// A device request whose reply nobody reads. The lookbehind skips `const reply =\n  await ...`.
const IGNORED_REPLY =
  /(?<=[;{}]\s*(?:\/\/[^\n]*\n\s*)*)(?:await|void)\s+(?:boundedFetch(?:Json|Text)|fetchWithoutRedirect|callUbus|runOpenWrtCommand)\b/g;

/** Each match as `file:line`, except the ones that `allowed` accepts. */
function find(pattern: RegExp, source: string, file: string, allowed: (match: RegExpMatchArray) => boolean = () => false) {
  return [...source.matchAll(pattern)]
    .filter((match) => !allowed(match))
    .map((match) => `${file}:${source.slice(0, match.index).split('\n').length}`);
}
const scan = (pattern: RegExp, include: (file: string) => boolean, allowed?: (match: RegExpMatchArray) => boolean) =>
  files.filter(include).flatMap((file) => find(pattern, fs.readFileSync(path.join(root, file), 'utf8'), file, allowed));

// `addresses` is a list of whole addresses, so `includes` compares them exactly.
const isAddressList = (match: RegExpMatchArray) => match[1] === 'addresses';

// Existing empty catch blocks. Lower a number when you remove one. Never raise it.
const EMPTY_CATCH_BASELINE: Record<string, number> = {
  'server/adapters/dnsAdapters.ts': 6,
  'server/adapters/firewallAdapter.ts': 1,
  'server/adapters/openwrtAdapter.ts': 2,
  'server/hostMetrics.ts': 3,
  'server/persistence.ts': 2,
  'src/App.tsx': 1,
  'src/components/AuthSecurityCard.tsx': 1,
  'src/components/DevicesTopologySvg.tsx': 1,
  'src/components/DevicesTopologyView.tsx': 1,
  'src/components/IntegrationsView.tsx': 1,
  'src/components/OverviewGeoThreatMapCard.tsx': 1,
  'src/components/PoliciesAuditView.tsx': 1,
  'src/components/SettingsView.tsx': 1,
  'src/lib/theme.ts': 2,
};

// Existing requests with an ignored reply. Lower a number when you remove one. Never raise it.
const IGNORED_REPLY_BASELINE: Record<string, number> = {
  'server/adapters/dnsAdapters.ts': 1,
  'server/adapters/firewallAdapter.ts': 1,
};

const countByFile = (places: string[]) => {
  const found: Record<string, number> = {};
  for (const place of places) {
    const file = place.split(':')[0];
    found[file] = (found[file] ?? 0) + 1;
  }
  return found;
};

describe('source rules', () => {
  it('recognize the bad and the good form of each pattern', () => {
    expect(find(RAW_FETCH, 'await fetch(url, init)', 'x')).toHaveLength(1);
    expect(find(RAW_FETCH, 'await fetchWithoutRedirect(url, init); api.fetch(x)', 'x')).toEqual([]);

    for (const bad of ['inc.title.includes(srcIp)', 'r.includes(attempt.srcIp)', 'url.includes(normIp)', 'a.includes(ip)']) {
      expect(find(IP_AS_TEXT, bad, 'x', isAddressList), bad).toHaveLength(1);
    }
    for (const good of ['inc.srcIp === srcIp', 'addresses.includes(ip)', 'names.includes(zip.name)']) {
      expect(find(IP_AS_TEXT, good, 'x', isAddressList), good).toEqual([]);
    }

    for (const bad of ['catch {\n  // Ignore\n}', 'catch (err) {}', 'p.catch(() => {})', 'p.catch(() => undefined)', 'p.catch((err) => null)']) {
      expect(find(EMPTY_CATCH, bad, 'x'), bad).toHaveLength(1);
    }
    expect(find(EMPTY_CATCH, 'catch (err) {\n  // Why\n  throw err;\n}', 'x')).toEqual([]);

    for (const bad of ['a();\n  await boundedFetchJson(url);', '{\n  // Why\n  await callUbus(url, token);', '} void boundedFetchJson<T>(url);']) {
      expect(find(IGNORED_REPLY, bad, 'x'), bad).toHaveLength(1);
    }
    for (const good of ['a();\n  const res = await callUbus(url);', 'a();\n  const res =\n    await boundedFetchJson(url);', '{ return await callUbus(url); }']) {
      expect(find(IGNORED_REPLY, good, 'x'), good).toEqual([]);
    }
  });

  it('keep every backend request behind fetchWithoutRedirect', () => {
    const calls = scan(RAW_FETCH, (file) => file.startsWith('server'));
    expect(
      calls.map((call) => call.split(':')[0]),
      `Raw fetch follows redirects and can send credentials to another server. Use boundedFetchJson, boundedFetchText or fetchWithoutRedirect from server/adapters/httpClient.ts. Found: ${calls.join(', ')}`,
    ).toEqual(['server/adapters/httpClient.ts']);
  });

  it('never search for an IP address inside a text', () => {
    expect(
      scan(IP_AS_TEXT, () => true, isAddressList),
      '"203.0.113.12" includes "203.0.113.1", so this can select the wrong host. Compare whole addresses with ===, for example Incident.srcIp.',
    ).toEqual([]);
  });

  it('add no new catch block that hides an error', () => {
    expect(
      countByFile(scan(EMPTY_CATCH, () => true)),
      'An empty catch reports a failure as success. Rethrow the error, return a failed result, or record a warning that the user sees.',
    ).toEqual(EMPTY_CATCH_BASELINE);
  });

  it('read the reply of every request to a device', () => {
    const places = scan(IGNORED_REPLY, (file) => file.startsWith('server'));
    expect(
      countByFile(places),
      `These requests return HTTP errors and exit codes instead of throwing, so an ignored reply reports a failure as success. Check ok, status or code. Found: ${places.join(', ')}`,
    ).toEqual(IGNORED_REPLY_BASELINE);
  });
});
