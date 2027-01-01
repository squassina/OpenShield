/**
 * Checks live firewall blocks against a real OpenWrt in a disposable QEMU VM.
 * Usage: npm run check:openwrt [-- <OpenWrt version>]. See "Verificação com OpenWrt real" in docs/MANUAL.md.
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';
import { findFreePort } from '../tests/helpers/testServer.ts';
import { ROOT, api, checkBlocks, log, onConsole, onRouter, runCheck, startOpenShield, startVm, waitFor } from './gatewayVm.ts';

const VERSION = process.argv[2] ?? '25.12.6';
const IP = '203.0.113.7';
const USER = 'openshield';
const PASSWORD = 'vm-test-only';

async function download(url: string): Promise<Buffer> {
  const res = await fetch(url, { signal: AbortSignal.timeout(300_000) });
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
  return Buffer.from(await res.arrayBuffer());
}

/** Returns the path of the official image, downloaded and verified on first use. */
async function getImage(): Promise<string> {
  const name = `openwrt-${VERSION}-x86-64-generic-ext4-combined.img`;
  const image = path.join(ROOT, 'node_modules/.cache/openwrt', name);
  if (fs.existsSync(image)) return image;

  const base = `https://downloads.openwrt.org/releases/${VERSION}/targets/x86/64`;
  log(`Downloading OpenWrt ${VERSION}`);
  const sums = (await download(`${base}/sha256sums`)).toString();
  const expected = sums.split('\n').find((line) => line.endsWith(`*${name}.gz`))?.split(' ')[0];
  const archive = await download(`${base}/${name}.gz`);
  assert.equal(createHash('sha256').update(archive).digest('hex'), expected, 'OpenWrt image checksum');

  fs.mkdirSync(path.dirname(image), { recursive: true });
  fs.writeFileSync(`${image}.part`, gunzipSync(archive));
  fs.renameSync(`${image}.part`, image);
  return image;
}

async function startRouter(image: string, port: number): Promise<void> {
  // restrict=on keeps the VM off the network.
  await startVm(image, [
    '-m', '256',
    '-netdev', `user,id=lan,net=192.168.1.0/24,host=192.168.1.2,restrict=on,hostfwd=tcp:127.0.0.1:${port}-192.168.1.1:80`,
    '-device', 'virtio-net-pci,netdev=lan,id=lan0',
    '-netdev', 'user,id=wan,restrict=on',
    '-device', 'virtio-net-pci,netdev=wan,id=wan0',
  ]);
  await waitFor('OpenWrt web server', 180, async () =>
    (await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(2000) })).status > 0,
  );
  // The console starts its shell on the first Enter, and loses anything typed before the prompt.
  await onConsole('\n', /root@/, 60, true);
}

/** Every trace of a block: OpenShield's own table, the running firewall and the saved configuration. */
const rulesOnRouter = async () => ({
  nft: await onRouter(`nft list table inet openshield 2>/dev/null | grep ${IP}`),
  fw4: await onRouter('nft list table inet fw4 | grep openshield_'),
  uci: await onRouter('uci show firewall | grep openshield_'),
});
const NO_RULES = { nft: '', fw4: '', uci: '' };

async function prepareRouter(): Promise<void> {
  // The permissions come from the manual, so this also checks the instructions given to users.
  const manual = fs.readFileSync(path.join(ROOT, 'docs/MANUAL.md'), 'utf8');
  const acl = [...manual.matchAll(/```json\n([^]*?)```/g)].find((block) => block[1].includes('"openshield-fw"'));
  assert(acl, 'docs/MANUAL.md must contain the openshield-fw permissions');
  await onRouter('dmesg -n 1');
  await onRouter(`echo '${JSON.stringify(JSON.parse(acl[1]))}' > /usr/share/rpcd/acl.d/openshield-fw.json`);
  await onRouter('uci set rpcd.openshield=login');
  await onRouter(`uci set rpcd.openshield.username=${USER}`);
  await onRouter(`uci set rpcd.openshield.password="$(uhttpd -m ${PASSWORD})"`);
  await onRouter("uci add_list rpcd.openshield.write='openshield-fw'; uci commit rpcd; /etc/init.d/rpcd restart; sleep 2");
}

async function checkWith(persistent: boolean): Promise<void> {
  log(`--- UCI persistence ${persistent ? 'on' : 'off'}`);
  await api('PATCH', '/api/v1/context', { persistentUciFirewall: persistent });
  await checkBlocks({
    assertBlocked: async () => {
      const rules = await rulesOnRouter();
      assert.match(rules.nft, /drop/);
      assert.equal(rules.fw4 !== '', persistent, 'rule in the running firewall');
      assert.equal(rules.uci !== '', persistent, 'rule in the saved configuration');
    },
    assertStillThere: async () =>
      assert.notEqual((await rulesOnRouter()).nft, '', 'the rule stays on the disconnected router'),
    assertRemoved: async () => assert.deepEqual(await rulesOnRouter(), NO_RULES),
  });
}

await runCheck(`OpenWrt ${VERSION}`, async () => {
  const image = await getImage();
  const port = await findFreePort();
  log(`Starting OpenWrt ${VERSION}`);
  await startRouter(image, port);
  await prepareRouter();
  await startOpenShield(
    { name: 'OpenWrt VM', kind: 'openwrt-rpcd', liveEndpointUrl: `http://127.0.0.1:${port}/ubus` },
    IP, USER, PASSWORD,
  );
  await checkWith(false);
  await checkWith(true);
});
