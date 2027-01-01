/**
 * Checks live firewall blocks, and that they drop real traffic, against a real OPNsense in a disposable QEMU VM.
 * Usage: npm run check:opnsense [-- <OPNsense version>]. See "Verificação com OPNsense real" in docs/MANUAL.md.
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { Agent, get as httpGet } from 'node:http';
import path from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { gzipSync } from 'node:zlib';
import { findFreePort } from '../tests/helpers/testServer.ts';
import type { ActionExecution } from '../src/types/openshield.ts';
import { ROOT, api, checkBlocks, log, onConsole, onRouter, runCheck, startOpenShield, startVm, waitFor } from './gatewayVm.ts';

const VERSION = process.argv[2] ?? '26.7';
// QEMU's address on the WAN side, so blocking it cuts the probe below but not the API on the LAN side.
const IP = '10.0.2.2';
const ALIAS = 'openshield_blocked';
/** OPNsense privileges by ID. The manual must tell users to grant the same ones. */
const PRIVILEGES = {
  'page-diagnostics-tables': 'Diagnostics: PF Table IP addresses',
  'page-filter-api': 'Firewall: Rules [new]',
  'page-diagnostics-showstates': 'Diagnostics: Show States',
  'page-system-firmware-manualupdate': 'System: Firmware',
};

// Does what the manual tells users to do in the web interface, and opens the WAN web page for the traffic probe.
const SETUP = `<?php
require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
use OPNsense\\Core\\Config;
function store($model) {
  foreach ($model->performValidation() as $e) { echo 'INVALID ' . $e->getField() . ': ' . $e->getMessage() . "\\n"; }
  $model->serializeToConfig();
}
$config = Config::getInstance()->object();
$config->system->webgui->protocol = 'http';
unset($config->interfaces->wan->blockpriv, $config->interfaces->wan->blockbogons);

$users = new OPNsense\\Auth\\User();
$user = $users->user->Add();
$user->name = 'openshield';
$user->password = '*';
$user->priv = '${Object.keys(PRIVILEGES).join(',')}';
$key = $user->apikeys->add();
store($users);

$aliases = new OPNsense\\Firewall\\Alias();
$alias = $aliases->aliases->alias->Add();
$alias->name = '${ALIAS}';
$alias->type = 'host';
store($aliases);

$filter = new OPNsense\\Firewall\\Filter();
$block = $filter->rules->rule->Add();
$block->action = 'block';
$block->ipprotocol = 'inet46';
$block->source_net = '${ALIAS}';
$block->enabled = '0';
$probe = $filter->rules->rule->Add();
$probe->interface = 'wan';
$probe->protocol = 'TCP';
$probe->destination_net = 'wanip';
$probe->destination_port = '80';
store($filter);

Config::getInstance()->save();
echo 'KEY=' . $key['key'] . "\\nSECRET=" . $key['secret'] . "\\n";
`;

/** Returns the path of the official image, downloaded and verified on first use. */
async function getImage(): Promise<string> {
  const name = `OPNsense-${VERSION}-nano-amd64.img`;
  const image = path.join(ROOT, 'node_modules/.cache/opnsense', name);
  if (fs.existsSync(image)) return image;

  const base = 'https://pkg.opnsense.org/releases/mirror';
  const get = async (file: string) => {
    const res = await fetch(`${base}/${file}`);
    if (!res.ok || !res.body) throw new Error(`HTTP ${res.status} for ${base}/${file}`);
    return res;
  };
  log(`Downloading OPNsense ${VERSION} (about 500 MB, 3 GB unpacked)`);
  const sums = await (await get(`OPNsense-${VERSION}-checksums-amd64.sha256`)).text();
  const expected = sums.split('\n').find((line) => line.includes(`(${name}.bz2)`))?.split(' = ')[1];

  fs.mkdirSync(path.dirname(image), { recursive: true });
  const part = `${image}.part`;
  const hash = createHash('sha256');
  await pipeline(
    Readable.fromWeb((await get(`${name}.bz2`)).body as import('node:stream/web').ReadableStream),
    async function* (chunks) {
      for await (const chunk of chunks) {
        hash.update(chunk);
        yield chunk;
      }
    },
    fs.createWriteStream(`${part}.bz2`),
  );
  assert.equal(hash.digest('hex'), expected, 'OPNsense image checksum');
  log('Unpacking');
  execFileSync('bunzip2', ['-f', `${part}.bz2`]);
  fs.renameSync(part, image);
  return image;
}

async function logIn(): Promise<void> {
  await onConsole('', /login: $/, 300);
  await onConsole('root\n', /Password:/, 30);
  await onConsole('opnsense\n', /Enter an option:/, 30);
  await onConsole('8\n', /root@\S+ # /, 30);
  await onConsole('exec /bin/sh\n', /\n# $/, 30);
  await onConsole('stty -echo\n', /# $/, 30);
}

async function prepareRouter(): Promise<{ key: string; secret: string }> {
  const manual = fs.readFileSync(path.join(ROOT, 'docs/MANUAL.md'), 'utf8');
  for (const text of [ALIAS, ...Object.values(PRIVILEGES)]) {
    assert(manual.includes(`\`${text}\``), `docs/MANUAL.md must mention \`${text}\``);
  }
  // Short lines, because the console loses characters of long ones.
  for (const chunk of gzipSync(SETUP).toString('base64').match(/.{1,100}/g)!) {
    await onRouter(`echo ${chunk} >> /tmp/setup.b64`);
  }
  const output = await onRouter('b64decode -r /tmp/setup.b64 | gunzip > /tmp/setup.php; php /tmp/setup.php');
  const [, key, secret] = output.match(/^KEY=(\S+)\nSECRET=(\S+)$/) ?? [];
  // The output is not shown, because it can hold the key.
  assert(key && secret, `OPNsense setup failed: ${output.match(/INVALID.*/g)?.join('; ') ?? 'no API key'}`);
  await onRouter(
    'configctl template reload OPNsense/Filter; configctl filter refresh_aliases; configctl filter reload; configctl webgui restart',
    60,
  );
  return { key, secret };
}

await runCheck(`OPNsense ${VERSION}`, async () => {
  const image = await getImage();
  const lanPort = await findFreePort();
  const wanPort = await findFreePort();
  log(`Starting OPNsense ${VERSION}`);
  // restrict=on keeps the VM off the network.
  await startVm(image, [
    '-cpu', 'max', '-smp', '2', '-m', '2048',
    '-netdev', `user,id=lan,net=192.168.1.0/24,host=192.168.1.2,restrict=on,hostfwd=tcp:127.0.0.1:${lanPort}-192.168.1.1:80`,
    '-device', 'virtio-net-pci,netdev=lan,id=lan0',
    '-netdev', `user,id=wan,restrict=on,hostfwd=tcp:127.0.0.1:${wanPort}-10.0.2.15:80`,
    '-device', 'virtio-net-pci,netdev=wan,id=wan0',
  ]);
  await logIn();
  const { key, secret } = await prepareRouter();

  /** A new connection from IP through the firewall. `Connection: close` keeps fetch from reusing an older one. */
  const reaches = (port: number) =>
    fetch(`http://127.0.0.1:${port}/`, { headers: { Connection: 'close' }, signal: AbortSignal.timeout(3000) }).then(
      async (res) => (await res.text()) !== '',
      () => false,
    );
  /** Like `reaches`, but always on the same connection, so it also uses the one opened before a block. */
  const agent = new Agent({ keepAlive: true, maxSockets: 1 });
  const openConnectionWorks = () =>
    new Promise<boolean>((resolve) => {
      const request = httpGet({ port: wanPort, host: '127.0.0.1', agent, timeout: 3000 }, (res) => {
        res.resume().on('end', () => resolve(true));
      });
      request.on('timeout', () => request.destroy());
      request.on('error', () => resolve(false));
    });
  const addresses = () => onRouter(`pfctl -t ${ALIAS} -T show`);
  const assertBlocked = async () => {
    assert.equal(await addresses(), IP);
    assert.equal(await openConnectionWorks(), false, 'a connection opened before the block must end');
    assert.equal(await reaches(wanPort), false, 'traffic from the blocked address must be dropped');
  };
  const assertRemoved = async () => {
    assert.equal(await addresses(), '');
    assert.equal(await reaches(wanPort), true, 'traffic must pass without a block');
    assert.equal(await openConnectionWorks(), true);
  };
  await waitFor('OPNsense web server', 60, () => reaches(lanPort));
  await assertRemoved();

  await startOpenShield(
    { name: 'OPNsense VM', kind: 'opnsense-api', liveEndpointUrl: `http://127.0.0.1:${lanPort}/api/core/firmware/status` },
    IP, key, secret,
  );
  await api('POST', '/api/v1/integrations/gw/sync');

  // The block rule starts disabled. OpenShield must refuse to report a block that does nothing.
  const refused = await api<{ execution: ActionExecution }>('POST', '/api/v1/router-access/try/block', { ttlSeconds: 60 }).then(
    ({ execution }) => execution.status,
    (err: Error) => err.message,
  );
  assert.notEqual(refused, 'verified');
  assert.equal(await addresses(), '');
  log(`Block refused without a rule: ${refused}`);
  await onRouter(`sed -i '' 's#<enabled>0</enabled>#<enabled>1</enabled>#' /conf/config.xml; configctl filter reload`, 60);

  await checkBlocks({
    assertBlocked,
    assertStillThere: assertBlocked,
    assertRemoved,
    whileBlocked: async () => {
      log('Block applied. Rebooting the router');
      await onConsole('reboot\n', /Rebooting/i, 60);
      await logIn();
      await waitFor('OPNsense web server', 60, () => reaches(lanPort));
      await assertBlocked();
      log('The block survived the reboot');
    },
  });
});
