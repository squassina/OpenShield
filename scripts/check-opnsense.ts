/**
 * Checks live firewall blocks, and that they drop real traffic, against a real OPNsense in a disposable QEMU VM.
 * Usage: npm run check:opnsense [-- <OPNsense version>]. See "Verificação com OPNsense real" in docs/MANUAL.md.
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import { connect } from 'node:net';
import path from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { gzipSync } from 'node:zlib';
import { findFreePort } from '../tests/helpers/testServer.ts';
import { applyFirewallRuleLive, rollbackFirewallRuleLive } from '../server/adapters/firewallAdapter.ts';
import type { ActionExecution, IntegrationAdapter } from '../src/types/openshield.ts';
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

  // Releases are grouped by major version: 26.1.6 is in 26.1.
  const base = `https://pkg.opnsense.org/releases/${VERSION.split('.').slice(0, 2).join('.')}`;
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
  /**
   * Opens a connection, proves that it works, and starts one more request on it. The server waits for the rest of that
   * request, so it does not close the connection. The result sends the rest, and tells if the server answered.
   */
  const openConnection = async () => {
    const request = 'HEAD / HTTP/1.1\r\nHost: router\r\n';
    const socket = connect(wanPort, '127.0.0.1').on('error', () => undefined).resume();
    const answers = (text: string) => {
      socket.write(text);
      return once(socket, 'data', { signal: AbortSignal.timeout(3000) }).then(() => true, () => false);
    };
    assert(await answers(`${request}\r\n`), 'a new connection must work without a block');
    socket.write(request);
    return async () => {
      assert(!socket.destroyed, 'the router closed the connection, so it cannot show what a block does');
      const answered = await answers('\r\n');
      socket.destroy();
      return answered;
    };
  };
  let finishOpenRequest: (() => Promise<boolean>) | undefined;
  const addresses = () => onRouter(`pfctl -t ${ALIAS} -T show`);
  const assertBlocked = async () => {
    assert.equal(await addresses(), IP);
    if (finishOpenRequest) {
      assert.equal(await finishOpenRequest(), false, 'a connection opened before the block must stop');
      finishOpenRequest = undefined;
    }
    assert.equal(await reaches(wanPort), false, 'traffic from the blocked address must be dropped');
  };
  const assertRemoved = async () => {
    assert.equal(await addresses(), '');
    assert.equal(await reaches(wanPort), true, 'traffic must pass without a block');
    assert.equal(await (await openConnection())(), true, 'an open connection must keep working without a block');
    finishOpenRequest = await openConnection();
  };
  await waitFor('OPNsense web server', 60, () => reaches(lanPort));
  await assertRemoved();

  await startOpenShield(
    { name: 'OPNsense VM', kind: 'opnsense-api', liveEndpointUrl: `http://127.0.0.1:${lanPort}/api/core/firmware/status` },
    IP, key, secret,
  );
  await api('POST', '/api/v1/integrations/gw/sync');

  const firewall = async <T>(route: string, body: unknown): Promise<T> => {
    const res = await fetch(`http://127.0.0.1:${lanPort}/api/firewall/filter/${route}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Basic ${btoa(`${key}:${secret}`)}` },
      body: JSON.stringify(body),
    });
    assert(res.ok, `${route}: HTTP ${res.status}`);
    return (await res.json()) as T;
  };
  const changeBlockRule = async (rule: Record<string, string>) => {
    const { rows } = await firewall<{ rows: Array<{ uuid: string; source_net: string }> }>('search_rule', { searchPhrase: ALIAS });
    const { uuid } = rows.find((row) => row.source_net === ALIAS)!;
    assert.deepEqual(await firewall(`set_rule/${uuid}`, { rule }), { result: 'saved' });
    await firewall('apply', {});
  };
  // OpenShield must refuse to report a block that does nothing.
  const assertRefused = async (why: string) => {
    const reply = await api<{ execution: ActionExecution }>('POST', '/api/v1/router-access/try/block', { ttlSeconds: 60 }).then(
      ({ execution }) => `${execution.status}: ${execution.verificationDetail}`,
      (err: Error) => err.message,
    );
    assert.match(reply, /não tem uma regra ativa/);
    assert.equal(await addresses(), '');
    log(`Block refused ${why}`);
  };
  /** The VM has no IPv6 client, so the router itself opens the IPv6 connections that a block must end. */
  const checkIpv6States = async () => {
    const [blocked, other] = ['fec0::99', 'fec0::98'];
    await onRouter('ifconfig vtnet1 inet6 fec0::15/64');
    await waitFor('IPv6 connections', 30, async () => {
      for (const ip of [blocked, other]) await onRouter(`echo x | nc -6 -u -w 1 ${ip} 9`);
      const states = await onRouter('pfctl -ss');
      return states.includes(blocked) && states.includes(other);
    });
    const gateway = {
      id: 'gw', name: 'OPNsense VM', kind: 'opnsense-api', domain: 'gateway', mode: 'live',
      liveEndpointUrl: `http://127.0.0.1:${lanPort}/api/core/firmware/status`,
    } as IntegrationAdapter;
    const credential = () => ({ username: key, secret });
    const block = { executionId: 'ipv6', targetIp: blocked, actionType: 'nftables_temp_drop' } as const;
    const gatewayResults = await applyFirewallRuleLive([gateway], block, credential);
    assert.equal(gatewayResults[0].status, 'applied', gatewayResults[0].detail);
    assert.equal(gatewayResults[0].warning, undefined);
    const states = await onRouter('pfctl -ss');
    assert(!states.includes(blocked), 'open IPv6 connections of the blocked address must end');
    assert(states.includes(other), 'IPv6 connections of other addresses must stay');
    const [removed] = await rollbackFirewallRuleLive([gateway], { ...block, gatewayResults }, credential);
    assert.equal(removed.status, 'rolled_back', removed.detail);
    log('Block ended only the open IPv6 connections of its address');
  };
  await assertRefused('while the rule is disabled');
  await changeBlockRule({ enabled: '1', quick: '0' });
  await assertRefused('while the rule is not quick');
  await changeBlockRule({ quick: '1' });
  await checkIpv6States();
  await assertRemoved();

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
