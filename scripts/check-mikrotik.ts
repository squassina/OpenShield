/**
 * Checks live firewall blocks, and that they drop forwarded traffic, against a real MikroTik RouterOS (CHR) in a
 * disposable QEMU VM. Usage: npm run check:mikrotik [-- <RouterOS version>]. See "Verificação com MikroTik real" in
 * docs/MANUAL.md.
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import { connect, type Socket } from 'node:net';
import path from 'node:path';
import { findFreePort } from '../tests/helpers/testServer.ts';
import { applyFirewallRuleLive, rollbackFirewallRuleLive } from '../server/adapters/firewallAdapter.ts';
import type { IntegrationAdapter } from '../src/types/openshield.ts';
import { ROOT, api, checkBlocks, log, onConsole, runCheck, startOpenShield, startVm, waitFor } from './gatewayVm.ts';

const VERSION = process.argv[2] ?? '7.25.3';
// QEMU's address on the WAN side, so blocking it cuts the probe below but not the API on the LAN side.
const IP = '10.0.2.2';
const PASSWORD = 'vm-test-only';

/** Returns the path of the official image, downloaded and verified on first use. */
async function getImage(): Promise<string> {
  const name = `chr-${VERSION}.img`;
  const image = path.join(ROOT, 'node_modules/.cache/mikrotik', name);
  if (fs.existsSync(image)) return image;

  const url = `https://download.mikrotik.com/routeros/${VERSION}/${name}.zip`;
  const download = async (file: string) => {
    const res = await fetch(file, { signal: AbortSignal.timeout(300_000) });
    if (!res.ok) throw new Error(`HTTP ${res.status} for ${file}`);
    return Buffer.from(await res.arrayBuffer());
  };
  log(`Downloading RouterOS ${VERSION}`);
  const expected = (await download(`${url}.sha256`)).toString().split(' ')[0];
  const archive = await download(url);
  assert.equal(createHash('sha256').update(archive).digest('hex'), expected, 'RouterOS image checksum');

  fs.mkdirSync(path.dirname(image), { recursive: true });
  fs.writeFileSync(`${image}.zip`, archive);
  fs.writeFileSync(`${image}.part`, execFileSync('unzip', ['-p', `${image}.zip`, name], { maxBuffer: 2 ** 30 }));
  fs.rmSync(`${image}.zip`);
  fs.renameSync(`${image}.part`, image);
  return image;
}

/** Runs a RouterOS command on the router's own console, independent of OpenShield, and returns what it printed. */
async function onRouter(command: string): Promise<string> {
  // The echoed command does not match the marker, because its text is in two parts.
  const output = await onConsole(`${command}; :put ("DO"."NE")\r`, /[\r\n]DONE\r?\n/, 30);
  const lines = output.split(/[\r\n]+/);
  const end = lines.indexOf('DONE');
  return lines.slice(lines.findIndex((line) => line.includes(':put ("DO"')) + 1, end).join('\n').trim();
}

/** Types `input`, waits for the login prompt, and logs in. */
async function logIn(input = ''): Promise<void> {
  await onConsole(input, /Login: $/, 120);
  // The suffix turns off colors and terminal detection, and sets a width that never wraps a line.
  await onConsole('admin+ct511w4098h\r', /Password: $/, 30);
  // The first login asks about the license before the password.
  const question = await onConsole('\r', /license\? \[Y\/n\]|new password> $/, 60);
  if (question.includes('license?')) await onConsole('n', /new password> $/, 30);
  await onConsole('\x03', /\] > $/, 30);
}

async function prepareRouter(): Promise<void> {
  // The user comes from the manual, so this also checks the instructions given to users.
  const manual = fs.readFileSync(path.join(ROOT, 'docs/MANUAL.md'), 'utf8');
  const commands = manual.match(/```routeros\n([^]*?)```/)?.[1].trim().split('\n').map((line) => line.trim());
  assert(commands, 'docs/MANUAL.md must contain the RouterOS commands that create the user');
  for (const command of [
    '/ip address add address=192.168.1.1/24 interface=ether1',
    '/ip dhcp-client add interface=ether2',
    // Forwards the probe from the WAN to the echo server on the LAN, with FastTrack as in the default configuration.
    '/ip firewall nat add chain=dstnat in-interface=ether2 protocol=tcp dst-port=7 action=dst-nat to-addresses=192.168.1.100',
    '/ip firewall nat add chain=srcnat action=masquerade',
    '/ip firewall filter add chain=forward action=fasttrack-connection connection-state=established,related',
    '/ip firewall filter add chain=forward action=accept connection-state=established,related',
    // An earlier rule that accepts everything must not get past a block.
    '/ip firewall raw add chain=prerouting action=accept comment=owner',
    ...commands.map((command) => command.replace('<senha>', PASSWORD)),
  ]) {
    assert.equal(await onRouter(command), '', command);
  }
}

await runCheck(`RouterOS ${VERSION}`, async () => {
  const image = await getImage();
  const lanPort = await findFreePort();
  const wanPort = await findFreePort();
  log(`Starting RouterOS ${VERSION}`);
  // restrict=on keeps the VM off the network. The echo server on the LAN is `cat`.
  await startVm(image, [
    '-m', '256',
    '-netdev', `user,id=lan,net=192.168.1.0/24,host=192.168.1.2,restrict=on,hostfwd=tcp:127.0.0.1:${lanPort}-192.168.1.1:80,guestfwd=tcp:192.168.1.100:7-cmd:cat`,
    '-device', 'virtio-net-pci,netdev=lan,id=lan0',
    '-netdev', `user,id=wan,restrict=on,hostfwd=tcp:127.0.0.1:${wanPort}-10.0.2.15:7`,
    '-device', 'virtio-net-pci,netdev=wan,id=wan0',
  ]);
  await logIn();
  await prepareRouter();

  const echoes = async (socket: Socket) => {
    socket.write('x');
    return once(socket, 'data', { signal: AbortSignal.timeout(3000) }).then(() => true, () => false);
  };
  let open: Socket | undefined;
  const openConnection = async () => {
    open?.destroy();
    open = connect(wanPort, '127.0.0.1').on('error', () => undefined);
    return echoes(open);
  };
  const ruleCount = () => onRouter('/ip firewall raw print count-only where comment~"openshield_"');
  const assertStillThere = async () => assert.equal(await ruleCount(), '1');
  const assertBlocked = async () => {
    await assertStillThere();
    assert.equal(await echoes(open!), false, 'a connection opened before the block must stop');
    assert.equal(await openConnection(), false, 'traffic from the blocked address must be dropped');
  };
  const assertRemoved = async () => {
    assert.equal(await ruleCount(), '0');
    await waitFor('traffic without a block', 30, openConnection);
    for (let i = 0; i < 3; i += 1) assert.equal(await echoes(open!), true);
    assert.notEqual(await onRouter('/ip firewall connection print count-only where fasttrack'), '0', 'FastTrack in use');
  };
  const isUp = () =>
    fetch(`http://127.0.0.1:${lanPort}/`, { signal: AbortSignal.timeout(2000) }).then(() => true, () => false);
  await waitFor('RouterOS web server', 60, isUp);
  await assertRemoved();

  const gateway = {
    id: 'gw', name: 'MikroTik VM', kind: 'mikrotik-rest', domain: 'gateway', mode: 'live',
    liveEndpointUrl: `http://127.0.0.1:${lanPort}`,
  } as IntegrationAdapter;
  const credential = () => ({ username: 'openshield', secret: PASSWORD });
  const ipv6 = { executionId: 'ipv6', targetIp: '2001:db8::1', actionType: 'nftables_temp_drop' } as const;
  const gatewayResults = await applyFirewallRuleLive([gateway], ipv6, credential);
  assert.equal(gatewayResults[0].status, 'applied', gatewayResults[0].detail);
  assert.equal(await onRouter('/ipv6 firewall raw print count-only where comment="openshield_ipv6" action=drop'), '1');
  const [removed] = await rollbackFirewallRuleLive([gateway], { ...ipv6, gatewayResults }, credential);
  assert.equal(removed.status, 'rolled_back', removed.detail);
  assert.equal(await onRouter('/ipv6 firewall raw print count-only where comment~"openshield_"'), '0');
  log('IPv6 rule added and removed');

  await startOpenShield(
    { name: 'MikroTik VM', kind: 'mikrotik-rest', liveEndpointUrl: `http://127.0.0.1:${lanPort}` },
    IP, 'openshield', PASSWORD,
  );
  await api('POST', '/api/v1/integrations/gw/sync');
  await checkBlocks({
    assertBlocked,
    assertStillThere,
    assertRemoved,
    whileBlocked: async () => {
      log('Block applied. Deleting its rule, which a sync must restore');
      await onRouter('/ip firewall raw remove [find comment~"openshield_"]');
      await waitFor('traffic without the rule', 30, openConnection);
      await api('POST', '/api/v1/integrations/gw/sync');
      await assertBlocked();
      log('Rule restored. Rebooting the router');
      await onConsole('/system reboot\r', /\[y\/N\]/i, 30);
      await onConsole('y', /Login: $/, 60);
      // The router also shows the login prompt just before it goes down.
      await waitFor('router shutdown', 60, async () => !(await isUp()));
      await waitFor('RouterOS web server', 120, isUp);
      await logIn('\r');
      await assertBlocked();
      log('The block survived the reboot');
    },
  });
  open?.destroy();
});
