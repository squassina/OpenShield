/**
 * Checks live firewall blocks against a real OpenWrt in a disposable QEMU VM.
 * Usage: npm run check:openwrt [-- <OpenWrt version>]. See "Verificação com OpenWrt real" in docs/MANUAL.md.
 */
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import { connect, type Socket } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';
import { OpenShieldStore } from '../server/openshieldStore.ts';
import { SqlitePersistence } from '../server/persistence.ts';
import type { ActionExecution, WorkspaceState } from '../src/types/openshield.ts';
import { findFreePort, startTestServer, type TestServer } from '../tests/helpers/testServer.ts';

const VERSION = process.argv[2] ?? '25.12.6';
const ROOT = path.resolve(import.meta.dirname, '..');
const IP = '203.0.113.7';
const USER = 'openshield';
const PASSWORD = 'vm-test-only';
const MAX_REMOVAL_SECONDS = 60;

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openshield-openwrt-'));
let vm: ChildProcess | undefined;
let serial: Socket | undefined;
let server: TestServer | undefined;

const log = (message: string) => console.log(`${new Date().toISOString().slice(11, 19)} ${message}`);
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFor(what: string, seconds: number, ready: () => Promise<boolean>): Promise<number> {
  const start = Date.now();
  while (Date.now() - start < seconds * 1000) {
    if (vm && vm.exitCode !== null) throw new Error(`QEMU stopped with code ${vm.exitCode}.`);
    if (await ready().catch(() => false)) return Math.round((Date.now() - start) / 1000);
    await sleep(500);
  }
  throw new Error(`Timed out after ${seconds}s: ${what}`);
}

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

async function startVm(image: string, port: number): Promise<void> {
  const serialPath = path.join(dir, 'serial.sock');
  // -snapshot discards every write, and restrict=on keeps the VM off the network.
  vm = spawn(
    'qemu-system-x86_64',
    [
      '-accel', 'kvm', '-accel', 'tcg', '-m', '256', '-display', 'none', '-snapshot',
      '-drive', `file=${image},format=raw,if=virtio`,
      '-netdev', `user,id=lan,net=192.168.1.0/24,host=192.168.1.2,restrict=on,hostfwd=tcp:127.0.0.1:${port}-192.168.1.1:80`,
      '-device', 'virtio-net-pci,netdev=lan,id=lan0',
      '-netdev', 'user,id=wan,restrict=on',
      '-device', 'virtio-net-pci,netdev=wan,id=wan0',
      '-serial', `unix:${serialPath},server,nowait`,
      '-monitor', 'stdio',
    ],
    { stdio: ['pipe', 'ignore', 'inherit'] },
  );
  await once(vm, 'spawn').catch(() => {
    throw new Error('qemu-system-x86_64 was not found. Install QEMU first.');
  });
  await waitFor('QEMU console', 10, async () => fs.existsSync(serialPath));
  serial = connect(serialPath);
  serial.setEncoding('utf8');
  await once(serial, 'connect');
  await waitFor('OpenWrt web server', 180, async () =>
    (await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(2000) })).status > 0,
  );
  // The console starts its shell on the first Enter, and loses anything typed before the prompt.
  let output = '';
  const read = (chunk: string) => (output += chunk);
  serial.on('data', read);
  await waitFor('router console', 60, async () => {
    if (output.includes('root@')) return true;
    serial!.write('\n');
    return false;
  });
  serial.off('data', read);
}

/** Runs a command on the router's own console, independent of OpenShield. */
async function onRouter(command: string): Promise<string> {
  let output = '';
  const read = (chunk: string) => (output += chunk);
  serial!.on('data', read);
  try {
    // The quotes keep the echoed command from matching the markers.
    serial!.write(`\necho BE''GIN; ${command}; echo EN''D\n`);
    await waitFor(`router command: ${command}`, 30, async () => /BEGIN\r?\n[^]*END\r?\n/.test(output));
  } finally {
    serial!.off('data', read);
  }
  return output.match(/BEGIN\r?\n([^]*)END\r?\n/)![1].replaceAll('\r', '').trim();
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

async function startOpenShield(port: number): Promise<void> {
  const dbPath = path.join(dir, 'openshield.sqlite3');
  const persistence = new SqlitePersistence(dbPath);
  const state = new OpenShieldStore(persistence).getState();
  state.context.globalAutonomy = 'L3';
  state.integrations = [
    { id: 'gw', name: 'OpenWrt VM', kind: 'openwrt-rpcd', domain: 'gateway', mode: 'live', liveEndpointUrl: `http://127.0.0.1:${port}/ubus` },
  ] as WorkspaceState['integrations'];
  state.devices = [{ id: 'dev', hostname: 'dev', ip: IP }] as WorkspaceState['devices'];
  state.incidents = [
    { id: 'inc', deviceId: 'dev', deviceHostname: 'dev', status: 'open', eventIds: [], riskFactors: [], title: 'inc' },
  ] as unknown as WorkspaceState['incidents'];
  state.routerAccessAttempts = [
    { id: 'try', srcIp: IP, service: 'ssh', status: 'observed', linkedIncidentId: 'inc' },
  ] as WorkspaceState['routerAccessAttempts'];
  persistence.saveSnapshot(state);
  persistence.setServiceCredential('gw', USER, PASSWORD);
  server = await startTestServer({ OPENSHIELD_DB_PATH: dbPath });
}

async function api<T>(method: string, route: string, body?: unknown): Promise<T> {
  const res = await fetch(server!.url + route, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const json = await res.json();
  if (!res.ok) throw new Error(`${method} ${route}: HTTP ${res.status} ${json.error}`);
  return json as T;
}

const execution = async (id: string) =>
  (await api<WorkspaceState>('GET', '/api/v1/state')).executions.find((e) => e.id === id)!;

async function assertBlocked(block: ActionExecution, persistent: boolean): Promise<void> {
  assert.equal(block.status, 'verified');
  assert.equal(block.enforcementMode, 'live');
  const rules = await rulesOnRouter();
  assert.match(rules.nft, /drop/);
  assert.equal(rules.fw4 !== '', persistent, 'rule in the running firewall');
  assert.equal(rules.uci !== '', persistent, 'rule in the saved configuration');
}

async function checkBlocks(persistent: boolean): Promise<void> {
  log(`--- UCI persistence ${persistent ? 'on' : 'off'}`);
  await api('PATCH', '/api/v1/context', { persistentUciFirewall: persistent });
  type Reply = { execution: ActionExecution };

  const { execution: expiring } = await api<Reply>('POST', '/api/v1/router-access/try/block', { ttlSeconds: 60 });
  await assertBlocked(expiring, persistent);
  log('Block applied. Disconnecting the router until the block expires');
  vm!.stdin!.write('set_link lan0 off\n');
  await waitFor('a failed removal while disconnected', 120, async () => {
    const { status, gatewayResults } = await execution(expiring.id);
    return status === 'removal_pending' && gatewayResults?.[0].status === 'failed';
  });
  assert.notEqual((await rulesOnRouter()).nft, '', 'the rule stays on the disconnected router');
  vm!.stdin!.write('set_link lan0 on\n');
  const seconds = await waitFor('removal after reconnecting', MAX_REMOVAL_SECONDS, async () =>
    (await execution(expiring.id)).status === 'expired',
  );
  assert.deepEqual(await rulesOnRouter(), NO_RULES);
  log(`Expired block removed ${seconds}s after reconnecting`);

  const { execution: manual } = await api<Reply>('POST', '/api/v1/actions/propose', {
    incidentId: 'inc',
    policyId: 'pol-iot-quarantine',
    ttlSeconds: 600,
  });
  await assertBlocked(manual, persistent);
  await api('POST', `/api/v1/actions/${manual.id}/rollback`);
  assert.equal((await execution(manual.id)).status, 'rolled_back');
  assert.deepEqual(await rulesOnRouter(), NO_RULES);
  log('Manual rollback removed the block');
}

async function cleanUp(): Promise<void> {
  serial?.destroy();
  vm?.kill('SIGKILL');
  await server?.stop();
  fs.rmSync(dir, { recursive: true, force: true });
}
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => void cleanUp().finally(() => process.exit(1)));
}

try {
  const image = await getImage();
  const port = await findFreePort();
  log(`Starting OpenWrt ${VERSION}`);
  await startVm(image, port);
  await prepareRouter();
  await startOpenShield(port);
  await checkBlocks(false);
  await checkBlocks(true);
  log(`PASSED with OpenWrt ${VERSION}`);
} catch (err) {
  console.error('FAILED', err);
  process.exitCode = 1;
} finally {
  await cleanUp();
}
