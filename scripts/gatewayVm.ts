/** Shared by the `check-*.ts` scripts: a disposable QEMU router, its console, and an OpenShield connected to it. */
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import { connect, type Socket } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { OpenShieldStore } from '../server/openshieldStore.ts';
import { SqlitePersistence } from '../server/persistence.ts';
import type { ActionExecution, IntegrationAdapter, WorkspaceState } from '../src/types/openshield.ts';
import { startTestServer, type TestServer } from '../tests/helpers/testServer.ts';

export const ROOT = path.resolve(import.meta.dirname, '..');
const MAX_REMOVAL_SECONDS = 60;

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openshield-vm-'));
let vm: ChildProcess | undefined;
let serial: Socket | undefined;
let server: TestServer | undefined;

export const log = (message: string) => console.log(`${new Date().toISOString().slice(11, 19)} ${message}`);
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

export async function waitFor(what: string, seconds: number, ready: () => Promise<boolean>): Promise<number> {
  const start = Date.now();
  while (Date.now() - start < seconds * 1000) {
    if (vm && vm.exitCode !== null) throw new Error(`QEMU stopped with code ${vm.exitCode}.`);
    if (await ready().catch(() => false)) return Math.round((Date.now() - start) / 1000);
    await sleep(500);
  }
  throw new Error(`Timed out after ${seconds}s: ${what}`);
}

/** Starts QEMU with these machine and network options, and connects to the serial console. */
export async function startVm(image: string, options: string[]): Promise<void> {
  const serialPath = path.join(dir, 'serial.sock');
  // -snapshot discards every write.
  vm = spawn(
    'qemu-system-x86_64',
    [
      '-accel', 'kvm', '-accel', 'tcg', '-display', 'none', '-snapshot',
      '-drive', `file=${image},format=raw,if=virtio`,
      ...options,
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
}

/** Types `input` on the console and waits for `expected`. With `repeat`, types it again until then. */
export async function onConsole(input: string, expected: RegExp, seconds: number, repeat = false): Promise<string> {
  let output = '';
  const read = (chunk: string) => (output += chunk);
  serial!.on('data', read);
  try {
    if (!repeat) serial!.write(input);
    await waitFor(`router console: ${expected}`, seconds, async () => {
      if (expected.test(output)) return true;
      if (repeat) serial!.write(input);
      return false;
    });
  } finally {
    serial!.off('data', read);
  }
  return output;
}

/** Runs a command on the router's own console, independent of OpenShield. */
export async function onRouter(command: string, seconds = 30): Promise<string> {
  // The quotes keep the echoed command from matching the markers.
  const output = await onConsole(`\necho BE''GIN; ${command}; echo EN''D\n`, /BEGIN\r?\n[^]*END\r?\n/, seconds);
  return output.match(/BEGIN\r?\n([^]*)END\r?\n/)![1].replaceAll('\r', '').trim();
}

/** Starts OpenShield with one live gateway, and one incident about `ip`. */
export async function startOpenShield(
  gateway: Pick<IntegrationAdapter, 'name' | 'kind' | 'liveEndpointUrl'>,
  ip: string,
  username: string,
  secret: string,
): Promise<void> {
  const dbPath = path.join(dir, 'openshield.sqlite3');
  const persistence = new SqlitePersistence(dbPath);
  const state = new OpenShieldStore(persistence).getState();
  state.context.globalAutonomy = 'L3';
  state.integrations = [{ id: 'gw', domain: 'gateway', mode: 'live', ...gateway }] as WorkspaceState['integrations'];
  state.devices = [{ id: 'dev', hostname: 'dev', ip }] as WorkspaceState['devices'];
  state.incidents = [
    { id: 'inc', deviceId: 'dev', deviceHostname: 'dev', status: 'open', eventIds: [], riskFactors: [], title: 'inc' },
  ] as unknown as WorkspaceState['incidents'];
  state.routerAccessAttempts = [
    { id: 'try', srcIp: ip, service: 'ssh', status: 'observed', linkedIncidentId: 'inc' },
  ] as WorkspaceState['routerAccessAttempts'];
  persistence.saveSnapshot(state);
  persistence.setServiceCredential('gw', username, secret);
  server = await startTestServer({ OPENSHIELD_DB_PATH: dbPath });
}

export async function api<T>(method: string, route: string, body?: unknown): Promise<T> {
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

/**
 * Lets one block expire while the router is disconnected, then removes another by hand.
 * The callbacks look at the router itself. `whileBlocked` runs during the second block.
 */
export async function checkBlocks(router: {
  assertBlocked: () => Promise<void>;
  assertRemoved: () => Promise<void>;
  assertStillThere: () => Promise<void>;
  whileBlocked?: () => Promise<void>;
}): Promise<void> {
  type Reply = { execution: ActionExecution };
  const assertApplied = async (block: ActionExecution) => {
    assert.equal(block.status, 'verified');
    assert.equal(block.enforcementMode, 'live');
    assert.doesNotMatch(block.verificationDetail, /Atenção/);
    await router.assertBlocked();
  };

  // If this passes without a block, it proves nothing later.
  await assert.rejects(router.assertBlocked, assert.AssertionError, 'assertBlocked must fail while there is no block');

  const { execution: expiring } = await api<Reply>('POST', '/api/v1/router-access/try/block', { ttlSeconds: 60 });
  await assertApplied(expiring);
  log('Block applied. Disconnecting the router until the block expires');
  vm!.stdin!.write('set_link lan0 off\n');
  await waitFor('a failed removal while disconnected', 120, async () => {
    const { status, gatewayResults } = await execution(expiring.id);
    return status === 'removal_pending' && gatewayResults?.[0].status === 'failed';
  });
  await router.assertStillThere();
  vm!.stdin!.write('set_link lan0 on\n');
  const seconds = await waitFor('removal after reconnecting', MAX_REMOVAL_SECONDS, async () =>
    (await execution(expiring.id)).status === 'expired',
  );
  await router.assertRemoved();
  log(`Expired block removed ${seconds}s after reconnecting`);

  const { execution: manual } = await api<Reply>('POST', '/api/v1/actions/propose', {
    incidentId: 'inc',
    policyId: 'pol-iot-quarantine',
    ttlSeconds: 600,
  });
  await assertApplied(manual);
  await router.whileBlocked?.();
  await api('POST', `/api/v1/actions/${manual.id}/rollback`);
  assert.equal((await execution(manual.id)).status, 'rolled_back');
  await router.assertRemoved();
  log('Manual rollback removed the block');
}

export async function cleanUp(): Promise<void> {
  serial?.destroy();
  vm?.kill('SIGKILL');
  await server?.stop();
  fs.rmSync(dir, { recursive: true, force: true });
}

/** Runs the check, reports PASSED or FAILED, and always removes the VM and the temporary data. */
export async function runCheck(name: string, check: () => Promise<void>): Promise<void> {
  for (const signal of ['SIGINT', 'SIGTERM'] as const) {
    process.once(signal, () => void cleanUp().finally(() => process.exit(1)));
  }
  try {
    await check();
    log(`PASSED with ${name}`);
  } catch (err) {
    console.error('FAILED', err);
    process.exitCode = 1;
  } finally {
    await cleanUp();
  }
}
