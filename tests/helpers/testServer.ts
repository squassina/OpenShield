import { spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';

const SERVER_ENTRY = path.resolve(import.meta.dirname, '../../server.ts');

export interface TestServer {
  url: string;
  stop: () => Promise<void>;
  /** Asks the server to stop, as Docker does, and returns its exit code (null if the signal killed it). */
  terminate: () => Promise<number | null>;
}

export async function findFreePort(): Promise<number> {
  const probe = createServer().listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const { port } = probe.address() as AddressInfo;
  probe.close();
  await once(probe, 'close');
  return port;
}

/** Runs the real server.ts in its own process, with only the given settings. */
export async function startTestServer(env: Record<string, string> = {}): Promise<TestServer> {
  const port = await findFreePort();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openshield-http-'));
  let output = '';
  const child = spawn(process.execPath, [SERVER_ENTRY], {
    // Running outside the repository keeps dotenv from loading the developer's .env.
    cwd: dir,
    env: {
      PATH: process.env.PATH,
      NODE_ENV: 'production',
      PORT: String(port),
      OPENSHIELD_DB_PATH: path.join(dir, 'openshield.sqlite3'),
      ...env,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (chunk) => (output += chunk));
  child.stderr.on('data', (chunk) => (output += chunk));
  const exited = once(child, 'exit');

  const stop = async () => {
    child.kill('SIGKILL');
    await exited;
    fs.rmSync(dir, { recursive: true, force: true });
  };

  const terminate = async () => {
    child.kill('SIGTERM');
    await exited;
    return child.exitCode;
  };

  const url = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline && child.exitCode === null) {
    const ready = await fetch(`${url}/api/health`).then((res) => res.ok, () => false);
    if (ready) return { url, stop, terminate };
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  await stop();
  throw new Error(`Test server did not start:\n${output}`);
}
