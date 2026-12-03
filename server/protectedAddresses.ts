import dns from 'node:dns/promises';
import fs from 'node:fs';
import { BlockList, isIP } from 'node:net';
import os from 'node:os';
import type { IntegrationAdapter } from '../src/types/openshield.ts';
import { canonicalIp } from './adapters/firewallAdapter.ts';
import { OpenShieldError } from './errors.ts';

const LOOKUP_TIMEOUT_MS = 3000;

const ALWAYS_PROTECTED = new BlockList();
ALWAYS_PROTECTED.addSubnet('127.0.0.0', 8, 'ipv4');
ALWAYS_PROTECTED.addSubnet('0.0.0.0', 8, 'ipv4');
ALWAYS_PROTECTED.addAddress('::1', 'ipv6');
ALWAYS_PROTECTED.addAddress('::', 'ipv6');

const PRIVATE = new BlockList();
PRIVATE.addSubnet('10.0.0.0', 8, 'ipv4');
PRIVATE.addSubnet('172.16.0.0', 12, 'ipv4');
PRIVATE.addSubnet('192.168.0.0', 16, 'ipv4');
PRIVATE.addSubnet('100.64.0.0', 10, 'ipv4');
PRIVATE.addSubnet('169.254.0.0', 16, 'ipv4');
PRIVATE.addSubnet('fc00::', 7, 'ipv6');
PRIVATE.addSubnet('fe80::', 10, 'ipv6');

const isIn = (list: BlockList, ip: string) => list.check(ip, isIP(ip) === 6 ? 'ipv6' : 'ipv4');

/** Reads OPENSHIELD_PROTECTED_IPS. Throws on an invalid entry, so a typo cannot remove protection. */
export function parseProtectedIps(raw = process.env.OPENSHIELD_PROTECTED_IPS ?? ''): Set<string> {
  const entries = raw.split(',').map((entry) => entry.trim()).filter(Boolean);
  return new Set(
    entries.map((entry) => {
      const ip = canonicalIp(entry);
      if (!isIP(ip) || ip.includes('%')) {
        throw new Error(`OPENSHIELD_PROTECTED_IPS contém um endereço IP inválido: "${entry}".`);
      }
      return ip;
    }),
  );
}

async function resolveGateway(gateway: IntegrationAdapter): Promise<string[]> {
  const host = new URL(gateway.liveEndpointUrl).hostname.replace(/^\[|\]$/g, '');
  if (isIP(host)) return [canonicalIp(host)];
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error('Tempo esgotado na consulta DNS.')), LOOKUP_TIMEOUT_MS);
  });
  try {
    const addresses = await Promise.race([dns.lookup(host, { all: true }), timeout]);
    return addresses.map(({ address }) => canonicalIp(address));
  } finally {
    clearTimeout(timer);
  }
}

/** Throws unless blocking `rawIp` is known not to cut OpenShield off from its gateways. */
export async function assertNotProtected(
  rawIp: string,
  selectedGateways: IntegrationAdapter[],
  liveGateways: IntegrationAdapter[],
): Promise<void> {
  const ip = canonicalIp(rawIp);
  const refuse = (reason: string): never => {
    throw new OpenShieldError('PROTECTED_ADDRESS', 409, `Bloqueio de ${ip} recusado: ${reason}`);
  };

  const configured = parseProtectedIps();
  if (isIn(ALWAYS_PROTECTED, ip)) refuse('endereço local reservado.');
  if (configured.has(ip)) refuse('endereço listado em OPENSHIELD_PROTECTED_IPS.');
  const own = Object.values(os.networkInterfaces()).flatMap((addresses) => addresses ?? []);
  if (own.some(({ address }) => canonicalIp(address) === ip)) refuse('endereço do próprio OpenShield.');

  // The router sees the address of the Docker host, which a container cannot discover.
  const inContainer = fs.existsSync('/.dockerenv') || fs.existsSync('/run/.containerenv');
  if (inContainer && configured.size === 0 && isIn(PRIVATE, ip)) {
    refuse('em um contêiner, defina OPENSHIELD_PROTECTED_IPS com o IP do host na LAN antes de bloquear endereços privados.');
  }

  await Promise.all(
    liveGateways.map(async (gateway) => {
      const addresses = await resolveGateway(gateway).catch(() => [] as string[]);
      if (addresses.includes(ip)) refuse(`endereço do gateway ${gateway.name}.`);
      if (addresses.length === 0 && selectedGateways.includes(gateway)) {
        refuse(`não foi possível determinar o endereço do gateway ${gateway.name}.`);
      }
    }),
  );
}
