import type { NotificationDestination } from '../src/types/openshield.ts';

function originOf(url: string): string | null {
  try {
    const { protocol, host } = new URL(url.trim());
    return protocol === 'http:' || protocol === 'https:' ? `${protocol}//${host}` : null;
  } catch {
    return null;
  }
}

/** The target without a webhook's path and query, which can hold a token (Slack, Discord). */
export function publicTarget(dest: Pick<NotificationDestination, 'type' | 'target'>): string {
  return dest.type === 'webhook' ? (originOf(dest.target) ?? '') : dest.target;
}

/** True when both URLs reach the same protocol, host and port. */
export function isSameDestination(a: string, b: string): boolean {
  const origin = originOf(a);
  return origin === null ? a.trim() === b.trim() : origin === originOf(b);
}

/** True when an alert credential would reach the same server. Telegram always uses its own service. */
export function isSameAlertDestination(a: NotificationDestination, b: NotificationDestination): boolean {
  if (a.type === 'telegram') return true;
  if (a.type === 'webhook') return isSameDestination(a.target, b.target);
  // The defaults match the ones used to send e-mail.
  const server = (d: NotificationDestination) => {
    const port = Number(d.smtpPort) || 587;
    return `${d.smtpHost?.trim().toLowerCase()}:${port}:${Boolean(d.smtpSecure ?? port === 465)}`;
  };
  return server(a) === server(b);
}

export interface Credential {
  username?: string;
  secret?: string;
}

/** Environment credentials by service type. Each one may only be sent to the URL set next to it. */
const ENV_CREDENTIALS: Record<string, { url: string; username?: string; secret: string }> = {
  'openwrt-rpcd': {
    url: 'OPENSHIELD_OPENWRT_URL',
    username: 'OPENSHIELD_OPENWRT_USERNAME',
    secret: 'OPENSHIELD_OPENWRT_PASSWORD',
  },
  'pihole-v6': { url: 'OPENSHIELD_PIHOLE_URL', secret: 'OPENSHIELD_PIHOLE_PASSWORD' },
  'adguard-home': {
    url: 'OPENSHIELD_ADGUARD_URL',
    username: 'OPENSHIELD_ADGUARD_USERNAME',
    secret: 'OPENSHIELD_ADGUARD_PASSWORD',
  },
  'opnsense-api': {
    url: 'OPENSHIELD_OPNSENSE_URL',
    username: 'OPENSHIELD_OPNSENSE_KEY',
    secret: 'OPENSHIELD_OPNSENSE_SECRET',
  },
  'crowdsec-lapi': { url: 'OPENSHIELD_CROWDSEC_URL', secret: 'OPENSHIELD_CROWDSEC_API_KEY' },
};

const env = (name?: string) => (name && process.env[name]?.trim()) || undefined;

/** The credential that may be sent to a service: the saved one, or the one set for its URL in the environment. */
export function resolveCredential(kind: string, endpointUrl: string, saved: Credential | null): Credential {
  const matches = (name: string) => {
    const url = env(name);
    return url !== undefined && isSameDestination(endpointUrl || url, url);
  };
  // The companion node is registered as an OpenWrt service, and shares the ingest token.
  const nodeToken = env('OPENSHIELD_INGEST_TOKEN');
  if (kind === 'openwrt-rpcd' && endpointUrl && nodeToken && matches('OPENSHIELD_NODE_URL')) {
    return { secret: nodeToken };
  }
  const names = ENV_CREDENTIALS[kind];
  const fallback = names && matches(names.url) ? names : undefined;
  return {
    username: saved?.username || env(fallback?.username),
    secret: saved?.secret || env(fallback?.secret),
  };
}
