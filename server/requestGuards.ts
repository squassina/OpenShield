import crypto from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/** False for a browser request that changes state and comes from another site. */
export function isAllowedOrigin(method: string, headers: IncomingHttpHeaders): boolean {
  const { origin, host } = headers;
  // Scripts and routers send no Origin. Browsers always send it on cross-site changes.
  if (SAFE_METHODS.has(method) || origin === undefined) return true;
  if (!URL.canParse(origin)) return false;

  const { protocol, host: originHost, origin: cleanOrigin } = new URL(origin);
  if (protocol !== 'http:' && protocol !== 'https:') return false;

  // Parsing Host with the same protocol drops a default port, as browsers do in Origin.
  const ownUrl = `${protocol}//${host}`;
  if (URL.canParse(ownUrl) && new URL(ownUrl).host === originHost) return true;

  // The .env.example placeholder is not a URL, so it counts as unset.
  const appUrl = process.env.APP_URL?.trim() ?? '';
  return URL.canParse(appUrl) && new URL(appUrl).origin === cleanOrigin;
}

export function isIngestTokenConfigured(): boolean {
  return Boolean(process.env.OPENSHIELD_INGEST_TOKEN?.trim());
}

export function hasValidIngestToken(headers: IncomingHttpHeaders): boolean {
  const configuredToken = process.env.OPENSHIELD_INGEST_TOKEN?.trim();
  if (!configuredToken) return false;
  const headerToken =
    (typeof headers['x-openshield-ingest-token'] === 'string'
      ? headers['x-openshield-ingest-token'].trim()
      : '') ||
    (headers.authorization?.startsWith('Bearer ') ? headers.authorization.slice(7).trim() : '');
  const a = Buffer.from(headerToken, 'utf8');
  const b = Buffer.from(configuredToken, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
