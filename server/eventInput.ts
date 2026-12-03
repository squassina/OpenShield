import crypto from 'node:crypto';
import type { OpenShieldEventV1 } from '../src/types/openshield.ts';

const EVENT_TYPES = [
  'gateway.discovery',
  'gateway.health',
  'ids.alert',
  'zeek.connection',
  'dns.query',
  'threat.ioc',
  'router.access_attempt',
] as const satisfies ReadonlyArray<OpenShieldEventV1['eventType']>;
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const satisfies ReadonlyArray<
  OpenShieldEventV1['severity']
>;
const MAX_ID_LENGTH = 200;
const MAX_SUMMARY_LENGTH = 2000;
const MAX_FUTURE_MS = 24 * 60 * 60 * 1000;

export type CheckedEvent = { event: OpenShieldEventV1 } | { eventId: string | null; error: string };

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const isText = (value: unknown, maxLength: number): value is string =>
  typeof value === 'string' && value.trim() !== '' && value.length <= maxLength;

/** The date in UTC, or `null` if it is invalid or too far in the future. */
function parseDate(value: unknown): string | null {
  const time = typeof value === 'string' ? Date.parse(value) : NaN;
  return time <= Date.now() + MAX_FUTURE_MS ? new Date(time).toISOString() : null;
}

/** Checks an event from an untrusted sender. The caller checks that the source is registered. */
export function checkEvent(input: unknown, dataSource: 'live' | 'mock'): CheckedEvent {
  if (!isObject(input)) return { eventId: null, error: 'O evento deve ser um objeto JSON.' };

  const eventId = input.eventId ?? `ev-${crypto.randomUUID()}`;
  if (!isText(eventId, MAX_ID_LENGTH)) {
    return { eventId: null, error: `eventId: use um texto de 1 a ${MAX_ID_LENGTH} caracteres.` };
  }
  const reject = (error: string) => ({ eventId: input.eventId ? eventId : null, error });

  if ((input.schemaVersion ?? 'openshield.event.v1') !== 'openshield.event.v1') {
    return reject('schemaVersion: versão não suportada. Use openshield.event.v1.');
  }
  if (!isText(input.sourceIntegrationId, MAX_ID_LENGTH)) {
    return reject('sourceIntegrationId: informe o ID de um serviço cadastrado.');
  }
  const eventType = EVENT_TYPES.find((type) => type === input.eventType);
  if (!eventType) return reject(`eventType: use um destes valores: ${EVENT_TYPES.join(', ')}.`);
  const severity = SEVERITIES.find((level) => level === input.severity);
  if (!severity) return reject(`severity: use um destes valores: ${SEVERITIES.join(', ')}.`);
  const summary = typeof input.summary === 'string' ? input.summary.trim() : '';
  if (!isText(summary, MAX_SUMMARY_LENGTH)) {
    return reject(`summary: use um texto de 1 a ${MAX_SUMMARY_LENGTH} caracteres.`);
  }
  const occurredAt = input.occurredAt == null ? new Date().toISOString() : parseDate(input.occurredAt);
  if (!occurredAt) return reject('occurredAt: use uma data válida, no máximo 24 horas no futuro.');
  const deviceId = input.deviceId || undefined;
  if (deviceId !== undefined && !isText(deviceId, MAX_ID_LENGTH)) {
    return reject(`deviceId: use um texto de até ${MAX_ID_LENGTH} caracteres.`);
  }
  const payload = input.payload ?? {};
  if (!isObject(payload)) return reject('payload: use um objeto JSON.');

  return {
    event: {
      eventId,
      schemaVersion: 'openshield.event.v1',
      sourceIntegrationId: input.sourceIntegrationId,
      eventType,
      severity,
      summary,
      occurredAt,
      deviceId,
      dataSource,
      payload,
    },
  };
}

/** Repairs an alert that OpenShield read from a service, because the service cannot correct it. */
export function repairEvent(event: OpenShieldEventV1): OpenShieldEventV1 {
  return {
    ...event,
    summary: event.summary.slice(0, MAX_SUMMARY_LENGTH),
    occurredAt: parseDate(event.occurredAt) ?? new Date().toISOString(),
    deviceId: event.deviceId?.slice(0, MAX_ID_LENGTH),
  };
}
