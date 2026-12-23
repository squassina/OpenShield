import crypto from 'node:crypto';
import { isIP } from 'node:net';
import type {
  AiSensitivityConfig,
  Incident,
  NetworkDevice,
  OpenShieldEventV1,
} from '../src/types/openshield.ts';
import { canonicalIp } from './adapters/firewallAdapter.ts';
import { buildSanitizedContext } from './geminiSanitizer.ts';

export function correlateEventIntoIncidents(
  event: OpenShieldEventV1,
  incidents: Incident[],
  devices: NetworkDevice[],
  sourceSiteId: string,
  aiSensitivity?: AiSensitivityConfig,
): { updatedIncident: Incident | null; created: boolean } {
  const allowLowSeverity =
    event.eventType === 'threat.ioc' ||
    event.eventType === 'router.access_attempt' ||
    Boolean(aiSensitivity?.flagLowSeverityEvents);

  if (event.severity === 'info' || (event.severity === 'low' && !allowLowSeverity)) {
    return { updatedIncident: null, created: false };
  }

  const baseScore =
    event.severity === 'critical'
      ? 90
      : event.severity === 'high'
        ? 78
        : event.severity === 'medium'
          ? 52
          : 35;

  const minRiskThreshold = aiSensitivity?.minRiskScoreAlert ?? 50;
  if (baseScore < minRiskThreshold && !(event.severity === 'low' && allowLowSeverity)) {
    return { updatedIncident: null, created: false };
  }

  // A source can be an address or a CrowdSec range. Other values, such as a domain or a hash, are ignored.
  const addressOf = (value: unknown) => {
    const address = typeof value === 'string' ? canonicalIp(value).replace(/^(\d+(?:\.\d+){3}):\d+$/, '$1') : '';
    return isIP(address.split('/')[0]) ? address : '';
  };
  const { payload } = event;
  const sourceIp = addressOf(payload.srcIp);
  const clientIp = addressOf(payload.clientIp);
  const iocIp =
    event.eventType === 'threat.ioc' ? addressOf(payload.externalIndicator) || addressOf(payload.indicator) : '';

  const localIp = sourceIp || clientIp || iocIp;
  const matchedDevice =
    devices.find((d) => d.id === event.deviceId) ??
    // Sites can use the same private addresses.
    (localIp ? devices.find((d) => d.siteId === sourceSiteId && canonicalIp(d.ip) === localIp) : undefined);
  // An unknown client that contacted a threat is not the threat.
  const rawSrcIp = matchedDevice ? localIp : sourceIp || iocIp || clientIp;

  const isRouterAccess = event.eventType === 'router.access_attempt';
  // A known device is identified by its ID. Any other source is identified by its exact address.
  const srcIp =
    rawSrcIp && (!matchedDevice || (isRouterAccess && canonicalIp(matchedDevice.ip) !== rawSrcIp))
      ? rawSrcIp
      : undefined;
  const deviceId = matchedDevice?.id ?? (srcIp ? `src-${srcIp}` : (event.deviceId ?? 'dev-lan-unknown'));
  const deviceHostname = matchedDevice?.hostname ?? srcIp ?? 'dispositivo-lan';
  // A block goes to the gateways of this site. An external source is blocked where it was seen.
  const siteId = srcIp ? sourceSiteId : (matchedDevice?.siteId ?? sourceSiteId);

  const lastSourceIp = matchedDevice && !srcIp ? sourceIp || clientIp || undefined : undefined;
  const isDeviceAddress = [matchedDevice?.ip, ...(matchedDevice?.addresses ?? []).map((a) => a.ip)].some(
    (ip) => ip && canonicalIp(ip) === lastSourceIp,
  );

  const existing = incidents.find(
    (inc) =>
      (inc.status === 'open' || inc.status === 'investigating') &&
      inc.siteId === siteId &&
      (srcIp
        ? inc.srcIp === srcIp || inc.deviceId === `src-${srcIp}`
        : (inc.deviceId === deviceId && !inc.srcIp) ||
          // Opened before the device was discovered.
          (matchedDevice !== undefined && inc.srcIp === canonicalIp(matchedDevice.ip))),
  );

  if (existing) {
    if (!existing.eventIds.includes(event.eventId)) {
      existing.eventIds.push(event.eventId);
      if (isDeviceAddress) existing.lastSourceIp = lastSourceIp;
      existing.timeline.push({
        timestamp: event.occurredAt,
        sourceIntegrationId: event.sourceIntegrationId,
        eventId: event.eventId,
        description: event.summary,
        severity: event.severity,
      });
      const boost = event.severity === 'critical' ? 20 : event.severity === 'high' ? 12 : 6;
      existing.riskScore = Math.min(99, existing.riskScore + boost);
      if (event.dataSource === 'live') {
        existing.dataSource = 'live';
      }
      const factor = `Sinal correlacionado de ${event.sourceIntegrationId}: ${event.eventType}`;
      if (!existing.riskFactors.includes(factor)) {
        existing.riskFactors.push(factor);
      }
    }
    return { updatedIncident: existing, created: false };
  }

  const isDns = event.eventType === 'dns.query';
  const newIncident: Incident = {
    id: `inc-${crypto.randomUUID().slice(0, 8)}`,
    title: isRouterAccess
      ? `Tentativas de acesso não autorizado ao roteador (${rawSrcIp || deviceHostname})`
      : isDns
        ? `Anomalia DNS detectada em ${deviceHostname}`
        : `Alerta de segurança correlacionado em ${deviceHostname}`,
    summary: event.summary,
    severity: event.severity,
    status: 'open',
    riskScore: baseScore,
    riskFactors: [
      `Origem: ${event.sourceIntegrationId} (${event.eventType})`,
      `Severidade normalizada: ${event.severity}`,
      `Sensibilidade IA: ${aiSensitivity?.preset ?? 'balanceado'} (limiar >= ${minRiskThreshold})`,
      ...(rawSrcIp ? [`IP origem: ${rawSrcIp}`] : []),
    ],
    deviceId,
    deviceHostname,
    srcIp,
    lastSourceIp,
    siteId,
    dataSource: event.dataSource ?? 'mock',
    eventIds: [event.eventId],
    timeline: [
      {
        timestamp: event.occurredAt,
        sourceIntegrationId: event.sourceIntegrationId,
        eventId: event.eventId,
        description: event.summary,
        severity: event.severity,
      },
    ],
    recommendedPolicyId: isDns ? 'pol-dns-tracker' : 'pol-iot-quarantine',
    recommendedAction: isRouterAccess
      ? `Bloquear IP ${rawSrcIp || deviceHostname} temporariamente no firewall do gateway (TTL 15 min)`
      : isDns
        ? 'Avaliar bloqueio do domínio suspeito via adaptador DNS (TTL 30 min)'
        : 'Avaliar contenção temporária do destino externo no gateway (TTL 15 min)',
    investigation: {
      provider: 'local-ollama-mock',
      modelVersion: 'correlator-deterministico-v1',
      promptTemplateVersion: 'openshield.local.v1.4',
      generatedAt: new Date().toISOString(),
      confidence: baseScore >= 75 ? 'alta' : 'média',
      observedFacts: [event.summary],
      inferredHypotheses: [
        'Incidente gerado automaticamente pelo motor determinístico de correlação.',
      ],
      recommendedSteps: [
        'Executar investigação por IA local-first ou inspecionar envelope openshield.event.v1.',
      ],
      sanitizedPayloadPreview: buildSanitizedContext(
        {
          id: 'preview',
          title: event.summary,
          summary: event.summary,
          severity: event.severity,
          status: 'open',
          riskScore: baseScore,
          riskFactors: [],
          deviceId,
          deviceHostname,
          siteId,
          eventIds: [event.eventId],
          timeline: [],
          recommendedPolicyId: 'pol-iot-quarantine',
          recommendedAction: '',
          investigation: {
            provider: 'local-ollama-mock',
            modelVersion: '',
            promptTemplateVersion: '',
            generatedAt: '',
            confidence: 'média',
            observedFacts: [],
            inferredHypotheses: [],
            recommendedSteps: [],
            promptInjectionGuardNote: '',
          },
        },
        [event],
      ),
      promptInjectionGuardNote:
        'Gerado pelo correlacionador determinístico; strings externas não alteram políticas.',
    },
  };

  incidents.unshift(newIncident);
  return { updatedIncident: newIncident, created: true };
}
