import crypto from 'node:crypto';
import type {
  DnsInsight,
  EventSeverity,
  NotificationTriggerEvent,
  OpenShieldEventV1,
  RouterAccessAttempt,
  RouterAccessService,
  WorkspaceState,
} from '../../src/types/openshield.ts';
import type { ClientQueryStats } from '../adapters/dnsAdapters.ts';
import {
  normalizeIpAddress,
  type ParsedRouterAccessLogEntry,
  parseRouterAccessLogs,
} from '../adapters/openwrtAdapter.ts';
import { correlateEventIntoIncidents } from '../correlator.ts';
import { DeviceStore } from './devices.ts';

/** Events, router logs and DNS activity that arrive from the network. */
export abstract class EventStore extends DeviceStore {
  protected upsertDnsInsights(insights: DnsInsight[], siteId: string, clientStats?: ClientQueryStats[]): void {
    const matchedDeviceIds = new Set<string>();

    for (const rawInsight of insights) {
      const matched = this.findDeviceForTelemetry({
        deviceId: rawInsight.deviceId,
        ip: rawInsight.deviceIp,
        hostname: rawInsight.deviceHostname,
        siteId,
      });

      const insight: DnsInsight = matched
        ? {
            ...rawInsight,
            deviceId: matched.id,
            deviceHostname: matched.hostname,
            deviceIp: matched.ip,
            siteId: matched.siteId,
          }
        : { ...rawInsight, siteId };

      if (matched) {
        matchedDeviceIds.add(matched.id);
      }

      const deviceKey =
        insight.deviceId && insight.deviceId !== 'lan-client'
          ? insight.deviceId
          : insight.deviceIp || insight.deviceHostname.toLowerCase();

      const existingIdx = this.state.dnsInsights.findIndex((d) => {
        if (d.domain !== insight.domain || (d.siteId && d.siteId !== insight.siteId)) return false;
        const existingKey =
          d.deviceId && d.deviceId !== 'lan-client'
            ? d.deviceId
            : d.deviceIp || d.deviceHostname.toLowerCase();
        return existingKey === deviceKey;
      });

      if (existingIdx >= 0) {
        const cur = this.state.dnsInsights[existingIdx];
        cur.queriesCount = Math.max(cur.queriesCount, insight.queriesCount || 1);
        cur.blockedCount = Math.max(cur.blockedCount, insight.blockedCount || 0);
        cur.lastQueriedAt = insight.lastQueriedAt;
        cur.siteId = insight.siteId;
        if (matched) {
          cur.deviceId = matched.id;
          cur.deviceHostname = matched.hostname;
          cur.deviceIp = matched.ip;
        }
      } else {
        this.state.dnsInsights.unshift(insight);
      }
    }

    if (this.state.dnsInsights.length > 250) {
      this.state.dnsInsights.length = 250;
    }

    this.refreshDeviceFlowCounters(matchedDeviceIds, siteId, clientStats);
  }

  protected upsertRouterAccessEntries(
    entries: ParsedRouterAccessLogEntry[],
    sourceIntegrationId: string,
    siteId: string,
    options?: { additive?: boolean },
  ): number {
    this.state.routerAccessAttempts ??= [];
    let recordedCount = 0;

    for (const entry of entries) {
      const cleanIp = normalizeIpAddress(entry.srcIp);
      if (!cleanIp) continue;
      const entryMs = Date.parse(entry.occurredAt) || Date.now();
      const existing = this.state.routerAccessAttempts.find(
        (a) =>
          a.siteId === siteId &&
          a.srcIp === cleanIp &&
          a.service === entry.service &&
          Math.abs(entryMs - Date.parse(a.lastSeenAt)) <= 15 * 60 * 1000,
      );

      if (existing) {
        const prevCount = existing.attemptsCount;
        existing.attemptsCount = options?.additive
          ? existing.attemptsCount + entry.attemptsCount
          : Math.max(existing.attemptsCount, entry.attemptsCount);
        existing.lastSeenAt = entry.occurredAt;
        existing.lastMessage = entry.lastMessage;
        existing.sourceIntegrationId = sourceIntegrationId;
        if (entry.targetPort && !existing.targetPort) existing.targetPort = entry.targetPort;
        if (entry.protocol && !existing.protocol) existing.protocol = entry.protocol;
        for (const line of entry.sampleLines) {
          if (existing.sampleLines.length < 6 && !existing.sampleLines.includes(line)) {
            existing.sampleLines.push(line);
          }
        }
        if (existing.attemptsCount >= 6 && existing.service !== 'wan_drop') {
          existing.severity = 'critical';
        } else if (existing.attemptsCount >= 3 || entry.severity === 'high') {
          existing.severity = 'high';
        }
        if (existing.attemptsCount > prevCount) {
          recordedCount += 1;
        }
      } else {
        const attempt: RouterAccessAttempt = {
          id: `rtr-${crypto.randomUUID().slice(0, 8)}`,
          sourceIntegrationId,
          siteId,
          srcIp: cleanIp,
          service: entry.service,
          targetPort: entry.targetPort,
          protocol: entry.protocol,
          attemptsCount: entry.attemptsCount,
          firstSeenAt: entry.occurredAt,
          lastSeenAt: entry.occurredAt,
          severity: entry.severity,
          status: 'observed',
          lastMessage: entry.lastMessage,
          sampleLines: entry.sampleLines.slice(0, 6),
        };
        this.state.routerAccessAttempts.unshift(attempt);
        recordedCount += 1;
        this.addAudit({
          eventType: 'router_access.detected',
          actor: sourceIntegrationId,
          role: 'gateway-connector',
          targetId: attempt.srcIp,
          outcome: 'success',
          detail: `Tentativa de acesso ${attempt.service.toUpperCase()} detectada de ${attempt.srcIp} (${attempt.attemptsCount}x).`,
        });
      }
    }

    this.state.routerAccessAttempts.sort(
      (a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt),
    );
    if (this.state.routerAccessAttempts.length > 200) {
      this.state.routerAccessAttempts.length = 200;
    }
    return recordedCount;
  }

  ingestEvent(
    input: {
      eventId?: string;
      schemaVersion?: string;
      occurredAt?: string;
      sourceIntegrationId: string;
      eventType: OpenShieldEventV1['eventType'];
      severity: OpenShieldEventV1['severity'];
      summary: string;
      deviceId?: string;
      dataSource?: 'mock' | 'live';
      payload?: Record<string, unknown>;
      simulateDuplicateId?: string;
    },
    options?: { skipNotify?: boolean },
  ): {
    status: 'accepted' | 'duplicate' | 'buffered';
    event: OpenShieldEventV1;
    correlatedIncidentId: string | null;
    state: WorkspaceState;
  } {
    if (input.schemaVersion && input.schemaVersion !== 'openshield.event.v1') {
      throw new Error(
        `Versão de schema não suportada (${input.schemaVersion}). Esperado: openshield.event.v1.`,
      );
    }

    const source = this.state.integrations.find((i) => i.id === input.sourceIntegrationId);
    if (!source) {
      this.state.metrics.authorizationDeniedTotal += 1;
      this.addAudit({
        eventType: 'authorization.denied',
        actor: input.sourceIntegrationId,
        role: 'untrusted-source',
        targetId: input.sourceIntegrationId,
        outcome: 'denied',
        detail: `Proveniência rejeitada: sourceIntegrationId "${input.sourceIntegrationId}" não está registrado no Node.`,
      });
      this.notify();
      throw new Error(
        `Proveniência rejeitada (HTTP 403): fonte "${input.sourceIntegrationId}" não possui integração registrada.`,
      );
    }

    const eventId =
      input.simulateDuplicateId || input.eventId || `ev-${crypto.randomUUID().slice(0, 8)}`;
    const event: OpenShieldEventV1 = {
      eventId,
      schemaVersion: 'openshield.event.v1',
      occurredAt: input.occurredAt || new Date().toISOString(),
      sourceIntegrationId: input.sourceIntegrationId,
      eventType: input.eventType,
      severity: input.severity,
      deviceId: input.deviceId,
      dataSource: input.dataSource ?? (source.mode === 'live' ? 'live' : 'mock'),
      summary: input.summary,
      payload: input.payload ?? {},
    };

    if (!this.state.context.nodeAvailable) {
      const currentOutbox = this.persistence.outboxCount();
      if (currentOutbox >= 10000) {
        throw new Error(
          'Outbox local do conector atingiu o limite seguro de 10.000 eventos pendentes.',
        );
      }
      this.persistence.enqueueOutbox(event);
      const nextOutbox = this.persistence.outboxCount();
      source.outboxQueueCount = nextOutbox;
      this.state.metrics.outboxPendingTotal = nextOutbox;
      this.notify();
      return { status: 'buffered', event, correlatedIncidentId: null, state: this.getState() };
    }

    if (this.persistence.hasEventId(eventId)) {
      return { status: 'duplicate', event, correlatedIncidentId: null, state: this.getState() };
    }

    this.persistence.persistEvent(event);
    this.state.events.unshift(event);
    if (this.state.events.length > 100) {
      this.state.events.length = 100;
    }
    this.state.metrics.eventsIngestedTotal += 1;

    const siteId = source.siteId || this.state.context.activeSiteId;
    const correlation = correlateEventIntoIncidents(
      event,
      this.state.incidents,
      this.state.devices,
      siteId,
      this.state.context.aiSensitivity,
    );

    // Update per-device Flow telemetry & risk score from ingested events
    const matchedDevice = this.findDeviceForTelemetry({
      siteId,
      deviceId: event.deviceId,
      ip:
        typeof event.payload?.srcIp === 'string'
          ? event.payload.srcIp
          : typeof event.payload?.clientIp === 'string'
            ? event.payload.clientIp
            : undefined,
      hostname:
        typeof event.payload?.deviceHostname === 'string'
          ? event.payload.deviceHostname
          : undefined,
    });

    if (matchedDevice) {
      matchedDevice.lastSeenAt = event.occurredAt;
      const rawDom =
        event.payload?.domain ??
        event.payload?.qname ??
        event.payload?.targetDomain ??
        event.payload?.hostname;
      const domainStr = typeof rawDom === 'string' ? rawDom.trim().toLowerCase() : '';
      const countRaw = Number(event.payload?.queriesInWindow ?? event.payload?.count ?? 1);
      const count = Number.isFinite(countRaw) && countRaw > 0 ? Math.round(countRaw) : 1;
      const isBlocked = String(event.payload?.action ?? '').toLowerCase() === 'blocked';

      if (event.eventType === 'dns.query' || (domainStr && domainStr.includes('.'))) {
        matchedDevice.dnsQueries24h += count;
        if (isBlocked) {
          matchedDevice.blockedQueries24h += count;
        }
        if (domainStr && domainStr.includes('.')) {
          this.upsertDnsInsights([
            {
              id: `dns-ev-${matchedDevice.id}-${crypto.createHash('sha1').update(domainStr).digest('hex').slice(0, 6)}`,
              domain: domainStr,
              category: isBlocked
                ? 'Telemetria & Rastreador'
                : event.severity === 'high' || event.severity === 'critical'
                  ? 'Suspeito / DGA'
                  : 'Nuvem Corporativa',
              classification:
                event.severity === 'high' || event.severity === 'critical'
                  ? 'suspicious'
                  : isBlocked
                    ? 'tracker'
                    : 'benign',
              deviceId: matchedDevice.id,
              deviceHostname: matchedDevice.hostname,
              deviceIp: matchedDevice.ip,
              queriesCount: count,
              blockedCount: isBlocked ? count : 0,
              listStatus: isBlocked ? 'blocked' : 'monitored',
              lastQueriedAt: event.occurredAt,
            },
          ], siteId);
        }
      }

      if (correlation.updatedIncident) {
        matchedDevice.riskScore = Math.max(
          matchedDevice.riskScore,
          correlation.updatedIncident.riskScore,
        );
        if (matchedDevice.status === 'nominal' && matchedDevice.riskScore >= 50) {
          matchedDevice.status = 'attention';
        }
      }
    }

    this.addAudit({
      eventType: 'event.ingested',
      actor: source.id,
      role: 'integration-adapter',
      targetId: eventId,
      outcome: 'success',
      detail: `Evento ${event.eventType} (${event.severity}, ${event.dataSource}) ingerido com proveniência "${source.id}".`,
    });

    if (correlation.updatedIncident) {
      const inc = correlation.updatedIncident;
      const matchTriggers: NotificationTriggerEvent[] = ['critical_incident', 'ai_anomaly'];
      void this.dispatchAlertToDestinations(
        {
          trigger: inc.riskScore >= 75 ? 'critical_incident' : 'ai_anomaly',
          severity: inc.severity,
          title: inc.title,
          summary: `${inc.summary} (Score de risco: ${inc.riskScore}/100)`,
          source: source.name,
          deviceHostname: inc.deviceHostname,
          occurredAt: event.occurredAt,
          siteId: inc.siteId,
        },
        matchTriggers,
      );
    }

    if (!options?.skipNotify) {
      this.notify();
    }
    return {
      status: 'accepted',
      event,
      correlatedIncidentId: correlation.updatedIncident?.id ?? null,
      state: this.getState(),
    };
  }

  ingestRouterLogs(input: {
    sourceIntegrationId: string;
    rawLog?: string;
    entries?: Array<{
      srcIp: string;
      service: RouterAccessService;
      targetPort?: number;
      protocol?: string;
      attemptsCount?: number;
      message?: string;
      occurredAt?: string;
    }>;
  }): { acceptedEntries: number; eventsIngested: number; state: WorkspaceState } {
    const source = this.state.integrations.find((i) => i.id === input.sourceIntegrationId);
    if (!source) {
      this.state.metrics.authorizationDeniedTotal += 1;
      this.addAudit({
        eventType: 'authorization.denied',
        actor: input.sourceIntegrationId,
        role: 'untrusted-source',
        targetId: input.sourceIntegrationId,
        outcome: 'denied',
        detail: `Ingestão de logs rejeitada: sourceIntegrationId "${input.sourceIntegrationId}" não está registrado no Node.`,
      });
      this.notify();
      throw new Error(
        `Proveniência rejeitada (HTTP 403): fonte "${input.sourceIntegrationId}" não possui integração registrada.`,
      );
    }

    const nowIso = new Date().toISOString();
    let parsedEntries: ParsedRouterAccessLogEntry[] = [];
    let generatedEvents: OpenShieldEventV1[] = [];

    if (typeof input.rawLog === 'string' && input.rawLog.trim()) {
      const parsed = parseRouterAccessLogs(input.rawLog, source.id, nowIso);
      parsedEntries = parsed.entries;
      generatedEvents = parsed.events;
    }

    if (Array.isArray(input.entries)) {
      for (const item of input.entries) {
        const cleanIp = normalizeIpAddress(String(item.srcIp ?? ''));
        if (!cleanIp) continue;
        const count = Math.max(1, Math.round(Number(item.attemptsCount) || 1));
        const severity: EventSeverity =
          item.service === 'wan_drop'
            ? count >= 10
              ? 'high'
              : count >= 4
                ? 'medium'
                : 'low'
            : count >= 6
              ? 'critical'
              : count >= 3
                ? 'high'
                : 'medium';
        const occurredAt = item.occurredAt || nowIso;
        const msg =
          item.message?.trim() ||
          `Tentativa ${item.service.toUpperCase()} originada de ${cleanIp}`;
        parsedEntries.push({
          srcIp: cleanIp,
          service: item.service,
          targetPort: item.targetPort,
          protocol: item.protocol || 'tcp',
          attemptsCount: count,
          occurredAt,
          lastMessage: msg,
          sampleLines: [msg],
          severity,
        });
        generatedEvents.push({
          eventId: `ev-rtr-${crypto.randomUUID().slice(0, 8)}`,
          schemaVersion: 'openshield.event.v1',
          occurredAt,
          sourceIntegrationId: source.id,
          eventType: 'router.access_attempt',
          severity,
          dataSource: 'live',
          summary: `${count} tentativa(s) de acesso ${item.service.toUpperCase()} originada(s) de ${cleanIp}.`,
          payload: {
            srcIp: cleanIp,
            service: item.service,
            targetPort: item.targetPort,
            protocol: item.protocol || 'tcp',
            attemptsCount: count,
            lastMessage: msg,
          },
        });
      }
    }

    let eventsIngested = 0;
    for (const ev of generatedEvents) {
      const res = this.ingestEvent(ev, { skipNotify: true });
      if (res.status === 'accepted') {
        eventsIngested += 1;
      }
    }

    const acceptedEntries = this.upsertRouterAccessEntries(
      parsedEntries,
      source.id,
      source.siteId,
      { additive: true },
    );

    const highSeverityEntry = parsedEntries.find(
      (e) => e.severity === 'critical' || e.severity === 'high',
    );
    if (highSeverityEntry) {
      void this.dispatchAlertToDestinations(
        {
          trigger: 'critical_incident',
          severity: highSeverityEntry.severity,
          title: `Tentativa de acesso ao roteador (${highSeverityEntry.service.toUpperCase()})`,
          summary: `${highSeverityEntry.attemptsCount} tentativa(s) detectada(s) a partir de ${highSeverityEntry.srcIp}.`,
          source: source.name,
          occurredAt: nowIso,
          siteId: source.siteId,
        },
        ['critical_incident', 'ai_anomaly'],
      );
    }

    this.notify();
    return { acceptedEntries, eventsIngested, state: this.getState() };
  }

  updateRouterAccessStatus(
    attemptId: string,
    status: 'observed' | 'ignored',
  ): WorkspaceState {
    this.assertCanMutate('operator');
    const attempt = (this.state.routerAccessAttempts ?? []).find((a) => a.id === attemptId);
    if (!attempt) {
      throw new Error('Registro de tentativa de acesso ao roteador não encontrado.');
    }
    attempt.status = status;
    this.addAudit({
      eventType: 'context.updated',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: attempt.srcIp,
      outcome: 'success',
      detail: `Tentativa de acesso ${attempt.service.toUpperCase()} de ${attempt.srcIp} marcada como "${status}".`,
    });
    this.notify();
    return this.getState();
  }
}
