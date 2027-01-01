import crypto from 'node:crypto';
import type {
  DnsInsight,
  IntegrationAdapter,
  OpenShieldEventV1,
  SyncAdapterResult,
  WorkspaceState,
} from '../../src/types/openshield.ts';
import { syncAdguardLive, syncPiholeLive, syncTechnitiumLive } from '../adapters/dnsAdapters.ts';
import {
  gatewayStatusRequest,
  reconcileGatewayFirewallRulesLive,
  type FirewallReconciliationSummary,
} from '../adapters/firewallAdapter.ts';
import { boundedFetchJson } from '../adapters/httpClient.ts';
import { syncOpenWrtReadOnly } from '../adapters/openwrtAdapter.ts';
import {
  buildAuthHeaders,
  syncCrowdSecLive,
  syncSuricataLive,
  syncUptimeKumaLive,
  syncWazuhLive,
  syncWireGuardLive,
} from '../adapters/secondaryAdapters.ts';
import type { Credential } from '../credentials.ts';
import { EventStore } from './events.ts';

/** What the sync message says about blocks that were missing on the gateway. */
const reconciliationSuffix = ({ reappliedExecutionIds, errors }: FirewallReconciliationSummary) =>
  (reappliedExecutionIds.length > 0 ? ` · ${reappliedExecutionIds.length} regra(s) de firewall reconciliada(s)` : '') +
  (errors.length > 0 ? ` · Aviso firewall: ${errors.join(' · ')}` : '');

/**
 * Tests a connection: reads the service as its sync does, and throws if that fails. The data is not saved.
 * shortcut: the CrowdSec stream sends each decision once, so a test can take new ones from the next sync. Save them if that matters.
 */
export async function readLiveService(
  { id, name, kind, timeoutMs }: IntegrationAdapter,
  url: string,
  credential: Credential,
): Promise<void> {
  if (kind === 'openwrt-rpcd') await syncOpenWrtReadOnly(url, id, credential);
  else if (kind === 'pihole-v6') await syncPiholeLive(url, id, name, credential);
  else if (kind === 'adguard-home') await syncAdguardLive(url, id, credential);
  else if (kind === 'technitium-dns') await syncTechnitiumLive(url, id, name, credential);
  else if (kind === 'crowdsec-lapi') await syncCrowdSecLive(url, id, name, credential);
  else if (kind === 'wireguard-vpn') await syncWireGuardLive(url, id, name, credential);
  else if (kind === 'uptime-kuma') await syncUptimeKumaLive(url, id, name, credential);
  else if (kind === 'suricata-eve') await syncSuricataLive(url, id, name, credential);
  else if (kind === 'wazuh-api') await syncWazuhLive(url, id, name, credential);
  else {
    const request =
      kind === 'opnsense-api' || kind === 'mikrotik-rest'
        ? gatewayStatusRequest(kind, url, credential)
        : { url, headers: buildAuthHeaders(credential) };
    const res = await boundedFetchJson(request.url, { headers: request.headers, timeoutMs: timeoutMs || 5000 });
    if (!res.ok) throw new Error(`${name} respondeu HTTP ${res.status}; verifique rota/credenciais em Configurações.`);
  }
}

/** Reads the connected services, on request or on a schedule. */
export abstract class SyncStore extends EventStore {
  protected async runPeriodicSyncTick(): Promise<void> {
    if (this.periodicSyncInFlight) return;
    const periodic = this.state.context.periodicSync;
    if (!periodic?.enabled) return;

    this.periodicSyncInFlight = true;
    const intervalSec = Math.max(15, Math.min(3600, Math.round(periodic.intervalSeconds || 60)));
    try {
      const out = await this.syncAllIntegrations({ bypassRbac: true, trigger: 'timer' });
      const nowIso = new Date().toISOString();
      const okCount = out.results.length;
      const errCount = out.errors.length;
      this.state.context.periodicSync = {
        ...this.state.context.periodicSync,
        enabled: Boolean(this.state.context.periodicSync?.enabled),
        intervalSeconds: intervalSec,
        lastRunAt: nowIso,
        nextRunAt: this.state.context.periodicSync?.enabled
          ? new Date(Date.now() + intervalSec * 1000).toISOString()
          : undefined,
        lastRunStatus:
          errCount === 0 ? 'success' : okCount > 0 ? 'partial' : 'failed',
        lastRunSummary: `${okCount} OK · ${errCount} fail`,
      };
      this.notify();
    } catch (err) {
      const nowIso = new Date().toISOString();
      this.state.context.periodicSync = {
        ...this.state.context.periodicSync,
        enabled: Boolean(this.state.context.periodicSync?.enabled),
        intervalSeconds: intervalSec,
        lastRunAt: nowIso,
        nextRunAt: this.state.context.periodicSync?.enabled
          ? new Date(Date.now() + intervalSec * 1000).toISOString()
          : undefined,
        lastRunStatus: 'failed',
        lastRunSummary: `0 OK · 1 fail · ${err instanceof Error ? err.message : 'erro desconhecido'}`,
      };
      this.notify();
    } finally {
      this.periodicSyncInFlight = false;
    }
  }

  async syncIntegration(
    id: string,
    options?: { skipLatencySample?: boolean; bypassRbac?: boolean; skipNotify?: boolean; actor?: string },
  ): Promise<{ result: SyncAdapterResult; state: WorkspaceState }> {
    if (!options?.bypassRbac) {
      this.assertCanMutate('operator');
    }
    const adapter = this.state.integrations.find((i) => i.id === id);
    if (!adapter) {
      throw new Error(`Integração "${id}" não encontrada.`);
    }

    const startedAt = Date.now();
    const nowIso = new Date().toISOString();

    if (adapter.mode === 'mock') {
      const simEvent: OpenShieldEventV1 = {
        eventId: `ev-${crypto.randomUUID().slice(0, 8)}`,
        schemaVersion: 'openshield.event.v1',
        occurredAt: nowIso,
        sourceIntegrationId: adapter.id,
        eventType:
          adapter.domain === 'gateway'
            ? 'gateway.health'
            : adapter.domain === 'dns'
              ? 'dns.query'
              : adapter.domain === 'threat_intel'
                ? 'threat.ioc'
                : 'ids.alert',
        severity: adapter.domain === 'ids' ? 'medium' : 'info',
        deviceId: this.state.devices[0]?.id,
        dataSource: 'mock',
        summary: `Ciclo de sincronização simulado para ${adapter.name} concluído.`,
        payload: { syncKind: 'mock', capabilities: adapter.capabilities },
      };

      if (adapter.domain === 'dns' && this.state.devices.length > 0) {
        const mockCatalog: Array<{
          domain: string;
          category: DnsInsight['category'];
          classification: DnsInsight['classification'];
          listStatus: DnsInsight['listStatus'];
          queries: number;
          blocked: number;
        }> = [
          {
            domain: 'api.github.com',
            category: 'Nuvem Corporativa',
            classification: 'benign',
            listStatus: 'monitored',
            queries: 42,
            blocked: 0,
          },
          {
            domain: 'telemetry.sdk.in',
            category: 'Telemetria & Rastreador',
            classification: 'tracker',
            listStatus: 'blocked',
            queries: 28,
            blocked: 28,
          },
          {
            domain: 'metrics.icloud.com',
            category: 'Telemetria & Rastreador',
            classification: 'tracker',
            listStatus: 'blocked',
            queries: 19,
            blocked: 19,
          },
          {
            domain: 'cdn.cloudflare.net',
            category: 'Nuvem Corporativa',
            classification: 'benign',
            listStatus: 'monitored',
            queries: 64,
            blocked: 0,
          },
        ];

        const targets = this.state.devices.slice(0, 6);
        const simInsights: DnsInsight[] = [];
        targets.forEach((dev, idx) => {
          const itemA = mockCatalog[idx % mockCatalog.length];
          const itemB = mockCatalog[(idx + 1) % mockCatalog.length];
          for (const item of [itemA, itemB]) {
            simInsights.push({
              id: `dns-mock-${dev.id}-${item.domain.replace(/[^a-z0-9]/g, '').slice(0, 12)}`,
              domain: item.domain,
              category: item.category,
              classification: item.classification,
              deviceId: dev.id,
              deviceHostname: dev.hostname,
              deviceIp: dev.ip,
              queriesCount: item.queries,
              blockedCount: item.blocked,
              listStatus: item.listStatus,
              lastQueriedAt: nowIso,
            });
          }
        });
        this.upsertDnsInsights(simInsights, adapter.siteId);
      }

      this.ingestEvent(simEvent, { skipNotify: true });
      adapter.lastSyncedAt = nowIso;
      adapter.lastHeartbeatAt = nowIso;
      adapter.status = this.state.context.nodeAvailable ? 'connected' : 'stale';
      adapter.lastLatencyMs = this.state.context.nodeAvailable
        ? Math.max(1, Date.now() - startedAt)
        : undefined;
      if (!options?.skipLatencySample) {
        this.recordAggregatedLatencySample(nowIso);
      }
      const result: SyncAdapterResult = {
        adapterId: adapter.id,
        mode: 'mock',
        eventsIngested: 1,
        devicesDiscovered: 0,
        message: `Sincronização simulada concluída para ${adapter.name}.`,
        syncedAt: nowIso,
      };
      if (!options?.skipNotify) {
        this.notify();
      }
      return { result, state: this.getState() };
    }

    const cred = this.getCredential(adapter);
    let ingested = 0;
    let discovered = 0;
    let message = '';

    if (adapter.kind === 'openwrt-rpcd') {
      const owrt = await syncOpenWrtReadOnly(adapter.liveEndpointUrl, adapter.id, {
        username: cred?.username,
        secret: cred?.secret,
      });
      adapter.boardInfo = owrt.boardInfo;
      discovered = this.upsertDiscoveredDevices(owrt.discoveredDevices, adapter.siteId, adapter.id);
      for (const ev of owrt.events) {
        const res = this.ingestEvent(ev, { skipNotify: true });
        if (res.status === 'accepted') ingested += 1;
      }
      const routerHits = this.upsertRouterAccessEntries(
        owrt.routerAccessEntries,
        adapter.id,
        adapter.siteId,
        { additive: false },
      );

      // Post-reboot firewall reconciliation on live OpenWrt gateway
      const rec = await reconcileGatewayFirewallRulesLive(
        adapter,
        this.state.executions,
        (id) => this.getCredential(id),
        Boolean(this.state.context.persistentUciFirewall),
        (id, run) => this.whileApplying(id, run),
      );
      if (rec.reappliedExecutionIds.length > 0) {
        this.addAudit({
          eventType: 'firewall.reconciled',
          actor: options?.actor ?? 'openshield-reconciler',
          role: 'system',
          targetId: adapter.id,
          outcome: 'success',
          detail: `Reconciliação pós-reboot (${adapter.name}): ${rec.details.join(' · ')}`,
        });
      }

      const logSuffix = owrt.routerLogWarning
        ? ` · Aviso logs: ${owrt.routerLogWarning}`
        : routerHits > 0
          ? ` · ${routerHits} tentativa(s) de acesso ao roteador`
          : '';
      message = `OpenWrt/Node real sincronizado: ${owrt.boardInfo.model} (${discovered} dispositivo(s), ${ingested} evento(s)${logSuffix}${reconciliationSuffix(rec)}).`;
    } else if (adapter.kind === 'opnsense-api' || adapter.kind === 'mikrotik-rest') {
      const mikrotik = adapter.kind === 'mikrotik-rest';
      const product = mikrotik ? 'MikroTik' : 'OPNsense';
      const { url, headers } = gatewayStatusRequest(adapter.kind, adapter.liveEndpointUrl, cred);
      const res = await boundedFetchJson<unknown>(url, {
        headers,
        timeoutMs: adapter.timeoutMs || 5000,
      });
      if (!res.ok) {
        throw new Error(`${product} (${adapter.name}) retornou HTTP ${res.status}.`);
      }

      const rec = await reconcileGatewayFirewallRulesLive(
        adapter,
        this.state.executions,
        (id) => this.getCredential(id),
        false,
        (id, run) => this.whileApplying(id, run),
      );
      if (rec.reappliedExecutionIds.length > 0) {
        this.addAudit({
          eventType: 'firewall.reconciled',
          actor: options?.actor ?? 'openshield-reconciler',
          role: 'system',
          targetId: adapter.id,
          outcome: 'success',
          detail: `Reconciliação ${product} (${adapter.name}): ${rec.details.join(' · ')}`,
        });
      }

      const ev: OpenShieldEventV1 = {
        eventId: `${mikrotik ? 'mkt' : 'opn'}-${crypto.randomUUID().slice(0, 8)}`,
        schemaVersion: 'openshield.event.v1',
        occurredAt: nowIso,
        sourceIntegrationId: adapter.id,
        eventType: 'gateway.health',
        severity: 'info',
        dataSource: 'live',
        summary: `${product} (${adapter.name}) sincronizado via API REST${reconciliationSuffix(rec)}.`,
        payload:
          res.data && typeof res.data === 'object' && !Array.isArray(res.data)
            ? (res.data as Record<string, unknown>)
            : { status: 'ok' },
      };
      this.ingestEvent(ev, { skipNotify: true });
      ingested = 1;
      message = ev.summary;
    } else if (adapter.kind === 'pihole-v6') {
      const pihole = await syncPiholeLive(adapter.liveEndpointUrl, adapter.id, adapter.name, {
        secret: cred?.secret,
      });
      for (const ev of pihole.events) {
        const res = this.ingestEvent(ev, { skipNotify: true });
        if (res.status === 'accepted') ingested += 1;
      }
      this.upsertDnsInsights(pihole.insights, adapter.siteId, pihole.clientStats);
      message = pihole.summaryNote;
    } else if (adapter.kind === 'adguard-home') {
      const adguard = await syncAdguardLive(adapter.liveEndpointUrl, adapter.id, {
        username: cred?.username,
        secret: cred?.secret,
      });
      for (const ev of adguard.events) {
        const res = this.ingestEvent(ev, { skipNotify: true });
        if (res.status === 'accepted') ingested += 1;
      }
      this.upsertDnsInsights(adguard.insights, adapter.siteId, adguard.clientStats);
      message = adguard.summaryNote;
    } else if (adapter.kind === 'technitium-dns') {
      const tech = await syncTechnitiumLive(adapter.liveEndpointUrl, adapter.id, adapter.name, {
        secret: cred?.secret,
      });
      for (const ev of tech.events) {
        const res = this.ingestEvent(ev, { skipNotify: true });
        if (res.status === 'accepted') ingested += 1;
      }
      this.upsertDnsInsights(tech.insights, adapter.siteId, tech.clientStats);
      message = tech.summaryNote;
    } else if (adapter.kind === 'crowdsec-lapi') {
      const cs = await syncCrowdSecLive(adapter.liveEndpointUrl, adapter.id, adapter.name, {
        username: cred?.username,
        secret: cred?.secret,
      });
      for (const ev of cs.events) {
        const res = this.ingestEvent(ev, { skipNotify: true });
        if (res.status === 'accepted') ingested += 1;
      }
      message = cs.summaryNote;
    } else if (adapter.kind === 'wireguard-vpn') {
      const wg = await syncWireGuardLive(adapter.liveEndpointUrl, adapter.id, adapter.name, {
        username: cred?.username,
        secret: cred?.secret,
      });
      discovered = this.upsertDiscoveredDevices(wg.discoveredDevices, adapter.siteId);
      for (const ev of wg.events) {
        const res = this.ingestEvent(ev, { skipNotify: true });
        if (res.status === 'accepted') ingested += 1;
      }
      message = wg.summaryNote;
    } else if (adapter.kind === 'uptime-kuma') {
      const uk = await syncUptimeKumaLive(adapter.liveEndpointUrl, adapter.id, adapter.name, {
        username: cred?.username,
        secret: cred?.secret,
      });
      for (const ev of uk.events) {
        const res = this.ingestEvent(ev, { skipNotify: true });
        if (res.status === 'accepted') ingested += 1;
      }
      message = uk.summaryNote;
    } else if (adapter.kind === 'suricata-eve') {
      const sur = await syncSuricataLive(adapter.liveEndpointUrl, adapter.id, adapter.name, {
        username: cred?.username,
        secret: cred?.secret,
      });
      for (const ev of sur.events) {
        const res = this.ingestEvent(ev, { skipNotify: true });
        if (res.status === 'accepted') ingested += 1;
      }
      message = sur.summaryNote;
    } else if (adapter.kind === 'wazuh-api') {
      const waz = await syncWazuhLive(adapter.liveEndpointUrl, adapter.id, adapter.name, {
        username: cred?.username,
        secret: cred?.secret,
      });
      for (const ev of waz.events) {
        const res = this.ingestEvent(ev, { skipNotify: true });
        if (res.status === 'accepted') ingested += 1;
      }
      message = waz.summaryNote;
    } else {
      const res = await boundedFetchJson<unknown>(adapter.liveEndpointUrl, {
        headers: buildAuthHeaders(cred),
        timeoutMs: adapter.timeoutMs || 5000,
      });
      if (!res.ok) {
        throw new Error(`Adaptador ${adapter.name} retornou HTTP ${res.status}.`);
      }

      const isHaStates = adapter.kind === 'home-assistant' && Array.isArray(res.data);
      const summaryText = isHaStates
        ? `Home Assistant sincronizado: ${(res.data as unknown[]).length} entidade(s) IoT lida(s) via /api/states.`
        : `Coleta real bem-sucedida em ${adapter.name} (HTTP ${res.status}).`;

      const ev: OpenShieldEventV1 = {
        eventId: `ev-${crypto.randomUUID().slice(0, 8)}`,
        schemaVersion: 'openshield.event.v1',
        occurredAt: nowIso,
        sourceIntegrationId: adapter.id,
        eventType:
          adapter.domain === 'threat_intel'
            ? 'threat.ioc'
            : adapter.domain === 'ids'
              ? 'ids.alert'
              : adapter.domain === 'gateway'
                ? 'gateway.health'
                : adapter.domain === 'dns'
                  ? 'dns.query'
                  : 'zeek.connection',
        severity: 'info',
        dataSource: 'live',
        summary: summaryText,
        payload:
          res.data && typeof res.data === 'object' && !Array.isArray(res.data)
            ? (res.data as Record<string, unknown>)
            : { itemCount: Array.isArray(res.data) ? res.data.length : 1 },
      };
      this.ingestEvent(ev, { skipNotify: true });
      ingested = 1;
      message = summaryText;
    }

    adapter.status = 'connected';
    adapter.lastSyncedAt = nowIso;
    adapter.lastHeartbeatAt = nowIso;
    adapter.lastLatencyMs = Math.max(1, Date.now() - startedAt);
    adapter.lastLiveCheckMessage = message;
    if (!options?.skipLatencySample) {
      this.recordAggregatedLatencySample(nowIso);
    }

    this.addAudit({
      eventType: 'integration.synced',
      actor: options?.actor ?? this.currentActor().actor,
      role: options?.actor ? 'system' : this.currentActor().role,
      targetId: adapter.id,
      outcome: 'success',
      detail: message,
    });

    if (!options?.skipNotify) {
      this.notify();
    }
    return {
      result: {
        adapterId: adapter.id,
        mode: 'live',
        eventsIngested: ingested,
        devicesDiscovered: discovered,
        message,
        syncedAt: nowIso,
      },
      state: this.getState(),
    };
  }

  async syncAllIntegrations(options?: {
    bypassRbac?: boolean;
    trigger?: 'manual' | 'timer';
  }): Promise<{
    results: SyncAdapterResult[];
    errors: { adapterId: string; name: string; error: string }[];
    state: WorkspaceState;
  }> {
    if (!options?.bypassRbac) {
      this.assertCanMutate('operator');
    }
    const results: SyncAdapterResult[] = [];
    const errors: { adapterId: string; name: string; error: string }[] = [];

    for (const adapter of [...this.state.integrations]) {
      try {
        const out = await this.syncIntegration(adapter.id, {
          skipLatencySample: true,
          skipNotify: true,
          bypassRbac: options?.bypassRbac,
          actor: options?.trigger === 'timer' ? 'openshield-sync-timer' : undefined,
        });
        results.push(out.result);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Falha desconhecida ao sincronizar.';
        adapter.status = 'unavailable';
        adapter.lastLatencyMs = undefined;
        adapter.lastLiveCheckMessage = msg;
        errors.push({ adapterId: adapter.id, name: adapter.name, error: msg });
      }
    }

    this.recordAggregatedLatencySample();
    const unavailableEndpoints = this.state.integrations.filter(
      (i) => i.domain !== 'ai_runtime' && i.status === 'unavailable',
    );
    if (unavailableEndpoints.length > 0) {
      const isMulti = unavailableEndpoints.length >= 2;
      void this.dispatchAlertToDestinations(
        {
          trigger: 'endpoint_offline',
          severity: isMulti ? 'critical' : 'high',
          title: isMulti
            ? `${unavailableEndpoints.length} endpoints de segurança offline simultaneamente`
            : `Endpoint de segurança indisponível: ${unavailableEndpoints[0].name}`,
          summary: `Endpoints offline detectados durante verificação de saúde: ${unavailableEndpoints.map((e) => e.name).join(', ')}.`,
          source: 'health-monitor',
          occurredAt: new Date().toISOString(),
        },
        ['endpoint_offline'],
      );
    }
    this.notify();
    return { results, errors, state: this.getState() };
  }

  runGatewayHandshake(integrationId: string): WorkspaceState {
    const adapter = this.state.integrations.find((i) => i.id === integrationId);
    if (!adapter) {
      throw new Error('Gateway ou adaptador não encontrado.');
    }
    if (!this.state.context.nodeAvailable) {
      throw new Error(
        'OpenShield Node está simulado como indisponível. O gateway continua encaminhando pacotes na LAN.',
      );
    }
    adapter.status = 'connected';
    adapter.lastHeartbeatAt = new Date().toISOString();
    this.state.metrics.gatewayConnectionsTotal += 1;
    this.state.metrics.gatewayHeartbeatsTotal += 1;
    this.addAudit({
      eventType: 'gateway.connected',
      actor: adapter.id,
      role: 'gateway-connector',
      targetId: adapter.id,
      outcome: 'success',
      detail: `Handshake ${adapter.protocolVersion} concluído; capacidades anunciadas: ${adapter.capabilities.join(', ')}.`,
    });
    this.notify();
    return this.getState();
  }
}
