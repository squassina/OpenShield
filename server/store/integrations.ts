import type { IntegrationAdapter, ServiceProviderMode, WorkspaceState } from '../../src/types/openshield.ts';
import { gatewayStatusRequest } from '../adapters/firewallAdapter.ts';
import { boundedFetchJson } from '../adapters/httpClient.ts';
import { isSameDestination } from '../credentials.ts';
import { SECRET_FIELD_PATTERN } from './shared.ts';
import { SyncStore } from './sync.ts';

/** Adds, configures, tests and removes the connected services. */
export abstract class IntegrationStore extends SyncStore {
  async updateIntegrationConfig(
    id: string,
    patch: {
      name?: string;
      liveEndpointUrl?: string;
      siteId?: string;
      mode?: ServiceProviderMode;
      modelName?: string;
      boardInfo?: IntegrationAdapter['boardInfo'];
      username?: string;
      secret?: string;
      clearSecret?: boolean;
    },
  ): Promise<WorkspaceState> {
    this.assertCanMutate('operator');
    const adapter = this.state.integrations.find((item) => item.id === id);
    if (!adapter) {
      throw new Error(`Serviço "${id}" não encontrado.`);
    }
    const url = patch.liveEndpointUrl?.trim() ?? adapter.liveEndpointUrl;
    if (patch.mode === 'live' && !/^https?:\/\//i.test(url)) {
      throw new Error('Preencha uma URL HTTP/HTTPS válida antes de salvar o serviço em modo API Real.');
    }
    const apply = () => this.applyIntegrationConfig(adapter, patch);
    const losesAccess =
      patch.clearSecret ||
      !isSameDestination(adapter.liveEndpointUrl, url) ||
      (adapter.mode === 'live' && patch.mode !== undefined && patch.mode !== 'live');
    return losesAccess ? this.runMaintenance(id, apply) : apply();
  }

  /** Sets a service URL. A saved credential never follows the service to another destination. */
  protected setServiceUrl(adapter: IntegrationAdapter, url: string): boolean {
    const moved = !isSameDestination(adapter.liveEndpointUrl, url);
    adapter.liveEndpointUrl = url;
    if (moved) this.forgetCredential(adapter.id, adapter);
    return moved;
  }

  /** What the service saw or blocked at its old site belongs to the new one. */
  protected setServiceSite(adapter: IntegrationAdapter, siteId: string, isOtherRouter: boolean): void {
    const oldSiteId = adapter.siteId;
    if (siteId === oldSiteId) return;
    const isAtOldSite = (id: string) => this.state.integrations.find((i) => i.id === id)?.siteId === oldSiteId;
    const blocks = this.state.executions.filter((e) => this.isBlockInSite(e, oldSiteId));
    adapter.siteId = siteId;
    for (const exec of blocks) {
      const gatewayIds = exec.gatewayResults?.map((r) => r.gatewayId) ?? [];
      if (gatewayIds.includes(adapter.id) && !gatewayIds.some(isAtOldSite)) exec.siteId = siteId;
    }
    for (const incident of this.state.incidents) {
      const sourceIds = incident.timeline.map((t) => t.sourceIntegrationId);
      const isExternal = Boolean(incident.srcIp) || incident.deviceId.startsWith('src-');
      if (!isExternal || incident.siteId !== oldSiteId) continue;
      if (sourceIds.includes(adapter.id) && !sourceIds.some(isAtOldSite)) incident.siteId = siteId;
    }
    for (const attempt of this.state.routerAccessAttempts ?? []) {
      if (attempt.sourceIntegrationId === adapter.id && attempt.siteId === oldSiteId) attempt.siteId = siteId;
    }
    // Another router does not have the devices of the old one.
    if (isOtherRouter) return;
    for (const device of this.state.devices) {
      const entry = device.remembered?.[adapter.id];
      if (entry) entry.siteId = siteId;
      // A device stays if this service never listed it, or if another one at the old site did.
      const others = this.state.integrations.filter((i) => i.siteId === oldSiteId && i.mode === 'live');
      if (!device.listedBy?.includes(adapter.id) || others.some((i) => device.listedBy?.includes(i.id))) continue;
      if (device.listedAt?.[oldSiteId]) {
        const { [oldSiteId]: listedAt, ...rest } = device.listedAt;
        device.listedAt = { ...rest, [siteId]: listedAt };
      }
      device.addresses = device.addresses?.map((a) => (a.siteId === oldSiteId ? { ...a, siteId } : a));
      if (device.siteId !== oldSiteId) continue;
      device.siteId = siteId;
      // A block that another gateway shares stays at the old site.
      const isBlocked = this.listOutstandingBlocks({ ip: device.ip }).some((e) => this.isBlockTarget(e, device));
      if (device.status === 'isolated' && !isBlocked) device.status = 'attention';
    }
    for (const incident of this.state.incidents) {
      if (incident.siteId === oldSiteId && incident.status !== 'resolved') this.followDevice(incident);
    }
  }

  protected applyIntegrationConfig(
    adapter: IntegrationAdapter,
    patch: Parameters<IntegrationStore['updateIntegrationConfig']>[1],
  ): WorkspaceState {

    if (patch.name !== undefined && patch.name.trim()) {
      adapter.name = patch.name.trim();
    }
    const moved = patch.liveEndpointUrl !== undefined && this.setServiceUrl(adapter, patch.liveEndpointUrl.trim());
    if (patch.siteId !== undefined && patch.siteId.trim()) {
      this.setServiceSite(adapter, patch.siteId.trim(), moved);
    }
    if (patch.mode !== undefined) adapter.mode = patch.mode;
    if (patch.modelName !== undefined) {
      adapter.modelName = patch.modelName.trim() || undefined;
    }
    if (patch.boardInfo !== undefined) {
      adapter.boardInfo = patch.boardInfo;
    }

    if (patch.clearSecret) {
      this.persistence.deleteServiceCredential(adapter.id);
      adapter.usernameHint = undefined;
      this.addAudit({
        eventType: 'credentials.updated',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: adapter.id,
        outcome: 'success',
        detail: `Credenciais removidas do cofre do servidor para "${adapter.name}".`,
      });
    } else if (patch.secret || (patch.username !== undefined && !moved)) {
      const existing = this.persistence.getServiceCredential(adapter.id);
      const nextUser = patch.username !== undefined ? patch.username.trim() : (existing?.username ?? '');
      const nextSecret = patch.secret !== undefined && patch.secret !== '' ? patch.secret : (existing?.secret ?? '');
      this.persistence.setServiceCredential(adapter.id, nextUser, nextSecret);
      this.addAudit({
        eventType: 'credentials.updated',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: adapter.id,
        outcome: 'success',
        detail: `Configuração e credenciais atualizadas no cofre local do servidor para "${adapter.name}".`,
      });
    } else {
      this.addAudit({
        eventType: 'context.updated',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: adapter.id,
        outcome: 'success',
        detail: `Parâmetros atualizados para "${adapter.name}" (${adapter.liveEndpointUrl || 'sem URL'}).`,
      });
    }

    this.notify();
    return this.getState();
  }

  async removeIntegration(id: string): Promise<WorkspaceState> {
    this.assertCanMutate('operator');
    const removed = this.state.integrations.find((i) => i.id === id);
    if (!removed) {
      throw new Error(`Serviço "${id}" não encontrado.`);
    }
    return this.runMaintenance(id, () => this.deleteIntegration(removed));
  }

  protected deleteIntegration(removed: IntegrationAdapter): WorkspaceState {
    const { id } = removed;
    this.state.integrations = this.state.integrations.filter((i) => i !== removed);
    this.persistence.deleteServiceCredential(id);
    this.addAudit({
      eventType: 'integration.removed',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: id,
      outcome: 'success',
      detail: `Serviço "${removed.name}" (${id}) removido e credenciais apagadas.`,
    });
    this.notify();
    return this.getState();
  }

  async testAndSwitchIntegrationMode(
    id: string,
    mode: ServiceProviderMode,
    liveEndpointUrl?: string,
  ): Promise<{ state: WorkspaceState; diagnostic: string }> {
    this.assertCanMutate('operator');
    const adapter = this.state.integrations.find((item) => item.id === id);
    if (!adapter) {
      throw new Error(`Integração "${id}" não encontrada.`);
    }

    const url = liveEndpointUrl?.trim() ?? adapter.liveEndpointUrl;
    if (mode !== 'mock' && !/^https?:\/\//i.test(url)) {
      throw new Error('Configure uma URL HTTP/HTTPS válida na página Configurações antes de ativar API Real.');
    }
    const applyUrl = () => {
      this.setServiceUrl(adapter, url);
      if (mode === 'mock') adapter.mode = 'mock';
    };
    const moved = !isSameDestination(adapter.liveEndpointUrl, url);
    if (moved || (adapter.mode === 'live' && mode === 'mock')) {
      await this.runMaintenance(id, mode === 'mock' ? applyUrl : () => undefined);
    } else if (mode === 'mock') {
      applyUrl();
    }

    if (mode === 'mock') {
      adapter.status = this.state.context.nodeAvailable ? 'connected' : 'stale';
      adapter.lastHeartbeatAt = new Date().toISOString();
      adapter.lastLiveCheckMessage = 'Operando via simulador determinístico de contratos v1.';
      this.addAudit({
        eventType: 'integration.registered',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: adapter.id,
        outcome: 'success',
        detail: `Integração "${adapter.name}" alternada para modo Simulador Mock.`,
      });
      this.notify();
      return { state: this.getState(), diagnostic: adapter.lastLiveCheckMessage };
    }

    const startedAt = Date.now();
    try {
      const request =
        adapter.kind === 'mikrotik-rest' || adapter.kind === 'opnsense-api'
          ? gatewayStatusRequest(adapter.kind, url, moved ? {} : this.getCredential(adapter))
          : { url, headers: undefined };
      const res = await boundedFetchJson(request.url, { headers: request.headers, timeoutMs: adapter.timeoutMs || 5000 });
      const latencyMs = Math.max(1, Date.now() - startedAt);
      if (!res.ok) {
        if (moved) {
          adapter.status = 'unavailable';
          adapter.lastLatencyMs = undefined;
          adapter.lastLiveCheckMessage = `Endpoint respondeu HTTP ${res.status}; credencial e endpoint anteriores foram mantidos.`;
        } else {
          applyUrl();
        }
      } else {
        applyUrl();
      }
      adapter.mode = 'live';
      adapter.status = res.ok ? 'connected' : 'unavailable';
      adapter.lastHeartbeatAt = new Date().toISOString();
      adapter.lastLatencyMs = res.ok ? latencyMs : undefined;
      adapter.lastLiveCheckMessage = res.ok
        ? `Conexão real verificada (HTTP ${res.status} · ${latencyMs} ms) dentro do timeout de 5s.`
        : `Endpoint respondeu HTTP ${res.status}; verifique rota/credenciais em Configurações.`;

      if (res.ok) {
        this.recordAggregatedLatencySample(adapter.lastHeartbeatAt);
      }

      this.addAudit({
        eventType: 'integration.registered',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: adapter.id,
        outcome: res.ok ? 'success' : 'denied',
        detail: `Integração "${adapter.name}" configurada para API Real (${url}): ${adapter.lastLiveCheckMessage}`,
      });
      this.notify();
      return { state: this.getState(), diagnostic: adapter.lastLiveCheckMessage };
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'Falha de rede ao alcançar endpoint real.';
      adapter.mode = 'live';
      adapter.status = 'unavailable';
      adapter.lastLatencyMs = undefined;
      adapter.lastLiveCheckMessage = `${reason} (Mantido em modo API Real sem interromper o gateway.)`;
      this.addAudit({
        eventType: 'integration.registered',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: adapter.id,
        outcome: 'denied',
        detail: `Teste de conexão real para "${adapter.name}" falhou: ${reason}`,
      });
      this.notify();
      return { state: this.getState(), diagnostic: adapter.lastLiveCheckMessage };
    }
  }

  registerManualIntegration(input: {
    id: string;
    name: string;
    domain: IntegrationAdapter['domain'];
    kind: string;
    liveEndpointUrl: string;
    siteId?: string;
    mode?: ServiceProviderMode;
    modelName?: string;
    boardInfo?: IntegrationAdapter['boardInfo'];
    username?: string;
    secret?: string;
    configMetadata?: Record<string, string>;
  }): WorkspaceState {
    this.assertCanMutate('operator');
    const cleanId = input.id.trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-');
    if (!cleanId || !input.name.trim()) {
      throw new Error('ID e nome do serviço são obrigatórios.');
    }
    if (this.state.integrations.some((i) => i.id === cleanId)) {
      throw new Error(`Serviço "${cleanId}" já está cadastrado (use outro ID único).`);
    }

    if (input.configMetadata) {
      for (const key of Object.keys(input.configMetadata)) {
        if (SECRET_FIELD_PATTERN.test(key)) {
          this.state.metrics.authorizationDeniedTotal += 1;
          this.addAudit({
            eventType: 'authorization.denied',
            actor: this.currentActor().actor,
            role: this.currentActor().role,
            targetId: cleanId,
            outcome: 'denied',
            detail: `Registro rejeitado: campo sensível "${key}" não é permitido nos metadados da integração.`,
          });
          this.notify();
          throw new Error(
            `Campo proibido "${key}": credenciais não são aceitas em metadados públicos; utilize o campo de cofre do servidor.`,
          );
        }
      }
    }

    const endpoint = input.liveEndpointUrl.trim();
    const initialMode: ServiceProviderMode = input.mode ?? 'mock';
    if (initialMode === 'live' && (!endpoint || !/^https?:\/\//i.test(endpoint))) {
      throw new Error('Para iniciar em modo API Real, informe uma URL HTTP/HTTPS válida.');
    }

    const capabilities: IntegrationAdapter['capabilities'] =
      input.kind === 'pihole-v6' || input.kind === 'adguard-home' || input.kind === 'technitium-dns'
        ? ['health_check', 'read_events', 'read_configuration', 'write_configuration']
        : input.kind === 'openwrt-rpcd' || input.kind === 'opnsense-api' || input.kind === 'mikrotik-rest'
          ? ['discover', 'health_check', 'read_events', 'execute_action', 'verify_action']
          : input.domain === 'gateway'
            ? ['discover', 'health_check']
            : input.kind === 'ollama-http' || input.domain === 'ai_runtime'
              ? ['health_check']
              : ['health_check', 'read_events'];

    const protocolVersion =
      input.domain === 'gateway'
        ? 'openshield.gateway.v1'
        : input.domain === 'ai_runtime'
          ? 'openshield.ai.v1'
          : 'openshield.adapter.v1';

    const descriptionMap: Record<string, string> = {
      'openwrt-rpcd': 'Conector de gateway OpenWrt fora do caminho de pacotes (rpcd/ubus ou Node FastAPI).',
      'opnsense-api': 'Firewall/roteador OPNsense com monitoramento de perímetro e regras via API.',
      'mikrotik-rest': 'Roteador MikroTik (RouterOS v7) com bloqueios de firewall via API REST.',
      'wireguard-vpn': 'VPN WireGuard (wg-easy / Tailscale) para acompanhamento de túneis e peers remotos.',
      'nginx-proxy-manager': 'Proxy reverso local com gerenciamento de certificados TLS e acesso interno.',
      'pihole-v6': 'Servidor Pi-hole para telemetria DNS, bloqueio de rastreadores e sincronização de listas.',
      'adguard-home': 'AdGuard Home para filtragem DNS de anúncios, rastreadores e controle de consultas.',
      'technitium-dns': 'Servidor DNS autoritativo e recursivo Technitium com DoH/DoT e bloqueio local.',
      'suricata-eve': 'Sensor IDS Suricata via protocolo EVE JSON para detecção de ameaças na LAN.',
      'zeek-json': 'Coletor Zeek para metadados comportamentais de sessões, TLS e fluxos.',
      'wazuh-api': 'Plataforma SIEM/HIDS Wazuh para integridade de arquivos, logs e alertas nos hosts.',
      'crowdsec-lapi': 'Feed CrowdSec LAPI para correlação de reputação e indicadores maliciosos.',
      'home-assistant': 'Hub Home Assistant para inventário IoT residencial, presença e automações.',
      'uptime-kuma': 'Monitor de disponibilidade Uptime Kuma para checagem de serviços e endpoints locais.',
      'netdata-agent': 'Agente Netdata / Prometheus para telemetria em tempo real de hosts e largura de banda.',
      'ollama-http': 'Runtime local-first Ollama para análise de incidentes sem saída de dados.',
    };

    const newAdapter: IntegrationAdapter = {
      id: cleanId,
      name: input.name.trim(),
      domain: input.domain,
      kind: input.kind.trim() || 'custom-http',
      description:
        descriptionMap[input.kind] ||
        'Serviço adicionado pelo usuário com contrato openshield.adapter.v1.',
      protocolVersion,
      mode: initialMode,
      liveEndpointUrl: endpoint,
      timeoutMs: 5000,
      status: 'connected',
      lastHeartbeatAt: new Date().toISOString(),
      capabilities,
      outboxQueueCount: 0,
      outboxCapacity: 10000,
      siteId: input.siteId?.trim() || this.state.context.activeSiteId,
      modelName: input.modelName?.trim() || undefined,
      boardInfo: input.boardInfo,
      lastLiveCheckMessage: endpoint
        ? initialMode === 'live'
          ? 'Configurado em modo API Real (pronto para sincronizar).'
          : 'Salvo em Simulador Mock (URL já preenchida para alternar quando desejar).'
        : 'Salvo em Simulador Mock (URL pendente de preenchimento).',
    };

    if (input.username || input.secret) {
      this.persistence.setServiceCredential(
        cleanId,
        (input.username ?? '').trim(),
        input.secret ?? '',
      );
    }

    this.state.integrations.push(newAdapter);
    this.addAudit({
      eventType: 'integration.registered',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: cleanId,
      outcome: 'success',
      detail: `Serviço "${newAdapter.name}" (${newAdapter.kind}) adicionado no site ${newAdapter.siteId}.`,
    });
    this.notify();
    return this.getState();
  }
}
