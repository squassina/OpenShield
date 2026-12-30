import crypto from 'node:crypto';
import type {
  AiSensitivityConfig,
  AutonomyLevel,
  DnsInsight,
  IntegrationAdapter,
  NetworkDevice,
  OpenShieldEventV1,
  OperatingContext,
  PolicyRule,
  WorkspaceState,
} from '../../src/types/openshield.ts';
import { isSameDestination } from '../credentials.ts';
import { createDemoState } from './demoState.ts';
import { IncidentStore } from './incidents.ts';
import { createInitialState } from './initialState.ts';
import { DEFAULT_PERIODIC_SYNC } from './shared.ts';

/** Settings, sites, backup, demo data and reset. */
export abstract class WorkspaceStore extends IncidentStore {
  updateContext(patch: Partial<OperatingContext>): WorkspaceState {
    if (patch.simulatedRole) {
      const authUser = this.authContextStorage.getStore();
      if (authUser && authUser.role !== 'admin') {
        throw new Error(
          'Permissão negada (RBAC): apenas Administradores autenticados podem alternar o papel RBAC.',
        );
      }
      if (patch.simulatedRole !== this.state.context.simulatedRole) {
        this.state.context.simulatedRole = patch.simulatedRole;
      }
    }

    if (patch.profile && patch.profile !== this.state.context.profile) {
      this.state.context.profile = patch.profile;
      this.state.context.activeSiteId =
        patch.profile === 'residential' ? 'site-home' : 'site-office-sp';
      this.addAudit({
        eventType: 'context.updated',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: this.state.context.activeSiteId,
        outcome: 'success',
        detail:
          patch.profile === 'residential'
            ? 'Perfil alternado para Residencial (acesso LAN confiável sem credenciais de API).'
            : 'Perfil alternado para Pequeno Escritório (RBAC simulado e multi-site ativados).',
      });
    }

    if (patch.activeSiteId) {
      this.state.context.activeSiteId = patch.activeSiteId;
    }

    if (typeof patch.cloudAiOptIn === 'boolean') {
      this.assertCanMutate('operator');
      this.state.context.cloudAiOptIn = patch.cloudAiOptIn;
      this.addAudit({
        eventType: 'context.updated',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: 'ai-privacy-gateway',
        outcome: 'success',
        detail: patch.cloudAiOptIn
          ? 'Opt-in explícito de segunda opinião via IA em nuvem (sanitizada) habilitado.'
          : 'Segunda opinião via IA em nuvem desabilitada; operando exclusivamente em modo local-first.',
      });
    }

    if (patch.globalAutonomy) {
      this.assertCanMutate('policy_admin');
      if (this.state.context.killSwitchActive && patch.globalAutonomy !== 'L0') {
        throw new Error(
          'Kill Switch ativo: desative a parada de emergência antes de elevar o nível de autonomia.',
        );
      }
      this.state.context.globalAutonomy = patch.globalAutonomy;
      this.addAudit({
        eventType: 'context.updated',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: 'autonomy-ceiling',
        outcome: 'success',
        detail: `Teto global de autonomia ajustado para ${patch.globalAutonomy}.`,
      });
    }

    if (patch.aiSensitivity) {
      this.assertCanMutate('operator');
      const raw = patch.aiSensitivity;
      const sanitized: AiSensitivityConfig = {
        preset:
          raw.preset === 'conservador' ||
          raw.preset === 'balanceado' ||
          raw.preset === 'agressivo' ||
          raw.preset === 'customizado'
            ? raw.preset
            : 'customizado',
        minRiskScoreAlert: Math.max(20, Math.min(95, Math.round(Number(raw.minRiskScoreAlert) || 50))),
        dnsBurstThresholdPerMin: Math.max(
          10,
          Math.min(1000, Math.round(Number(raw.dnsBurstThresholdPerMin) || 120)),
        ),
        latencySpikeFactor: Math.max(
          1.2,
          Math.min(10, Math.round((Number(raw.latencySpikeFactor) || 2.5) * 10) / 10),
        ),
        flagLowSeverityEvents: Boolean(raw.flagLowSeverityEvents),
      };
      this.state.context.aiSensitivity = sanitized;
      this.addAudit({
        eventType: 'context.updated',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: 'ai-anomaly-sensitivity',
        outcome: 'success',
        detail: `Sensibilidade IA atualizada (${sanitized.preset}): score>=${sanitized.minRiskScoreAlert}, rajada DNS>=${sanitized.dnsBurstThresholdPerMin}/min, latência>=${sanitized.latencySpikeFactor}x, severidade baixa=${sanitized.flagLowSeverityEvents ? 'ativa' : 'inativa'}.`,
      });
    }

    if (patch.periodicSync) {
      this.assertCanMutate('operator');
      const raw = patch.periodicSync;
      const intervalSeconds = Math.max(
        15,
        Math.min(3600, Math.round(Number(raw.intervalSeconds) || 60)),
      );
      const enabled = Boolean(raw.enabled);
      const prev = this.state.context.periodicSync ?? { ...DEFAULT_PERIODIC_SYNC };
      this.state.context.periodicSync = {
        ...prev,
        enabled,
        intervalSeconds,
        nextRunAt: enabled
          ? new Date(Date.now() + intervalSeconds * 1000).toISOString()
          : undefined,
      };
      this.addAudit({
        eventType: 'context.updated',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: 'periodic-sync-timer',
        outcome: 'success',
        detail: enabled
          ? `Sincronização periódica ativada a cada ${intervalSeconds}s.`
          : `Sincronização periódica pausada (intervalo configurado: ${intervalSeconds}s).`,
      });
    }

    if (typeof patch.persistentUciFirewall === 'boolean') {
      this.assertCanMutate('policy_admin');
      this.state.context.persistentUciFirewall = patch.persistentUciFirewall;
      this.addAudit({
        eventType: 'context.updated',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: 'firewall-uci-persistence',
        outcome: 'success',
        detail: patch.persistentUciFirewall
          ? 'Persistência UCI no OpenWrt (/etc/config/firewall) habilitada além da tabela inet openshield.'
          : 'Persistência UCI desabilitada (somente tabela volátil inet openshield com reconciliação pós-reboot).',
      });
    }

    this.notify();
    return this.getState();
  }

  toggleNodeOutage(nodeAvailable: boolean): WorkspaceState {
    this.assertCanMutate('operator');
    this.state.context.nodeAvailable = nodeAvailable;
    this.state.context.gatewayForwardingActive = true;

    const gateways = this.state.integrations.filter((i) => i.domain === 'gateway');
    const primaryTargetId = gateways[0]?.id ?? 'openshield-gateway';

    if (!nodeAvailable) {
      for (const gw of gateways) {
        gw.status = 'stale';
      }
      for (let idx = 0; idx < 3; idx += 1) {
        const queuedEv: OpenShieldEventV1 = {
          eventId: `ev-${crypto.randomUUID().slice(0, 8)}`,
          schemaVersion: 'openshield.event.v1',
          occurredAt: new Date().toISOString(),
          sourceIntegrationId: primaryTargetId,
          eventType: 'gateway.health',
          severity: 'info',
          dataSource: 'mock',
          summary:
            'Heartbeat persistido no spool SQLite local enquanto OpenShield Node está offline.',
          payload: {
            forwardingActive: true,
            bufferedDuringOutage: true,
            sequence: idx + 1,
          },
        };
        this.persistence.enqueueOutbox(queuedEv);
      }
      const pending = this.persistence.outboxCount();
      for (const gw of gateways) gw.outboxQueueCount = pending;
      this.state.metrics.outboxPendingTotal = pending;

      this.addAudit({
        eventType: 'gateway.connected',
        actor: 'gateway-connector-agent',
        role: 'connector',
        targetId: primaryTargetId,
        outcome: 'simulated',
        detail:
          'Simulação de indisponibilidade do Node iniciada. O gateway continua roteando pacotes e o conector grava eventos no spool SQLite.',
      });
    } else {
      const queuedList = this.persistence.listOutbox();
      let drainedCount = 0;
      for (const queued of queuedList) {
        if (this.persistence.persistEvent(queued)) {
          this.state.events.unshift(queued);
          this.state.metrics.eventsIngestedTotal += 1;
          drainedCount += 1;
        }
      }
      this.persistence.clearOutbox();
      if (this.state.events.length > 100) {
        this.state.events.length = 100;
      }
      for (const gw of gateways) {
        gw.status = 'connected';
        gw.lastHeartbeatAt = new Date().toISOString();
        gw.outboxQueueCount = 0;
      }
      this.state.metrics.outboxPendingTotal = 0;
      this.state.metrics.gatewayHeartbeatsTotal += 1;
      this.addAudit({
        eventType: 'gateway.connected',
        actor: 'gateway-connector-agent',
        role: 'connector',
        targetId: primaryTargetId,
        outcome: 'success',
        detail: `Node reconectado: ${drainedCount} evento(s) drenados do spool SQLite com verificação idempotente.`,
      });
    }

    this.notify();
    return this.getState();
  }

  addSite(input: { name: string; profile: OperatingContext['profile'] }): WorkspaceState {
    this.assertCanMutate('operator');
    const name = input.name.trim();
    if (!name) {
      throw new Error('Nome do site ou rede é obrigatório.');
    }
    const id = `site-${name.toLowerCase().replace(/[^a-z0-9]/g, '-').slice(0, 20)}-${crypto.randomUUID().slice(0, 4)}`;
    this.state.context.sites.push({ id, name, profile: input.profile });
    this.addAudit({
      eventType: 'site.added',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: id,
      outcome: 'success',
      detail: `Site "${name}" (${input.profile === 'residential' ? 'Residencial' : 'Escritório'}) adicionado.`,
    });
    this.notify();
    return this.getState();
  }

  removeSite(siteId: string): WorkspaceState {
    this.assertCanMutate('operator');
    const target = this.state.context.sites.find((s) => s.id === siteId);
    if (!target) {
      throw new Error(`Site "${siteId}" não encontrado.`);
    }
    if (this.state.context.activeSiteId === siteId) {
      throw new Error('Não é possível remover o site atualmente selecionado como ativo.');
    }
    const sameProfileCount = this.state.context.sites.filter(
      (s) => s.profile === target.profile,
    ).length;
    if (sameProfileCount <= 1) {
      throw new Error('Cada perfil precisa manter pelo menos um site configurado.');
    }
    const integrations = this.state.integrations.filter((i) => i.siteId === siteId);
    if (integrations.length > 0) {
      throw new Error(
        `O site "${target.name}" ainda tem integrações: ${integrations.map((i) => i.name).join(', ')}. Mova ou remova cada uma antes de remover o site.`,
      );
    }
    this.state.context.sites = this.state.context.sites.filter((s) => s.id !== siteId);
    this.addAudit({
      eventType: 'site.removed',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: siteId,
      outcome: 'success',
      detail: `Site "${target.name}" removido da configuração multi-site.`,
    });
    this.notify();
    return this.getState();
  }

  exportSanitizedBackup(): {
    version: 'openshield.backup.v1';
    exportedAt: string;
    context: {
      profile: OperatingContext['profile'];
      globalAutonomy: AutonomyLevel;
      cloudAiOptIn: boolean;
      activeSiteId: string;
      sites: OperatingContext['sites'];
    };
    integrations: Array<Omit<IntegrationAdapter, 'hasCredential' | 'usernameHint'>>;
    devices: NetworkDevice[];
    policies: PolicyRule[];
    dnsInsights: DnsInsight[];
  } {
    const cleanIntegrations = this.state.integrations.map(
      ({ hasCredential: _hc, usernameHint: _uh, ...rest }) => rest,
    );
    return {
      version: 'openshield.backup.v1',
      exportedAt: new Date().toISOString(),
      context: {
        profile: this.state.context.profile,
        globalAutonomy: this.state.context.globalAutonomy,
        cloudAiOptIn: this.state.context.cloudAiOptIn,
        activeSiteId: this.state.context.activeSiteId,
        sites: structuredClone(this.state.context.sites),
      },
      integrations: structuredClone(cleanIntegrations),
      devices: structuredClone(this.state.devices),
      policies: structuredClone(this.state.policies),
      dnsInsights: structuredClone(this.state.dnsInsights),
    };
  }

  async restoreSanitizedBackup(payload: {
    version?: string;
    context?: {
      profile?: OperatingContext['profile'];
      globalAutonomy?: AutonomyLevel;
      cloudAiOptIn?: boolean;
      activeSiteId?: string;
      sites?: OperatingContext['sites'];
    };
    integrations?: Array<Record<string, unknown>>;
    devices?: NetworkDevice[];
    policies?: PolicyRule[];
    dnsInsights?: DnsInsight[];
  }): Promise<WorkspaceState> {
    this.assertCanMutate('admin');
    if (payload.version !== 'openshield.backup.v1') {
      throw new Error('Arquivo de backup inválido: versão esperada openshield.backup.v1.');
    }
    if (!Array.isArray(payload.integrations) || !Array.isArray(payload.devices)) {
      throw new Error('Estrutura de backup inválida: listas de integrações e dispositivos ausentes.');
    }
    return this.runMaintenance(undefined, () => this.applyBackup(payload));
  }

  protected applyBackup(payload: Parameters<WorkspaceStore['restoreSanitizedBackup']>[0]): WorkspaceState {

    if (payload.context?.sites && payload.context.sites.length > 0) {
      this.state.context.sites = payload.context.sites.map((s) => ({
        id: String(s.id),
        name: String(s.name),
        profile: s.profile === 'business' ? 'business' : 'residential',
      }));
    }
    if (payload.context?.profile) {
      this.state.context.profile = payload.context.profile === 'business' ? 'business' : 'residential';
    }
    if (payload.context?.activeSiteId && this.state.context.sites.some((s) => s.id === payload.context?.activeSiteId)) {
      this.state.context.activeSiteId = payload.context.activeSiteId;
    } else if (this.state.context.sites[0]) {
      this.state.context.activeSiteId = this.state.context.sites[0].id;
    }
    if (typeof payload.context?.cloudAiOptIn === 'boolean') {
      this.state.context.cloudAiOptIn = payload.context.cloudAiOptIn;
    }

    const previous = this.state.integrations;
    this.state.integrations = (payload.integrations ?? []).map((raw) => {
      const sanitized: Record<string, unknown> = { ...raw };
      delete sanitized.secret;
      delete sanitized.password;
      delete sanitized.token;
      delete sanitized.apiKey;
      delete sanitized.hasCredential;
      delete sanitized.usernameHint;
      return sanitized as unknown as IntegrationAdapter;
    });
    for (const service of [...previous, ...this.state.integrations]) {
      const before = previous.find((i) => i.id === service.id);
      const after = this.state.integrations.filter((i) => i.id === service.id);
      const kept =
        before !== undefined &&
        after.length > 0 &&
        after.every((i) => isSameDestination(before.liveEndpointUrl, String(i.liveEndpointUrl ?? '')));
      if (!kept) this.forgetCredential(service.id, service);
    }

    this.state.devices = structuredClone(payload.devices ?? []);
    if (Array.isArray(payload.policies) && payload.policies.length > 0) {
      this.state.policies = structuredClone(payload.policies);
    }
    if (Array.isArray(payload.dnsInsights)) {
      this.state.dnsInsights = structuredClone(payload.dnsInsights);
    }

    this.addAudit({
      eventType: 'workspace.restored',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: 'workspace-backup',
      outcome: 'success',
      detail: `Backup sanitizado restaurado (${this.state.integrations.length} serviços, ${this.state.devices.length} dispositivos). Credenciais locais devem ser conferidas se necessário.`,
    });
    this.notify();
    return this.getState();
  }

  async loadDemoScenario(): Promise<WorkspaceState> {
    this.assertCanMutate('operator');
    return this.runMaintenance(undefined, () => this.applyLoadDemoScenario());
  }

  protected applyLoadDemoScenario(): WorkspaceState {
    const demo = createDemoState();
    this.persistence.clearAllCredentials();
    this.persistence.clearEventsStore();
    demo.context.profile = this.state.context.profile;
    demo.context.simulatedRole = this.state.context.simulatedRole;
    demo.context.activeSiteId = this.state.context.activeSiteId;
    this.state = demo;
    for (const ev of this.state.events) {
      this.persistence.persistEvent(ev);
    }
    this.addAudit({
      eventType: 'workspace.demo_loaded',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: 'demo-scenario',
      outcome: 'simulated',
      detail: 'Cenário de demonstração Mock carregado (editável e removível livremente).',
    });
    this.notify();
    return this.getState();
  }

  async resetWorkspace(): Promise<WorkspaceState> {
    this.assertCanMutate('operator');
    return this.runMaintenance(undefined, () => this.applyResetWorkspace());
  }

  protected applyResetWorkspace(): WorkspaceState {
    const clean = createInitialState();
    this.persistence.clearAllCredentials();
    this.persistence.clearEventsStore();
    clean.context.profile = this.state.context.profile;
    clean.context.simulatedRole = this.state.context.simulatedRole;
    clean.context.activeSiteId = this.state.context.activeSiteId;
    this.state = clean;
    this.addAudit({
      eventType: 'workspace.reset',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: 'workspace',
      outcome: 'success',
      detail: 'Inventário de serviços e dispositivos zerado pelo usuário.',
    });
    this.notify();
    return this.getState();
  }
}
