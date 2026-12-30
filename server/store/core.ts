import { AsyncLocalStorage } from 'node:async_hooks';
import crypto from 'node:crypto';
import type {
  AiUsageRecord,
  AuditEntry,
  EnvSecretStatus,
  IntegrationAdapter,
  LatencySample,
  SimulatedRole,
  WorkspaceState,
} from '../../src/types/openshield.ts';
import { type Credential, publicTarget, resolveCredential } from '../credentials.ts';
import { SqlitePersistence } from '../persistence.ts';

/** State, audit trail, permissions and credentials shared by every part of the store. */
export abstract class StoreCore {
  protected persistence: SqlitePersistence;
  protected state!: WorkspaceState;
  protected listeners: Set<() => void> = new Set();
  protected periodicSyncInFlight = false;
  protected removalsInFlight = new Map<string, Promise<void>>();
  protected appliesInFlight = new Set<{ executionId: string }>();
  protected reservedTargets = new Set<string>();
  protected maintenanceActive = false;
  protected maintenanceRuns = 0;
  protected authContextStorage = new AsyncLocalStorage<{ username: string; role: SimulatedRole }>();

  constructor(persistence?: SqlitePersistence) {
    this.persistence = persistence ?? new SqlitePersistence();
  }

  protected recordAggregatedLatencySample(nowIso = new Date().toISOString()): void {
    const measured = this.state.integrations
      .filter(
        (i) =>
          i.domain !== 'ai_runtime' &&
          i.status === 'connected' &&
          typeof i.lastLatencyMs === 'number' &&
          Number.isFinite(i.lastLatencyMs),
      )
      .map((i) => i.lastLatencyMs as number);

    if (measured.length === 0) {
      return;
    }

    const avgLatencyMs = Math.round(
      measured.reduce((sum, v) => sum + v, 0) / measured.length,
    );
    const sample: LatencySample = {
      timestamp: nowIso,
      avgLatencyMs,
      minLatencyMs: Math.min(...measured),
      maxLatencyMs: Math.max(...measured),
      measuredCount: measured.length,
    };

    const cutoffMs = Date.now() - 24 * 60 * 60 * 1000;
    const history = (this.state.latencyHistory ?? []).filter(
      (entry) => Date.parse(entry.timestamp) >= cutoffMs,
    );
    history.push(sample);
    if (history.length > 288) {
      history.splice(0, history.length - 288);
    }
    this.state.latencyHistory = history;
  }

  protected recordAiUsage(entry: Omit<AiUsageRecord, 'id' | 'timestamp'>, timestamp?: string): void {
    this.state.aiUsageHistory ??= [];
    this.state.aiUsageHistory.unshift({
      id: `ai-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: timestamp ?? new Date().toISOString(),
      ...entry,
    });
    if (this.state.aiUsageHistory.length > 100) {
      this.state.aiUsageHistory.length = 100;
    }
  }

  subscribe(listener: () => void): () => void {
    // Keeps the subscriber's own role. Without this, it would run with the role of whoever made the change.
    const bound = AsyncLocalStorage.bind(listener);
    this.listeners.add(bound);
    return () => {
      this.listeners.delete(bound);
    };
  }

  protected notify(): void {
    this.persistence.saveSnapshot(this.state);
    for (const listener of this.listeners) {
      listener();
    }
  }

  /** The only way to get a service credential, so that it always matches the service's current URL. */
  protected getCredential(service: IntegrationAdapter | string): Credential {
    const id = typeof service === 'string' ? service : service.id;
    const adapter = this.state.integrations.find((i) => i.id === id);
    // A running operation may hold a service that a restore has replaced.
    if (!adapter || (typeof service !== 'string' && adapter !== service)) return {};
    return resolveCredential(adapter.kind, adapter.liveEndpointUrl, this.persistence.getServiceCredential(id));
  }

  getState(): WorkspaceState {
    const cloned = structuredClone(this.state);
    cloned.integrations = cloned.integrations.map((adapter) => {
      const credential = this.getCredential(adapter.id);
      return {
        ...adapter,
        hasCredential: Boolean(credential.secret),
        usernameHint: credential.username || adapter.usernameHint,
      };
    });
    const isAuditor = this.currentActor().role === 'auditor';
    cloned.notifications = (cloned.notifications ?? []).map((dest) => {
      const stored = this.persistence.getServiceCredential(`notif:${dest.id}`);
      return {
        ...dest,
        target: isAuditor ? publicTarget(dest) : dest.target,
        hasSecret: Boolean(stored?.secret),
        usernameHint: stored?.username || dest.usernameHint,
      };
    });
    return cloned;
  }

  getEnvStatus(): EnvSecretStatus[] {
    const check = (key: string, label: string, scope: string): EnvSecretStatus => {
      const val = process.env[key];
      const configured = Boolean(val && val.trim() !== '' && val !== 'MY_GEMINI_API_KEY');
      return { key, label, scope, configured };
    };

    return [
      check('OPENSHIELD_OPENWRT_URL', 'URL rpcd/ubus OpenWrt (Fallback)', 'Gateway OpenWrt'),
      check('OPENSHIELD_OPENWRT_USERNAME', 'Usuário RPC OpenWrt (Fallback)', 'Gateway OpenWrt'),
      check('OPENSHIELD_OPENWRT_PASSWORD', 'Senha RPC OpenWrt (Fallback)', 'Gateway OpenWrt'),
      check('OPENSHIELD_PIHOLE_PASSWORD', 'Senha Pi-hole (Fallback)', 'Pi-hole DNS'),
      check('OPENSHIELD_OLLAMA_URL', 'Endpoint Runtime Ollama (Fallback)', 'IA Local-First'),
      check('GEMINI_API_KEY', 'Chave Gemini (Opcional Nuvem)', 'IA Segunda Opinião'),
    ];
  }

  queryAuditLog(filters: {
    eventType?: string;
    category?: string;
    from?: string;
    to?: string;
    outcome?: string;
    search?: string;
    limit?: number;
  }) {
    return this.persistence.queryAudit(filters);
  }

  recordHttpRequest(): void {
    this.state.metrics.httpRequestsTotal += 1;
  }

  protected addAudit(entry: Omit<AuditEntry, 'id' | 'timestamp' | 'profile'>): void {
    const record: AuditEntry = {
      id: `aud-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: new Date().toISOString(),
      profile: this.state.context.profile,
      ...entry,
    };
    this.persistence.appendAudit(record);
    this.state.auditLog.unshift(record);
    if (this.state.auditLog.length > 250) {
      this.state.auditLog.length = 250;
    }
  }

  getPersistence(): SqlitePersistence {
    return this.persistence;
  }

  runWithAuthUser<T>(user: { username: string; role: SimulatedRole } | null, fn: () => T): T {
    if (!user) return fn();
    return this.authContextStorage.run(user, fn);
  }

  recordAuthEvent(input: {
    eventType: 'auth.login' | 'auth.logout' | 'auth.user_updated';
    actor: string;
    role: string;
    targetId: string;
    outcome: AuditEntry['outcome'];
    detail: string;
  }): void {
    this.addAudit(input);
    this.notify();
  }

  protected currentActor(): { actor: string; role: string } {
    const authUser = this.authContextStorage.getStore();
    if (authUser) {
      return {
        actor: `${authUser.username} (Sessão)`,
        role: authUser.role,
      };
    }
    if (this.state.context.profile === 'residential') {
      return { actor: 'lan-residencial-local', role: 'residencial-sem-auth' };
    }
    const roleMap = {
      admin: 'ana.silva@escritorio (Admin)',
      operator: 'carlos.netops@escritorio (Operador)',
      auditor: 'compliance.audit@escritorio (Auditor)',
    };
    return {
      actor: roleMap[this.state.context.simulatedRole],
      role: this.state.context.simulatedRole,
    };
  }

  assertCanMutate(required: 'operator' | 'admin' | 'policy_admin'): void {
    const authUser = this.authContextStorage.getStore();
    if (authUser) {
      const role = authUser.role;
      if (role === 'auditor') {
        throw new Error('Permissão negada (RBAC): o papel Auditor possui acesso somente leitura.');
      }
      if (required === 'policy_admin' && role !== 'admin') {
        throw new Error(
          'Permissão negada (RBAC): apenas o papel Administrador pode alterar políticas de autonomia ou aprovar ações L3.',
        );
      }
      if (required === 'admin' && role !== 'admin') {
        throw new Error('Permissão negada (RBAC): esta operação exige o papel Administrador.');
      }
      return;
    }

    if (this.state.context.profile === 'residential') {
      return;
    }
    const role = this.state.context.simulatedRole;
    if (role === 'auditor') {
      throw new Error('Permissão negada (RBAC): o papel Auditor possui acesso somente leitura.');
    }
    if (required === 'policy_admin' && role !== 'admin') {
      throw new Error(
        'Permissão negada (RBAC): apenas o papel Administrador pode alterar políticas de autonomia ou aprovar ações L3.',
      );
    }
    if (required === 'admin' && role !== 'admin') {
      throw new Error('Permissão negada (RBAC): esta operação exige o papel Administrador.');
    }
  }

  protected forgetCredential(credentialId: string, owner: { name: string; usernameHint?: string }): void {
    owner.usernameHint = undefined;
    if (!this.persistence.getServiceCredential(credentialId)) return;
    this.persistence.deleteServiceCredential(credentialId);
    this.addAudit({
      eventType: 'credentials.updated',
      ...this.currentActor(),
      targetId: credentialId,
      outcome: 'success',
      detail: `Credencial salva de "${owner.name}" apagada porque o destino mudou.`,
    });
  }

  renderPrometheusMetrics(): string {
    const m = this.state.metrics;
    return [
      '# HELP openshield_http_requests_total Total de requisições HTTP processadas pelo BFF/Node.',
      '# TYPE openshield_http_requests_total counter',
      `openshield_http_requests_total ${m.httpRequestsTotal}`,
      '# HELP openshield_events_ingested_total Total de eventos normalizados openshield.event.v1 ingeridos.',
      '# TYPE openshield_events_ingested_total counter',
      `openshield_events_ingested_total ${m.eventsIngestedTotal}`,
      '# HELP openshield_gateway_connections_total Total de handshakes openshield.gateway.v1 aceitos.',
      '# TYPE openshield_gateway_connections_total counter',
      `openshield_gateway_connections_total ${m.gatewayConnectionsTotal}`,
      '# HELP openshield_gateway_heartbeats_total Total de heartbeats de presença recebidos.',
      '# TYPE openshield_gateway_heartbeats_total counter',
      `openshield_gateway_heartbeats_total ${m.gatewayHeartbeatsTotal}`,
      '# HELP openshield_authorization_denied_total Tentativas bloqueadas por proveniência inválida ou política.',
      '# TYPE openshield_authorization_denied_total counter',
      `openshield_authorization_denied_total ${m.authorizationDeniedTotal}`,
      '# HELP openshield_connector_outbox_pending Eventos pendentes no spool SQLite do conector.',
      '# TYPE openshield_connector_outbox_pending gauge',
      `openshield_connector_outbox_pending ${m.outboxPendingTotal}`,
    ].join('\n');
  }
}
