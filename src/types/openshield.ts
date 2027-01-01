export type OperatingProfile = 'residential' | 'business';

export type SimulatedRole = 'admin' | 'operator' | 'auditor';

export type AutonomyLevel = 'L0' | 'L1' | 'L2' | 'L3';

export type AdapterCapability =
  | 'discover'
  | 'health_check'
  | 'read_events'
  | 'read_configuration'
  | 'write_configuration'
  | 'execute_action'
  | 'verify_action';

export type ServiceProviderMode = 'mock' | 'live';

export type IntegrationDomain =
  | 'gateway'
  | 'ids'
  | 'analytics'
  | 'dns'
  | 'threat_intel'
  | 'ai_runtime';

export type IntegrationStatus = 'connected' | 'stale' | 'unavailable';

export interface IntegrationAdapter {
  id: string;
  name: string;
  domain: IntegrationDomain;
  kind: string;
  description: string;
  protocolVersion: string;
  mode: ServiceProviderMode;
  liveEndpointUrl: string;
  timeoutMs: number;
  status: IntegrationStatus;
  lastHeartbeatAt: string;
  lastSyncedAt?: string;
  lastLatencyMs?: number;
  capabilities: AdapterCapability[];
  outboxQueueCount: number;
  outboxCapacity: number;
  siteId: string;
  hasCredential?: boolean;
  usernameHint?: string;
  modelName?: string;
  boardInfo?: {
    model: string;
    firmware: string;
    interfaces: string[];
  };
  lastLiveCheckMessage?: string;
}

export type EventSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface OpenShieldEventV1 {
  eventId: string;
  schemaVersion: 'openshield.event.v1';
  occurredAt: string;
  sourceIntegrationId: string;
  eventType:
    | 'gateway.discovery'
    | 'gateway.health'
    | 'ids.alert'
    | 'zeek.connection'
    | 'dns.query'
    | 'threat.ioc'
    | 'router.access_attempt';
  severity: EventSeverity;
  deviceId?: string;
  dataSource?: 'mock' | 'live';
  summary: string;
  payload: Record<string, unknown>;
}

export interface NetworkDevice {
  id: string;
  hostname: string;
  ip: string;
  mac: string;
  vendor: string;
  interfaceName: string;
  segment: string;
  siteId: string;
  /** When discovery at each site last listed this device. */
  listedAt?: Record<string, string>;
  /** The services whose sync ever listed this device. */
  listedBy?: string[];
  /** When each gateway last listed this device as live. */
  liveOn?: Record<string, string>;
  /**
   * The addresses that a gateway gave for this device without seeing it live, by gateway.
   * `ips` tells since when the gateway gives each address.
   */
  remembered?: Record<string, { siteId: string; at: string; ips: Record<string, string> }>;
  /** The addresses that discovery listed for this device in the last days, by site. */
  addresses?: Array<{ siteId: string; ip: string; firstAt: string; lastAt: string }>;
  riskScore: number;
  status: 'nominal' | 'attention' | 'isolated';
  lastSeenAt: string;
  dnsQueries24h: number;
  blockedQueries24h: number;
  deviceType: 'router' | 'workstation' | 'mobile' | 'iot' | 'server';
}

export interface DnsInsight {
  id: string;
  domain: string;
  category: 'Telemetria & Rastreador' | 'Suspeito / DGA' | 'Nuvem Corporativa' | 'Serviço Local';
  classification: 'tracker' | 'suspicious' | 'benign';
  deviceId: string;
  deviceHostname: string;
  deviceIp?: string;
  /** Absent for entries added by hand or saved by older versions. */
  siteId?: string;
  queriesCount: number;
  blockedCount: number;
  listStatus: 'monitored' | 'blocked' | 'allowed';
  lastQueriedAt: string;
}

export interface IncidentTimelineStep {
  timestamp: string;
  sourceIntegrationId: string;
  eventId: string;
  description: string;
  severity: EventSeverity;
}

export interface AiInvestigation {
  provider: 'local-ollama-mock' | 'local-ollama-live' | 'gemini-sanitized';
  modelVersion: string;
  promptTemplateVersion: string;
  generatedAt: string;
  confidence: 'alta' | 'média' | 'baixa';
  observedFacts: string[];
  inferredHypotheses: string[];
  recommendedSteps: string[];
  sanitizedPayloadPreview?: string;
  promptInjectionGuardNote: string;
}

export interface Incident {
  id: string;
  title: string;
  summary: string;
  severity: EventSeverity;
  status: 'open' | 'investigating' | 'contained' | 'resolved' | 'false_positive';
  riskScore: number;
  riskFactors: string[];
  deviceId: string;
  deviceHostname: string;
  /** The source address, when it is not the address of the known device in `deviceId`. */
  srcIp?: string;
  /** The address of the last alert from the known device in `deviceId`. Its event can leave the recent list. */
  lastSourceIp?: string;
  /** Set when the device is removed, to recognize it if it is discovered again under another ID. */
  removedDeviceMac?: string;
  siteId: string;
  dataSource?: 'mock' | 'live';
  eventIds: string[];
  timeline: IncidentTimelineStep[];
  recommendedPolicyId: string;
  recommendedAction: string;
  investigation: AiInvestigation;
}

export interface PolicyRule {
  id: string;
  name: string;
  description: string;
  eventPattern: string;
  maxAutonomyLevel: AutonomyLevel;
  maxScope: string;
  defaultTtlSeconds: number;
  rollbackSupported: boolean;
  enabled: boolean;
}

export interface GatewayEnforcementDetail {
  gatewayId: string;
  gatewayName: string;
  enforcementMode: 'live' | 'simulated';
  ruleRef?: string;
  /** Only `rolled_back` confirms removal. */
  status: 'pending' | 'applied' | 'reconciled' | 'rolled_back' | 'failed';
  /** DNS only. Missing on older blocks, where the creator of the rule is unknown. */
  ruleCreated?: boolean;
  detail: string;
  /** The rule was applied, but with this limit. */
  warning?: string;
}

export interface ActionExecution {
  id: string;
  incidentId: string;
  /** Where the block was applied. The incident can move to another site later. */
  siteId?: string;
  policyId: string;
  targetLabel: string;
  targetDomain?: string;
  targetIp?: string;
  targetSegment?: string;
  enforcementMode?: 'live' | 'simulated';
  ruleRef?: string;
  gatewayResults?: GatewayEnforcementDetail[];
  reconciledAt?: string;
  persistentUci?: boolean;
  actionType: 'dns_block_domain' | 'nftables_temp_drop' | 'isolate_iot_segment' | 'dry_run_only';
  autonomyLevel: AutonomyLevel;
  status:
    | 'dry_run'
    | 'awaiting_approval'
    | 'applying'
    | 'active'
    | 'verified'
    | 'removal_pending'
    | 'expired'
    | 'rolled_back'
    | 'aborted_kill_switch';
  removalReason?: 'expired' | 'rolled_back' | 'aborted_kill_switch' | 'apply_failed';
  removalAttempts?: number;
  nextRemovalAt?: string;
  manuallyClosedBy?: string;
  ttlSeconds: number;
  expiresAt: string | null;
  executedBy: string;
  verificationDetail: string;
  rollbackAvailable: boolean;
  createdAt: string;
}

export interface AuditEntry {
  id: string;
  timestamp: string;
  eventType:
    | 'integration.registered'
    | 'integration.removed'
    | 'integration.synced'
    | 'credentials.updated'
    | 'device.added'
    | 'device.updated'
    | 'device.removed'
    | 'dns.added'
    | 'dns.list_updated'
    | 'site.added'
    | 'site.removed'
    | 'workspace.demo_loaded'
    | 'workspace.reset'
    | 'workspace.restored'
    | 'gateway.connected'
    | 'event.ingested'
    | 'authorization.denied'
    | 'ai.investigated'
    | 'action.proposed'
    | 'action.approved'
    | 'action.executed'
    | 'action.verified'
    | 'action.expired'
    | 'action.rolled_back'
    | 'action.removal_pending'
    | 'action.closed_manually'
    | 'kill_switch.triggered'
    | 'kill_switch.reset'
    | 'notification.added'
    | 'notification.updated'
    | 'notification.removed'
    | 'notification.dispatched'
    | 'notification.tested'
    | 'router_access.detected'
    | 'router_access.blocked'
    | 'firewall.reconciled'
    | 'auth.login'
    | 'auth.logout'
    | 'auth.user_updated'
    | 'context.updated';
  actor: string;
  role: string;
  targetId: string;
  outcome: 'success' | 'denied' | 'simulated';
  detail: string;
  profile: OperatingProfile;
}

export interface OperationalMetrics {
  httpRequestsTotal: number;
  eventsIngestedTotal: number;
  gatewayConnectionsTotal: number;
  gatewayHeartbeatsTotal: number;
  authorizationDeniedTotal: number;
  outboxPendingTotal: number;
}

export type SensitivityPreset = 'conservador' | 'balanceado' | 'agressivo' | 'customizado';

export interface AiSensitivityConfig {
  preset: SensitivityPreset;
  minRiskScoreAlert: number;
  dnsBurstThresholdPerMin: number;
  latencySpikeFactor: number;
  flagLowSeverityEvents: boolean;
}

export interface PeriodicSyncConfig {
  enabled: boolean;
  intervalSeconds: number;
  lastRunAt?: string;
  nextRunAt?: string;
  lastRunStatus?: 'success' | 'partial' | 'failed';
  lastRunSummary?: string;
}

export interface OperatingContext {
  profile: OperatingProfile;
  simulatedRole: SimulatedRole;
  globalAutonomy: AutonomyLevel;
  killSwitchActive: boolean;
  nodeAvailable: boolean;
  gatewayForwardingActive: boolean;
  cloudAiOptIn: boolean;
  activeSiteId: string;
  sites: { id: string; name: string; profile: OperatingProfile }[];
  aiSensitivity?: AiSensitivityConfig;
  periodicSync?: PeriodicSyncConfig;
  persistentUciFirewall?: boolean;
}

export interface AuthUserSummary {
  username: string;
  role: SimulatedRole;
  createdAt: string;
  updatedAt: string;
}

export interface AuthStatus {
  authConfigured: boolean;
  authRequired: boolean;
  authenticated: boolean;
  envAdminEnabled: boolean;
  user: { username: string; role: SimulatedRole } | null;
}

export interface EnvSecretStatus {
  key: string;
  label: string;
  scope: string;
  configured: boolean;
}

export interface HostSystemMetrics {
  hostname: string;
  platform: string;
  arch: string;
  nodeVersion: string;
  uptimeSeconds: number;
  collectedAt: string;
  cpu: {
    usagePct: number;
    cores: number;
    model: string;
    loadAvg1m: number;
    loadAvg5m: number;
    loadAvg15m: number;
  };
  memory: {
    totalBytes: number;
    usedBytes: number;
    availableBytes: number;
    usagePct: number;
    processRssBytes: number;
  };
  storage: {
    mountPath: string;
    totalBytes: number;
    usedBytes: number;
    availableBytes: number;
    usagePct: number;
    dbFileBytes: number;
  };
}

export interface SyncAdapterResult {
  adapterId: string;
  mode: ServiceProviderMode;
  eventsIngested: number;
  devicesDiscovered: number;
  message: string;
  syncedAt: string;
}

export interface LatencySample {
  timestamp: string;
  avgLatencyMs: number;
  minLatencyMs: number;
  maxLatencyMs: number;
  measuredCount: number;
}

export type NotificationChannelType = 'email' | 'webhook' | 'telegram';

export type NotificationSeverityThreshold = 'critical' | 'high' | 'medium';

export type NotificationTriggerEvent =
  | 'critical_incident'
  | 'kill_switch'
  | 'endpoint_offline'
  | 'ai_anomaly';

export interface NotificationDestination {
  id: string;
  name: string;
  type: NotificationChannelType;
  enabled: boolean;
  minSeverity: NotificationSeverityThreshold;
  triggers: NotificationTriggerEvent[];
  target: string;
  emailFrom?: string;
  smtpHost?: string;
  smtpPort?: number;
  smtpSecure?: boolean;
  webhookMethod?: 'POST' | 'PUT';
  webhookFormat?: 'openshield_json' | 'slack' | 'discord';
  usernameHint?: string;
  hasSecret?: boolean;
  lastDispatchedAt?: string;
  lastDispatchStatus?: 'sent' | 'simulated' | 'failed';
  lastDispatchMessage?: string;
  createdAt: string;
}

export interface NotificationDispatchRecord {
  id: string;
  destinationId: string;
  destinationName: string;
  channelType: NotificationChannelType;
  trigger: NotificationTriggerEvent;
  severity: EventSeverity;
  title: string;
  status: 'sent' | 'simulated' | 'failed';
  detail: string;
  dispatchedAt: string;
}

export interface AiUsageRecord {
  id: string;
  timestamp: string;
  incidentId: string;
  incidentTitle: string;
  provider: AiInvestigation['provider'];
  channel: 'local' | 'cloud';
  modelVersion: string;
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  durationMs: number;
  estimatedCostUsd: number;
  outcome: 'success' | 'error';
  detail?: string;
}

export type RouterAccessService = 'ssh' | 'luci' | 'ubus' | 'wan_drop';

export interface RouterAccessAttempt {
  id: string;
  sourceIntegrationId: string;
  siteId: string;
  srcIp: string;
  service: RouterAccessService;
  targetPort?: number;
  protocol?: string;
  attemptsCount: number;
  firstSeenAt: string;
  lastSeenAt: string;
  severity: EventSeverity;
  status: 'observed' | 'blocked' | 'ignored';
  lastMessage: string;
  sampleLines: string[];
  linkedIncidentId?: string;
  linkedExecutionId?: string;
  blockedUntil?: string;
}

export interface WorkspaceState {
  context: OperatingContext;
  integrations: IntegrationAdapter[];
  devices: NetworkDevice[];
  events: OpenShieldEventV1[];
  dnsInsights: DnsInsight[];
  incidents: Incident[];
  policies: PolicyRule[];
  executions: ActionExecution[];
  auditLog: AuditEntry[];
  metrics: OperationalMetrics;
  latencyHistory?: LatencySample[];
  notifications?: NotificationDestination[];
  notificationHistory?: NotificationDispatchRecord[];
  aiUsageHistory?: AiUsageRecord[];
  routerAccessAttempts?: RouterAccessAttempt[];
  /** Set once `srcIp` was filled in for the incidents of versions that did not save it. */
  incidentSourcesFilled?: boolean;
}
