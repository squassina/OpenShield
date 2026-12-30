import type {
  ActionExecution,
  AiSensitivityConfig,
  AutonomyLevel,
  GatewayEnforcementDetail,
  PeriodicSyncConfig,
} from '../../src/types/openshield.ts';

export const SECRET_FIELD_PATTERN = /(password|passwd|secret|token|api_key|apikey|private_key|credential)/i;
export const AUTONOMY_RANK: Record<AutonomyLevel, number> = { L0: 0, L1: 1, L2: 2, L3: 3 };
export const DEFAULT_AI_SENSITIVITY: AiSensitivityConfig = {
  preset: 'balanceado',
  minRiskScoreAlert: 50,
  dnsBurstThresholdPerMin: 120,
  latencySpikeFactor: 2.5,
  flagLowSeverityEvents: false,
};

export const DEFAULT_PERIODIC_SYNC: PeriodicSyncConfig = {
  enabled: false,
  intervalSeconds: 60,
};

export const REMOVAL_RETRY_MS = 30_000;

export type Actor = { actor: string; role: string };
export const TIMER_ACTOR: Actor = { actor: 'openshield-policy-timer', role: 'system' };

export type RemovalReason = NonNullable<ActionExecution['removalReason']>;
export const FINAL_STATUS = {
  expired: 'expired',
  rolled_back: 'rolled_back',
  aborted_kill_switch: 'aborted_kill_switch',
  apply_failed: 'rolled_back',
} as const satisfies Record<RemovalReason, ActionExecution['status']>;

export const isDnsBlock = (exec: ActionExecution) => exec.actionType === 'dns_block_domain';
export const isFirewallBlock = (exec: ActionExecution) =>
  exec.actionType === 'nftables_temp_drop' || exec.actionType === 'isolate_iot_segment';

/** A DNS rule that OpenShield did not create is not removed. */
export const needsRemoval = (result: GatewayEnforcementDetail) =>
  result.status !== 'rolled_back' && result.ruleCreated !== false;

export function minutesAgoIso(minutes: number): string {
  return new Date(Date.now() - minutes * 60_000).toISOString();
}

/** The hex digits of a MAC address, the key of a WireGuard peer, or '' if it is unknown. */
export function macKey(mac: string | undefined): string {
  const peerKey = (mac ?? '').trim().toUpperCase();
  if (/^WG:\S+$/.test(peerKey)) return peerKey;
  const digits = (mac ?? '').replace(/[:.\s-]/g, '').toUpperCase();
  return /^[0-9A-F]{12}$/.test(digits) && !/^0+$/.test(digits) ? digits : '';
}
