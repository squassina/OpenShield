import type { ActionExecution } from '../types/openshield';

type BlockState = Pick<ActionExecution, 'status' | 'enforcementMode'>;

const STATUS_KEYS = {
  applying: 'execApplying',
  // Only blocks from older versions: they may exist, but no gateway confirmed them.
  active: 'execNotConfirmed',
  verified: 'execVerified',
  removal_pending: 'execRemovalPending',
  awaiting_approval: 'execAwaitingApproval',
  dry_run: 'execDryRun',
  expired: 'execExpired',
  rolled_back: 'execRolledBack',
  aborted_kill_switch: 'execAborted',
} as const satisfies Record<ActionExecution['status'], string>;

/** Translation key, under `policies`, of the status to show for a block. */
export function getExecutionStatusKey({ status, enforcementMode }: BlockState) {
  if (enforcementMode === 'simulated' && (status === 'verified' || status === 'active')) {
    return 'execSimulated' as const;
  }
  return STATUS_KEYS[status];
}

/** True while a real rule may exist on a gateway or DNS server. */
export function isOutstandingBlock({ status, enforcementMode }: BlockState): boolean {
  return (
    enforcementMode !== 'simulated' &&
    (status === 'applying' || status === 'active' || status === 'verified' || status === 'removal_pending')
  );
}
