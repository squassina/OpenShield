import { expect, it } from 'vitest';
import { getExecutionStatusKey, isOutstandingBlock } from '../src/lib/executionStatus.ts';
import { en } from '../src/i18n/locales/en.ts';
import { ptBR } from '../src/i18n/locales/pt-BR.ts';

it.each([
  ['applying', 'live', 'execApplying', true],
  ['active', 'live', 'execNotConfirmed', true],
  ['verified', 'live', 'execVerified', true],
  ['verified', 'simulated', 'execSimulated', false],
  ['active', 'simulated', 'execSimulated', false],
  ['removal_pending', 'live', 'execRemovalPending', true],
  ['awaiting_approval', 'simulated', 'execAwaitingApproval', false],
  ['dry_run', 'simulated', 'execDryRun', false],
  ['expired', 'live', 'execExpired', false],
  ['rolled_back', 'live', 'execRolledBack', false],
  ['aborted_kill_switch', 'live', 'execAborted', false],
] as const)('labels %s (%s) as %s', (status, enforcementMode, key, outstanding) => {
  expect(getExecutionStatusKey({ status, enforcementMode })).toBe(key);
  expect(isOutstandingBlock({ status, enforcementMode })).toBe(outstanding);
  expect(en.policies[key]).toBeTruthy();
  expect(ptBR.policies[key]).toBeTruthy();
});
