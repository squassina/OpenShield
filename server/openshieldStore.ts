import { canonicalIp } from './adapters/firewallAdapter.ts';
import { SqlitePersistence } from './persistence.ts';
import { createInitialState } from './store/initialState.ts';
import { DEFAULT_AI_SENSITIVITY, DEFAULT_PERIODIC_SYNC, TIMER_ACTOR } from './store/shared.ts';
import { WorkspaceStore } from './store/workspace.ts';

/** The whole store. Each layer in `store/` adds one area; this one loads the saved state and runs the timers. */
export class OpenShieldStore extends WorkspaceStore {
  constructor(persistence?: SqlitePersistence) {
    super(persistence);
    const saved = this.persistence.loadSnapshot();
    if (saved) {
      this.state = saved;
      this.state.latencyHistory ??= [];
      this.state.notifications ??= [];
      this.state.notificationHistory ??= [];
      this.state.aiUsageHistory ??= [];
      this.state.routerAccessAttempts ??= [];
      this.fillIncidentSources();
      this.state.context.aiSensitivity ??= { ...DEFAULT_AI_SENSITIVITY };
      this.state.context.periodicSync ??= { ...DEFAULT_PERIODIC_SYNC };
      if (this.state.context.periodicSync.enabled) {
        const intervalMs = Math.max(15, this.state.context.periodicSync.intervalSeconds || 60) * 1000;
        const nextMs = this.state.context.periodicSync.nextRunAt
          ? Date.parse(this.state.context.periodicSync.nextRunAt)
          : NaN;
        if (!Number.isFinite(nextMs) || nextMs <= Date.now()) {
          this.state.context.periodicSync.nextRunAt = new Date(Date.now() + intervalMs).toISOString();
        }
      }
      this.state.metrics.outboxPendingTotal = this.persistence.outboxCount();
      const recentAudit = this.persistence.loadRecentAudit(200);
      if (recentAudit.length > 0) {
        this.state.auditLog = recentAudit;
      }
      const older = this.state.executions.filter(
        (e) => (e.status === 'active' || e.status === 'verified') && !e.gatewayResults,
      );
      const interrupted = this.state.executions.filter((e) => e.status === 'applying');
      if (older.length + interrupted.length > 0) {
        older.forEach((e) => this.recordTargetsOfOlderBlock(e));
        // The rule may have been applied just before OpenShield stopped.
        interrupted.forEach((e) => this.beginRemoval(e, 'apply_failed', TIMER_ACTOR));
        this.persistence.saveSnapshot(this.state);
      }
    } else {
      this.state = createInitialState();
      for (const ev of this.state.events) {
        this.persistence.persistEvent(ev);
      }
      for (const entry of [...this.state.auditLog].reverse()) {
        this.persistence.appendAudit(entry);
      }
      this.persistence.saveSnapshot(this.state);
    }
  }

  /** Older versions saved an attack from another address under the ID of the device, without srcIp. */
  private fillIncidentSources(): void {
    if (this.state.incidentSourcesFilled) return;
    for (const incident of this.state.incidents) {
      const first = this.state.events.find((e) => e.eventId === incident.eventIds[0]);
      const source = first?.eventType === 'router.access_attempt' ? first.payload.srcIp : undefined;
      const device = this.state.devices.find((d) => d.id === incident.deviceId);
      const address = first?.payload.srcIp ?? first?.payload.clientIp;
      if (device && typeof address === 'string' && address.trim()) incident.lastSourceIp ??= canonicalIp(address);
      if (incident.srcIp || !device || typeof source !== 'string' || !source.trim()) continue;
      const srcIp = canonicalIp(source);
      if (srcIp !== canonicalIp(device.ip)) incident.srcIp = srcIp;
    }
    this.state.incidentSourcesFilled = true;
  }

  tickTimers(): void {
    const now = Date.now();
    let changed = false;

    for (const exec of this.state.executions) {
      if (
        (exec.status === 'applying' || exec.status === 'active' || exec.status === 'verified') &&
        exec.expiresAt &&
        now >= Date.parse(exec.expiresAt)
      ) {
        this.beginRemoval(exec, 'expired', TIMER_ACTOR);
        changed = true;
      }
    }

    for (const attempt of this.state.routerAccessAttempts ?? []) {
      if (attempt.status === 'blocked' && attempt.blockedUntil && now >= Date.parse(attempt.blockedUntil)) {
        // A linked block releases the attempt itself, once its removal is confirmed.
        if (this.listOutstandingBlocks().some((e) => e.id === attempt.linkedExecutionId)) continue;
        attempt.status = 'observed';
        attempt.blockedUntil = undefined;
        changed = true;
      }
    }

    if (changed) {
      this.notify();
    }

    for (const exec of this.state.executions) {
      if (exec.status === 'removal_pending' && now >= Date.parse(exec.nextRemovalAt ?? '1970-01-01')) {
        void this.attemptRemoval(exec.id, TIMER_ACTOR);
      }
    }

    const periodic = this.state.context.periodicSync;
    if (
      periodic?.enabled &&
      !this.periodicSyncInFlight &&
      this.state.context.nodeAvailable &&
      this.state.integrations.length > 0
    ) {
      const nextMs = periodic.nextRunAt ? Date.parse(periodic.nextRunAt) : 0;
      if (!Number.isFinite(nextMs) || now >= nextMs) {
        void this.runPeriodicSyncTick();
      }
    }
  }
}
