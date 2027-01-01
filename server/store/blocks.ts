import type {
  ActionExecution,
  DnsInsight,
  GatewayEnforcementDetail,
  Incident,
  IntegrationAdapter,
  NetworkDevice,
  WorkspaceState,
} from '../../src/types/openshield.ts';
import {
  addTemporaryDnsBlock,
  removeTemporaryDnsBlock,
  selectLiveDnsServers,
} from '../adapters/dnsAdapters.ts';
import {
  applyFirewallRuleLive,
  assertValidIp,
  canonicalIp,
  rollbackFirewallRuleLive,
  selectLiveGatewayAdapters,
} from '../adapters/firewallAdapter.ts';
import { OpenShieldError } from '../errors.ts';
import { assertNotProtected } from '../protectedAddresses.ts';
import { NotificationStore } from './notifications.ts';
import {
  type Actor,
  FINAL_STATUS,
  isDnsBlock,
  isFirewallBlock,
  needsRemoval,
  REMOVAL_RETRY_MS,
  type RemovalReason,
} from './shared.ts';

/** Life of a block: apply, verify, expire, remove and retry. */
export abstract class BlockStore extends NotificationStore {
  /** Live blocks that may still have a rule on a gateway or DNS server. */
  listOutstandingBlocks(filter: { serviceId?: string; ip?: string; domain?: string } = {}): ActionExecution[] {
    const ip = filter.ip === undefined ? undefined : canonicalIp(filter.ip);
    const domain = filter.domain?.trim().toLowerCase();
    return this.state.executions.filter(
      (e) =>
        e.enforcementMode === 'live' &&
        (isDnsBlock(e) || isFirewallBlock(e)) &&
        ['applying', 'active', 'verified', 'removal_pending'].includes(e.status) &&
        (!filter.serviceId || e.gatewayResults?.some((r) => r.gatewayId === filter.serviceId)) &&
        (ip === undefined || (isFirewallBlock(e) && canonicalIp(e.targetIp ?? '') === ip)) &&
        (domain === undefined || (isDnsBlock(e) && e.targetDomain?.trim().toLowerCase() === domain)),
    );
  }

  /**
   * Runs a change that could leave a rule behind, after the affected blocks are confirmed removed.
   * If one remains, it throws and changes nothing. The caller checks permissions and input first.
   */
  protected async runMaintenance<T>(serviceId: string | undefined, change: () => T): Promise<T> {
    if (this.maintenanceActive) {
      throw new Error('Outra manutenção está em andamento. Tente novamente em alguns segundos.');
    }
    const affected = this.listOutstandingBlocks({ serviceId });
    if (affected.length > 0) {
      this.maintenanceActive = true;
      try {
        const by = this.currentActor();
        for (const exec of affected) this.beginRemoval(exec, 'rolled_back', by);
        this.notify();
        await Promise.all(affected.map((exec) => this.attemptRemoval(exec.id, by)));
      } finally {
        this.maintenanceActive = false;
      }
      const remaining = this.listOutstandingBlocks({ serviceId });
      if (remaining.length > 0) {
        throw new OpenShieldError(
          'BLOCK_OUTSTANDING',
          409,
          `Nada foi alterado: a remoção de ${remaining.length} bloqueio(s) ainda não foi confirmada ` +
            `(${remaining.map((e) => e.targetLabel).join(', ')}). Tente novamente ou encerre-os em Execuções.`,
          remaining.map((e) => e.id),
        );
      }
    }
    // Blocks that are still being checked compare this number before they are applied.
    this.maintenanceRuns += 1;
    return change();
  }

  protected assertManualDnsChange(domain: string, listStatus: DnsInsight['listStatus']): void {
    const outstanding = this.listOutstandingBlocks({ domain }).map((e) => e.id);
    if (outstanding.length > 0) {
      throw new OpenShieldError(
        'BLOCK_OUTSTANDING',
        409,
        `"${domain}" tem um bloqueio temporário em andamento. Encerre-o antes de alterar a lista.`,
        outstanding,
      );
    }
    if (listStatus === 'blocked' && this.state.context.killSwitchActive) {
      throw new OpenShieldError('KILL_SWITCH_ACTIVE', 403, 'Kill Switch ativo: novos bloqueios DNS estão suspensos.');
    }
  }

  /** Older versions did not record targets, so every live one may have the rule. */
  protected recordTargetsOfOlderBlock(exec: ActionExecution): void {
    let targets: IntegrationAdapter[] = [];
    let live = false;
    if (isDnsBlock(exec)) {
      // The old enforcement mode is not reliable for DNS.
      targets = selectLiveDnsServers(this.state.integrations);
      live = targets.length > 0;
    } else if (isFirewallBlock(exec) && exec.enforcementMode === 'live') {
      targets = selectLiveGatewayAdapters(this.state.integrations);
      live = true;
    }
    exec.enforcementMode = live ? 'live' : 'simulated';
    if (live) exec.status = 'active';
    exec.gatewayResults = targets.map((target) => ({
      gatewayId: target.id,
      gatewayName: target.name,
      enforcementMode: 'live',
      status: 'pending',
      detail: 'Bloqueio de uma versão anterior; a regra não foi confirmada neste serviço.',
    }));
  }

  /** Ends a block. A live block stays visible until every target confirms that its rule is gone. */
  protected beginRemoval(exec: ActionExecution, reason: RemovalReason, by: Actor): void {
    if (!exec.gatewayResults) this.recordTargetsOfOlderBlock(exec);
    const nothingToRemove = exec.gatewayResults?.length && !exec.gatewayResults.some(needsRemoval);
    if (exec.enforcementMode !== 'live' || (nothingToRemove && !this.isApplying(exec.id))) {
      exec.removalReason ??= reason;
      this.finishRemoval(exec, exec.removalReason, by);
      return;
    }
    exec.nextRemovalAt = new Date().toISOString();
    if (exec.status === 'removal_pending') return;

    exec.status = 'removal_pending';
    exec.removalReason = reason;
    exec.removalAttempts = 0;
    exec.rollbackAvailable = true;
    exec.verificationDetail = 'Remoção iniciada; aguardando confirmação.';
    this.addAudit({
      eventType: 'action.removal_pending',
      ...by,
      targetId: exec.id,
      outcome: 'success',
      detail: `Remoção de "${exec.targetLabel}" iniciada; o bloqueio continua pendente até a confirmação.`,
    });
  }

  /** Tries to remove a pending block now. Joins an attempt that is already running. Never throws. */
  protected attemptRemoval(executionId: string, by: Actor): Promise<void> {
    const running = this.removalsInFlight.get(executionId);
    if (running) return running;
    const attempt = this.runRemoval(executionId, by)
      .catch((err) => console.error('Falha inesperada na remoção de bloqueio:', err))
      .finally(() => this.removalsInFlight.delete(executionId));
    this.removalsInFlight.set(executionId, attempt);
    return attempt;
  }

  protected async runRemoval(executionId: string, by: Actor): Promise<void> {
    const findPending = () =>
      this.state.executions.find((e) => e.id === executionId && e.status === 'removal_pending');
    const exec = findPending();
    // A rule could still appear after this attempt, so the next tick tries again.
    if (!exec || this.isApplying(executionId)) return;

    exec.removalAttempts = (exec.removalAttempts ?? 0) + 1;
    exec.nextRemovalAt = new Date(Date.now() + REMOVAL_RETRY_MS).toISOString();
    this.notify();

    const before = exec.gatewayResults ?? [];
    const getCredential = (id: string) => this.getCredential(id);
    const after = isDnsBlock(exec)
      ? await Promise.all(before.map((result) => this.removeDnsRule(exec, result)))
      : await rollbackFirewallRuleLive(
          this.state.integrations,
          {
            executionId: exec.id,
            targetIp: exec.targetIp,
            persistentUci: exec.persistentUci,
            gatewayResults: before,
          },
          getCredential,
        );

    // An administrator may have closed the block, or a gateway sync may have re-applied its rule.
    if (findPending() !== exec) return;
    if (exec.gatewayResults === before && !this.isApplying(executionId)) exec.gatewayResults = after;

    const unconfirmed = (exec.gatewayResults ?? []).filter(needsRemoval);
    // With no recorded target, nothing can confirm the removal.
    if (exec.gatewayResults?.length && unconfirmed.length === 0) {
      this.finishRemoval(exec, exec.removalReason ?? 'rolled_back', by);
    } else {
      exec.nextRemovalAt = new Date(Date.now() + REMOVAL_RETRY_MS).toISOString();
      exec.verificationDetail =
        unconfirmed.length > 0
          ? `Remoção ainda não confirmada em: ${unconfirmed.map((r) => r.gatewayName).join(', ')}.`
          : 'Nenhum gateway registrado pode confirmar a remoção. Verifique a regra manualmente.';
    }
    this.notify();
  }

  protected async removeDnsRule(
    exec: ActionExecution,
    result: GatewayEnforcementDetail,
  ): Promise<GatewayEnforcementDetail> {
    if (!needsRemoval(result)) return result;
    const server = selectLiveDnsServers(this.state.integrations).find((s) => s.id === result.gatewayId);
    if (!server) {
      return { ...result, status: 'failed', detail: 'Servidor DNS não está mais configurado em modo API Real.' };
    }
    return removeTemporaryDnsBlock(
      server,
      exec.targetDomain ?? '',
      result,
      this.getCredential(server),
    );
  }

  /** Sets the final status, and releases the related device, domain, router attempt and incident. */
  protected finishRemoval(exec: ActionExecution, reason: RemovalReason, by: Actor, closedManually = false): void {
    const simulated = exec.enforcementMode !== 'live';
    const wasApplied = exec.status !== 'awaiting_approval';
    const unconfirmed = (exec.gatewayResults ?? []).filter(needsRemoval).map((r) => r.gatewayName);
    exec.status = FINAL_STATUS[reason];
    exec.rollbackAvailable = false;
    exec.nextRemovalAt = undefined;
    if (reason !== 'expired') exec.expiresAt = null;

    if (wasApplied && reason !== 'apply_failed') this.releaseBlockedItems(exec, reason);

    const cause = {
      expired: `TTL de ${exec.ttlSeconds}s expirado`,
      rolled_back: 'Rollback solicitado',
      aborted_kill_switch: 'Interrompido pelo Kill Switch global',
      apply_failed: 'Falha ao aplicar o bloqueio',
    }[reason];
    const outcome = closedManually
      ? `limpeza confirmada manualmente por ${by.actor}, sem confirmação de: ${unconfirmed.join(', ') || 'nenhum serviço registrado'}`
      : simulated
        ? 'simulação encerrada, nenhuma regra real envolvida'
        : exec.gatewayResults?.some((r) => r.status === 'rolled_back')
          ? 'remoção confirmada em todos os serviços afetados'
          : 'nenhuma regra criada pelo OpenShield';
    exec.verificationDetail = `${cause}; ${outcome}.`;
    this.addAudit({
      eventType: closedManually
        ? 'action.closed_manually'
        : reason === 'expired'
          ? 'action.expired'
          : 'action.rolled_back',
      ...by,
      targetId: exec.id,
      outcome: simulated ? 'simulated' : 'success',
      detail: `"${exec.targetLabel}": ${exec.verificationDetail}`,
    });
  }

  /** Blocks saved by older versions have no site of their own. */
  protected isBlockInSite(exec: ActionExecution, siteId: string): boolean {
    const blockSite = exec.siteId ?? this.state.incidents.find((i) => i.id === exec.incidentId)?.siteId;
    return !blockSite || blockSite === siteId;
  }

  /** Sites can use the same private addresses, so a block is about a device of its own site. */
  protected isBlockTarget(exec: ActionExecution, device: NetworkDevice): boolean {
    return canonicalIp(device.ip) === canonicalIp(exec.targetIp ?? '') && this.isBlockInSite(exec, device.siteId);
  }

  protected releaseBlockedItems(exec: ActionExecution, reason: RemovalReason): void {
    if (isFirewallBlock(exec) && exec.targetIp) {
      const remaining = this.listOutstandingBlocks({ ip: exec.targetIp });
      for (const dev of this.state.devices) {
        const isBlocked = remaining.some((e) => this.isBlockTarget(e, dev));
        if (dev.status === 'isolated' && this.isBlockTarget(exec, dev) && !isBlocked) dev.status = 'attention';
      }
    }
    if (isDnsBlock(exec) && exec.targetDomain && exec.enforcementMode === 'live') {
      const domain = exec.targetDomain.trim().toLowerCase();
      const ownerBlocks = exec.gatewayResults?.some((r) => r.status === 'applied' && r.ruleCreated === false);
      for (const insight of this.state.dnsInsights) {
        if (!ownerBlocks && insight.listStatus === 'blocked' && insight.domain.trim().toLowerCase() === domain) {
          insight.listStatus = 'monitored';
        }
      }
    }
    for (const attempt of this.state.routerAccessAttempts ?? []) {
      if (attempt.linkedExecutionId === exec.id && attempt.status === 'blocked') {
        attempt.status = 'observed';
        attempt.blockedUntil = undefined;
      }
    }
    const incident = this.state.incidents.find((i) => i.id === exec.incidentId);
    if (incident?.status === 'contained') {
      incident.status = reason === 'expired' ? 'resolved' : 'investigating';
    }
  }

  closeExecutionManually(executionId: string, confirmed: boolean): WorkspaceState {
    this.assertCanMutate('admin');
    if (!confirmed) {
      throw new OpenShieldError('CONFIRMATION_REQUIRED', 400, 'Confirme que a regra foi removida manualmente.');
    }
    const exec = this.state.executions.find((e) => e.id === executionId);
    if (!exec) throw new OpenShieldError('BLOCK_NOT_FOUND', 404, 'Bloqueio não encontrado.');
    if (exec.status !== 'removal_pending') {
      throw new OpenShieldError('BLOCK_NOT_PENDING', 409, 'Somente um bloqueio com remoção pendente pode ser encerrado.');
    }
    const by = this.currentActor();
    exec.manuallyClosedBy = by.actor;
    this.finishRemoval(exec, exec.removalReason ?? 'rolled_back', by, true);
    this.notify();
    return this.getState();
  }

  /**
   * Applies a new or approved block. A live block is saved before any gateway or DNS server is
   * contacted, and is verified only after one of them confirms it. Otherwise this throws, and the
   * block is removed. Without a live target the block is simulated.
   */
  protected async applyBlock(
    exec: ActionExecution,
    incident: Incident | undefined,
    siteId: string | undefined,
    intro: string,
    onConfirmed: () => void = () => undefined,
  ): Promise<void> {
    const by = this.currentActor();
    const isNew = !this.state.executions.includes(exec);
    const save = (patch: Partial<ActionExecution>) => {
      Object.assign(exec, patch);
      if (isNew && !this.state.executions.includes(exec)) this.state.executions.unshift(exec);
      this.notify();
    };
    const start = () => ({
      siteId,
      expiresAt: new Date(Date.now() + exec.ttlSeconds * 1000).toISOString(),
      rollbackAvailable: this.state.policies.find((p) => p.id === exec.policyId)?.rollbackSupported ?? true,
    });

    const dns = isDnsBlock(exec);
    const targets = dns
      ? exec.targetDomain ? selectLiveDnsServers(this.state.integrations) : []
      : isFirewallBlock(exec) && exec.targetIp
        ? selectLiveGatewayAdapters(this.state.integrations, siteId)
        : [];
    if (targets.length === 0) {
      save({
        ...start(),
        status: 'verified',
        enforcementMode: 'simulated',
        gatewayResults: [],
        verificationDetail: `${intro} Simulado: nenhum serviço em API Real para este bloqueio, e nenhuma regra real foi criada.`,
      });
      return;
    }

    if (!dns) assertValidIp(exec.targetIp ?? '');
    // Without this, the rule would go to gateways of other sites, where the address can be another machine.
    if (!dns && siteId && !targets.some((t) => !t.siteId || t.siteId === siteId)) {
      const siteName = this.state.context.sites.find((s) => s.id === siteId)?.name ?? siteId;
      throw new Error(
        `Bloqueio não aplicado: o site "${siteName}" não tem gateway em API Real. Configure um gateway nesse site ou corrija o site do gateway em Configurações.`,
      );
    }
    const { maintenanceRuns } = this;
    const target = dns ? { domain: exec.targetDomain } : { ip: exec.targetIp };
    // Another site can have the same address, so only a block on one of the same gateways counts.
    const isOnTarget = (e: ActionExecution) =>
      !e.gatewayResults?.length || e.gatewayResults.some((r) => targets.some((t) => t.id === r.gatewayId));
    const keys = dns
      ? [`domain:${exec.targetDomain?.trim().toLowerCase()}`]
      : targets.map((t) => `ip:${t.id}:${canonicalIp(exec.targetIp ?? '')}`);
    const outstanding = this.listOutstandingBlocks(target).filter((e) => dns || isOnTarget(e)).map((e) => e.id);
    if (outstanding.length > 0 || keys.some((key) => this.reservedTargets.has(key))) {
      throw new OpenShieldError(
        'BLOCK_OUTSTANDING',
        409,
        `Já existe um bloqueio em andamento para ${exec.targetDomain && dns ? exec.targetDomain : exec.targetIp}.`,
        outstanding,
      );
    }

    // Reserved until the block is saved, so that simultaneous requests cannot both pass.
    for (const key of keys) this.reservedTargets.add(key);
    try {
      if (!dns) {
        await assertNotProtected(exec.targetIp ?? '', targets, selectLiveGatewayAdapters(this.state.integrations));
        if (this.state.context.killSwitchActive) {
          throw new Error('Kill Switch ativo: nenhum bloqueio foi aplicado.');
        }
        if (!isNew && (exec.status !== 'awaiting_approval' || !this.state.executions.includes(exec))) {
          throw new Error('A execução não está mais aguardando aprovação.');
        }
      }
      if (this.maintenanceActive || this.maintenanceRuns !== maintenanceRuns) {
        throw new Error('Bloqueio não aplicado: há uma manutenção de serviços em andamento. Tente novamente.');
      }
      save({
        ...start(),
        status: 'applying',
        enforcementMode: 'live',
        persistentUci: dns ? undefined : Boolean(this.state.context.persistentUciFirewall),
        gatewayResults: targets.map((t) => ({
          gatewayId: t.id,
          gatewayName: t.name,
          enforcementMode: 'live',
          status: 'pending',
          detail: 'Aguardando resposta.',
          ...(dns ? { ruleCreated: false } : {}),
        })),
        verificationDetail: `${intro} Aplicando; aguardando confirmação.`,
      });
    } finally {
      for (const key of keys) this.reservedTargets.delete(key);
    }

    const results = await this.whileApplying(exec.id, async () => {
      const applied = dns
        ? await Promise.all(targets.map((server) => this.addDnsRule(exec, server)))
        : await applyFirewallRuleLive(
            targets,
            {
              executionId: exec.id,
              targetIp: exec.targetIp,
              actionType: exec.actionType as 'nftables_temp_drop' | 'isolate_iot_segment',
              persistentUci: exec.persistentUci,
            },
            (id) => this.getCredential(id),
          );
      exec.gatewayResults = applied;
      return applied;
    });

    const confirmed = results.filter((r) => r.status === 'applied');
    const failures = results
      .filter((r) => r.status !== 'applied')
      .map((r) => `${r.gatewayName}: ${r.detail}`)
      .join(' | ');
    const warnings = confirmed
      .filter((r) => r.warning)
      .map((r) => `${r.gatewayName}: ${r.warning}`)
      .join(' | ');
    // Expiry, rollback or the kill switch may have ended the block during the apply.
    const ended = exec.status !== 'applying';
    if (ended || confirmed.length === 0) {
      this.beginRemoval(exec, 'apply_failed', by);
      this.notify();
      void this.attemptRemoval(exec.id, by);
      throw new Error(
        ended
          ? 'O bloqueio foi encerrado enquanto era aplicado, e a regra está sendo removida.'
          : `Nenhum serviço confirmou o bloqueio. ${failures}`,
      );
    }

    if (incident) incident.status = 'contained';
    if (dns) {
      const domain = exec.targetDomain?.trim().toLowerCase();
      for (const insight of this.state.dnsInsights) {
        if (insight.domain.trim().toLowerCase() === domain) insight.listStatus = 'blocked';
      }
    } else {
      const device = this.state.devices.find((d) => this.isBlockTarget(exec, d));
      if (device && device.deviceType !== 'router') device.status = 'isolated';
    }
    onConfirmed();
    save({
      status: 'verified',
      ruleRef: confirmed.map((r) => r.ruleRef).filter(Boolean).join(' + ') || undefined,
      verificationDetail:
        `${intro} Confirmado em ${confirmed.length}/${results.length} serviço(s): ` +
        `${confirmed.map((r) => r.gatewayName).join(', ')}.${failures ? ` Falhas: ${failures}.` : ''}${warnings ? ` Atenção: ${warnings}` : ''} ` +
        `Expiração automática em ${exec.ttlSeconds}s.`,
    });
  }

  protected addDnsRule(exec: ActionExecution, server: IntegrationAdapter): Promise<GatewayEnforcementDetail> {
    return addTemporaryDnsBlock(
      server,
      exec.targetDomain ?? '',
      this.getCredential(server),
      () => {
        if (exec.status !== 'applying') throw new Error('O bloqueio terminou antes da gravação da regra.');
        exec.gatewayResults = exec.gatewayResults?.map((r) =>
          r.gatewayId === server.id ? { ...r, ruleCreated: true } : r,
        );
        this.notify();
      },
    );
  }

  /** True while a rule may be being added to or removed from a device. */
  hasDeviceWorkInFlight(): boolean {
    return this.periodicSyncInFlight || this.appliesInFlight.size > 0 || this.removalsInFlight.size > 0;
  }

  protected isApplying(executionId: string): boolean {
    return [...this.appliesInFlight].some((apply) => apply.executionId === executionId);
  }

  protected async whileApplying<T>(executionId: string, run: () => Promise<T>): Promise<T> {
    const apply = { executionId };
    this.appliesInFlight.add(apply);
    try {
      return await run();
    } finally {
      this.appliesInFlight.delete(apply);
    }
  }
}
