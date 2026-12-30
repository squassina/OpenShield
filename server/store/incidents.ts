import crypto from 'node:crypto';
import type {
  ActionExecution,
  Incident,
  NetworkDevice,
  OpenShieldEventV1,
  RouterAccessAttempt,
  WorkspaceState,
} from '../../src/types/openshield.ts';
import { canonicalIp } from '../adapters/firewallAdapter.ts';
import { runLocalOllamaInvestigation } from '../adapters/ollamaAdapter.ts';
import { normalizeIpAddress } from '../adapters/openwrtAdapter.ts';
import { buildSanitizedContext, runSanitizedCloudInvestigation } from '../geminiSanitizer.ts';
import { DnsStore } from './dns.ts';
import { AUTONOMY_RANK, isFirewallBlock, macKey } from './shared.ts';

/** Incidents, the actions they lead to and the kill switch. */
export abstract class IncidentStore extends DnsStore {
  async blockRouterAccessAttempt(
    attemptId: string,
    ttlSeconds = 900,
  ): Promise<{ execution: ActionExecution; state: WorkspaceState }> {
    this.assertCanMutate('operator');
    if (this.state.context.killSwitchActive) {
      throw new Error('Kill Switch ativo: bloqueio no firewall impedido.');
    }

    const attempt = (this.state.routerAccessAttempts ?? []).find((a) => a.id === attemptId);
    if (!attempt) {
      throw new Error('Registro de tentativa de acesso ao roteador não encontrado.');
    }

    const ttl = Math.max(60, Math.min(3600, Math.round(ttlSeconds || 900)));
    const executionId = `act-${crypto.randomUUID().slice(0, 8)}`;

    const srcIp = canonicalIp(attempt.srcIp);
    const device = this.state.devices.find((d) => d.siteId === attempt.siteId && canonicalIp(d.ip) === srcIp);
    const origin = this.findIncidentOfAttempt(attempt);
    this.assertAttemptIsCurrent(attempt, origin);
    const isOriginOpen = origin?.status === 'open' || origin?.status === 'investigating';
    let incident = attempt.linkedIncidentId || isOriginOpen
      ? origin
      : this.state.incidents.find(
          (i) =>
            (i.status === 'open' || i.status === 'investigating') &&
            i.siteId === attempt.siteId &&
            (i.srcIp === srcIp ||
              i.deviceId === `src-${attempt.srcIp}` ||
              // The correlator identifies a known device by its ID, without srcIp.
              (device !== undefined && !i.srcIp && i.deviceId === device.id)),
        );

    if (!incident) {
      incident = {
        id: `inc-${crypto.randomUUID().slice(0, 8)}`,
        title: `Tentativas de acesso não autorizado ao roteador (${attempt.srcIp})`,
        summary: `${attempt.attemptsCount} tentativa(s) de acesso ${attempt.service.toUpperCase()} originada(s) de ${attempt.srcIp}.`,
        severity: attempt.severity,
        status: 'open',
        riskScore: attempt.severity === 'critical' ? 92 : attempt.severity === 'high' ? 80 : 58,
        riskFactors: [
          `Origem: ${attempt.sourceIntegrationId} (router.access_attempt)`,
          `Serviço alvo: ${attempt.service.toUpperCase()}${attempt.targetPort ? `/${attempt.targetPort}` : ''}`,
          `IP origem: ${attempt.srcIp}`,
        ],
        deviceId: `src-${attempt.srcIp}`,
        deviceHostname: attempt.srcIp,
        srcIp,
        siteId: attempt.siteId,
        dataSource: 'live',
        eventIds: [],
        timeline: [
          {
            timestamp: attempt.lastSeenAt,
            sourceIntegrationId: attempt.sourceIntegrationId,
            eventId: attempt.id,
            description: attempt.lastMessage,
            severity: attempt.severity,
          },
        ],
        recommendedPolicyId: 'pol-iot-quarantine',
        recommendedAction: `Bloquear IP ${attempt.srcIp} temporariamente no firewall do gateway (TTL ${ttl}s)`,
        investigation: {
          provider: 'local-ollama-mock',
          modelVersion: 'correlator-deterministico-v1',
          promptTemplateVersion: 'openshield.local.v1.4',
          generatedAt: new Date().toISOString(),
          confidence: 'alta',
          observedFacts: [attempt.lastMessage],
          inferredHypotheses: [
            `Origem ${attempt.srcIp} realizou ${attempt.attemptsCount} tentativa(s) em ${attempt.service.toUpperCase()}.`,
          ],
          recommendedSteps: [
            `Aplicar drop temporário em ${attempt.srcIp} no gateway com rollback automático após ${ttl}s.`,
          ],
          promptInjectionGuardNote: 'Análise determinística local-first.',
        },
      };
      this.state.incidents.unshift(incident);
    }

    const by = this.currentActor();
    const execution: ActionExecution = {
      id: executionId,
      incidentId: incident.id,
      policyId: 'pol-iot-quarantine',
      targetLabel: `Roteador (${attempt.service.toUpperCase()}) · Drop ${attempt.srcIp}`,
      targetIp: attempt.srcIp,
      actionType: 'nftables_temp_drop',
      autonomyLevel: this.state.context.globalAutonomy === 'L3' ? 'L3' : 'L2',
      status: 'applying',
      ttlSeconds: ttl,
      expiresAt: null,
      executedBy: by.actor,
      verificationDetail: '',
      rollbackAvailable: true,
      createdAt: new Date().toISOString(),
    };
    await this.applyBlock(execution, incident, attempt.siteId, 'Bloqueio solicitado pelo operador.', () => {
      attempt.status = 'blocked';
      attempt.blockedUntil = execution.expiresAt ?? undefined;
    });
    attempt.linkedExecutionId = execution.id;
    attempt.linkedIncidentId = incident.id;

    this.addAudit({
      eventType: 'router_access.blocked',
      ...by,
      targetId: attempt.srcIp,
      outcome: execution.enforcementMode === 'live' ? 'success' : 'simulated',
      detail: `IP ${attempt.srcIp} (${attempt.service.toUpperCase()}, TTL ${ttl}s): ${execution.verificationDetail}`,
    });

    this.notify();
    return { execution: structuredClone(execution), state: this.getState() };
  }

  async investigateIncident(
    incidentId: string,
    mode: 'local' | 'cloud_gemini',
  ): Promise<WorkspaceState> {
    this.assertCanMutate('operator');
    const incident = this.state.incidents.find((i) => i.id === incidentId);
    if (!incident) {
      throw new Error('Incidente não encontrado.');
    }

    const relatedEvents = this.state.events.filter((e) => incident.eventIds.includes(e.eventId));

    if (mode === 'cloud_gemini') {
      if (!this.state.context.cloudAiOptIn) {
        throw new Error(
          'Segunda opinião em nuvem desabilitada por padrão. Ative o opt-in explícito de IA em Nuvem antes de enviar contexto sanitizado.',
        );
      }
      const startedAt = Date.now();
      try {
        const { investigation, usage } = await runSanitizedCloudInvestigation(
          incident,
          relatedEvents,
        );
        incident.investigation = investigation;
        incident.status = incident.status === 'open' ? 'investigating' : incident.status;
        this.recordAiUsage({
          incidentId: incident.id,
          incidentTitle: incident.title,
          provider: investigation.provider,
          channel: 'cloud',
          modelVersion: investigation.modelVersion,
          promptTokens: usage.promptTokens,
          completionTokens: usage.completionTokens,
          totalTokens: usage.totalTokens,
          durationMs: usage.durationMs,
          estimatedCostUsd: usage.estimatedCostUsd,
          outcome: 'success',
          detail: 'Segunda opinião sanitizada em nuvem concluída.',
        });
        this.addAudit({
          eventType: 'ai.investigated',
          actor: this.currentActor().actor,
          role: this.currentActor().role,
          targetId: incident.id,
          outcome: 'success',
          detail: `Segunda opinião via ${investigation.modelVersion} concluída (${usage.totalTokens} tokens · ~US$ ${usage.estimatedCostUsd.toFixed(6)}) após sanitização.`,
        });
        this.notify();
        return this.getState();
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Falha na chamada à API Gemini';
        this.recordAiUsage({
          incidentId: incident.id,
          incidentTitle: incident.title,
          provider: 'gemini-sanitized',
          channel: 'cloud',
          modelVersion: 'gemini-4-hydrogen (nuvem opt-in)',
          promptTokens: 0,
          completionTokens: 0,
          totalTokens: 0,
          durationMs: Math.max(1, Date.now() - startedAt),
          estimatedCostUsd: 0,
          outcome: 'error',
          detail: message,
        });
        this.notify();
        throw err;
      }
    }

    const ollamaAdapter = this.state.integrations.find(
      (a) => a.kind === 'ollama-http' || a.domain === 'ai_runtime',
    );
    if (ollamaAdapter && ollamaAdapter.mode === 'live') {
      const startedAt = Date.now();
      const targetModel = ollamaAdapter.modelName || process.env.OPENSHIELD_OLLAMA_MODEL || 'llama3.1:8b';
      try {
        const { investigation: liveInvestigation, usage } = await runLocalOllamaInvestigation(
          ollamaAdapter.liveEndpointUrl,
          incident,
          relatedEvents,
          ollamaAdapter.modelName,
        );
        incident.investigation = liveInvestigation;
        incident.status = incident.status === 'open' ? 'investigating' : incident.status;
        ollamaAdapter.lastHeartbeatAt = new Date().toISOString();
        ollamaAdapter.status = 'connected';
        ollamaAdapter.lastLatencyMs = usage.durationMs;
        this.recordAiUsage({
          incidentId: incident.id,
          incidentTitle: incident.title,
          provider: liveInvestigation.provider,
          channel: 'local',
          modelVersion: liveInvestigation.modelVersion,
          promptTokens: usage.promptTokens,
          completionTokens: usage.completionTokens,
          totalTokens: usage.totalTokens,
          durationMs: usage.durationMs,
          estimatedCostUsd: 0,
          outcome: 'success',
          detail: 'Inferência executada no runtime Ollama local.',
        });
        this.addAudit({
          eventType: 'ai.investigated',
          actor: this.currentActor().actor,
          role: this.currentActor().role,
          targetId: incident.id,
          outcome: 'success',
          detail: `Investigação local real via ${liveInvestigation.modelVersion} concluída (${usage.totalTokens} tokens · ${usage.durationMs}ms).`,
        });
        this.notify();
        return this.getState();
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Falha na chamada ao Ollama local';
        this.recordAiUsage({
          incidentId: incident.id,
          incidentTitle: incident.title,
          provider: 'local-ollama-live',
          channel: 'local',
          modelVersion: `${targetModel} (Ollama local real)`,
          promptTokens: 0,
          completionTokens: 0,
          totalTokens: 0,
          durationMs: Math.max(1, Date.now() - startedAt),
          estimatedCostUsd: 0,
          outcome: 'error',
          detail: message,
        });
        this.notify();
        throw err;
      }
    }

    const sanitizedPreview = buildSanitizedContext(incident, relatedEvents);
    const localInvestigation = {
      provider: 'local-ollama-mock' as const,
      modelVersion: `${ollamaAdapter?.modelName || 'llama3.1:8b-instruct'} (local-first simulado)`,
      promptTemplateVersion: 'openshield.local.v1.4',
      generatedAt: new Date().toISOString(),
      confidence: (incident.riskScore >= 75 ? 'alta' : 'média') as 'alta' | 'média',
      observedFacts: [
        `Correlação de ${incident.eventIds.length} evento(s) normalizados no schema openshield.event.v1.`,
        ...incident.riskFactors,
      ],
      inferredHypotheses: [
        `O comportamento observado no dispositivo ${incident.deviceHostname} indica ${incident.summary.toLowerCase()}`,
        'Nenhum dado bruto ou pacote completo saiu da rede local durante esta análise.',
      ],
      recommendedSteps: [
        incident.recommendedAction,
        'Validar se há alteração legítima agendada antes de elevar autonomia além de L1/L2.',
      ],
      sanitizedPayloadPreview: sanitizedPreview,
      promptInjectionGuardNote:
        'Inferência local executada apenas sobre evidências persistidas; strings externas delimitadas contra prompt injection.',
    };
    incident.investigation = localInvestigation;
    incident.status = incident.status === 'open' ? 'investigating' : incident.status;

    const estPromptTokens = Math.max(140, Math.ceil((sanitizedPreview.length + 180) / 4));
    const estCompletionTokens = Math.max(85, Math.ceil(JSON.stringify(localInvestigation.observedFacts.concat(localInvestigation.inferredHypotheses, localInvestigation.recommendedSteps)).length / 4));
    const simDurationMs = 190 + (sanitizedPreview.length % 130);
    this.recordAiUsage({
      incidentId: incident.id,
      incidentTitle: incident.title,
      provider: localInvestigation.provider,
      channel: 'local',
      modelVersion: localInvestigation.modelVersion,
      promptTokens: estPromptTokens,
      completionTokens: estCompletionTokens,
      totalTokens: estPromptTokens + estCompletionTokens,
      durationMs: simDurationMs,
      estimatedCostUsd: 0,
      outcome: 'success',
      detail: 'Inferência local-first simulada (sem consumo em nuvem).',
    });

    this.addAudit({
      eventType: 'ai.investigated',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: incident.id,
      outcome: 'success',
      detail: `Investigação local-first (${incident.investigation.modelVersion}) gerada para o incidente "${incident.id}".`,
    });
    this.notify();
    return this.getState();
  }

  updateIncidentStatus(incidentId: string, status: Incident['status']): WorkspaceState {
    this.assertCanMutate('operator');
    const incident = this.state.incidents.find((i) => i.id === incidentId);
    if (!incident) {
      throw new Error('Incidente não encontrado.');
    }
    incident.status = status;
    if (status === 'open' || status === 'investigating') this.followDevice(incident);
    this.addAudit({
      eventType: 'context.updated',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: incident.id,
      outcome: 'success',
      detail: `Status do incidente "${incident.title}" atualizado para "${status}".`,
    });
    this.notify();
    return this.getState();
  }

  togglePolicyEnabled(policyId: string, enabled: boolean): WorkspaceState {
    this.assertCanMutate('policy_admin');
    const policy = this.state.policies.find((p) => p.id === policyId);
    if (!policy) {
      throw new Error('Política não encontrada.');
    }
    policy.enabled = enabled;
    this.addAudit({
      eventType: 'context.updated',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: policy.id,
      outcome: 'success',
      detail: `Política "${policy.name}" ${enabled ? 'habilitada' : 'desabilitada'}.`,
    });
    this.notify();
    return this.getState();
  }

  protected resolveIncidentTargetDomain(incident: Incident): string | undefined {
    const related = this.state.events.filter((e) => incident.eventIds.includes(e.eventId));
    for (const ev of related) {
      if (typeof ev.payload.domain === 'string' && ev.payload.domain.trim()) {
        return ev.payload.domain.trim().toLowerCase();
      }
    }
    const dnsMatch = this.state.dnsInsights.find(
      (d) =>
        (d.deviceId === incident.deviceId || d.deviceHostname === incident.deviceHostname) &&
        d.classification !== 'benign',
    );
    return dnsMatch?.domain;
  }

  /** The device of an incident, also after it was removed and discovered again. */
  protected findIncidentDevice(incident: Incident): NetworkDevice | undefined {
    const mac = incident.removedDeviceMac;
    return (
      this.state.devices.find((d) => d.id === incident.deviceId) ??
      (mac ? this.state.devices.find((d) => d.siteId === incident.siteId && macKey(d.mac) === mac) : undefined)
    );
  }

  protected resolveIncidentTargetIp(incident: Incident): { targetIp?: string; targetSegment?: string } {
    const dev = this.findIncidentDevice(incident);
    // Only the first event names the source of the incident. Later ones may come from other addresses.
    const first = this.state.events.find((e) => e.eventId === incident.eventIds[0]);
    const firstSource = [
      first?.payload.srcIp,
      first?.payload.externalIndicator,
      first?.payload.indicator,
      first?.payload.clientIp,
    ].find((value): value is string => typeof value === 'string' && value.trim() !== '');
    const target =
      incident.srcIp ??
      // Incidents saved by older versions have no srcIp.
      (incident.deviceId.startsWith('src-') ? incident.deviceId.slice(4) : undefined) ??
      (dev?.ip || incident.lastSourceIp || firstSource);
    return { targetIp: target ? normalizeIpAddress(target) : undefined, targetSegment: dev?.segment };
  }

  /** A device keeps its last address in its record, even after another device takes that address. */
  protected assertDeviceHoldsIp(incident: Incident, targetIp: string | undefined, siteId = incident.siteId): void {
    // An incident with a source address is about that address, not about a device.
    if (incident.srcIp || incident.deviceId.startsWith('src-') || !targetIp) return;
    const device = this.findIncidentDevice(incident);
    const ip = canonicalIp(targetIp);
    const holder = this.state.devices.find((d) => d.siteId === siteId && canonicalIp(d.ip) === ip);
    if (holder && holder !== device) {
      throw new Error(
        `Bloqueio não aplicado: o endereço ${targetIp} de "${device?.hostname ?? incident.deviceHostname}" agora é usado por "${holder.hostname}". Sincronize o gateway para obter o endereço atual, ou aguarde um novo alerta.`,
      );
    }
    // The address may have changed since the router last saw the device live.
    const seenAt = device?.listedAt?.[siteId] ?? '';
    const entriesOf = (d: NetworkDevice) =>
      Object.entries(d.remembered ?? {})
        .filter(([id, entry]) => entry.at > seenAt && this.isCurrentReport(id, siteId, entry.at))
        .map(([, entry]) => entry);
    // While a gateway lists the device as live, what another gateway already said before proves nothing.
    const isNews = (since: string, at: string) =>
      since > seenAt || !device || !this.isListedLive(device, siteId, at);
    const claimant = this.state.devices.find(
      (d) => d !== device && entriesOf(d).some((entry) => entry.ips[ip] && isNews(entry.ips[ip], entry.at)),
    );
    const isElsewhere =
      device &&
      entriesOf(device).some(
        (entry) =>
          !entry.ips[canonicalIp(device.ip)] && Object.values(entry.ips).some((since) => isNews(since, entry.at)),
      );
    if (claimant || isElsewhere) {
      throw new Error(
        `Bloqueio não aplicado: o roteador não confirma que ${targetIp} ainda é de "${device?.hostname ?? incident.deviceHostname}"${claimant ? `, porque também o associa a "${claimant.hostname}"` : ''}. Sincronize o gateway quando o dispositivo estiver ativo na rede.`,
      );
    }
  }

  /** Machines behind a repeater can share one MAC, and so one record. Its address may not be the attacker's. */
  protected assertAddressNotShared(incident: Incident, targetIp: string | undefined): void {
    const device = this.findIncidentDevice(incident);
    if (incident.srcIp || !device || !targetIp) return;
    const first = this.state.events.find((e) => e.eventId === incident.eventIds[0]);
    const source = incident.lastSourceIp ?? first?.payload.srcIp ?? first?.payload.clientIp;
    // The address history went away with the removed record, so only the address of the alert is certain.
    const isNewRecord = device.id !== incident.deviceId;
    if (isNewRecord && (typeof source !== 'string' || canonicalIp(source) !== canonicalIp(targetIp))) {
      throw new Error(
        `Bloqueio não aplicado: "${device.hostname}" foi removido e descoberto de novo com o endereço ${targetIp}, que não é o do alerta. Resolva este incidente e aguarde um novo alerta.`,
      );
    }
    const shared = this.addressesSharedWith(device, targetIp);
    if (typeof source === 'string' ? shared.includes(canonicalIp(source)) : shared.length > 0) {
      throw new Error(
        `Bloqueio não aplicado: "${device.hostname}" aparece com vários endereços ao mesmo tempo (${[canonicalIp(targetIp), ...new Set(shared)].join(', ')}), e não é possível saber qual deles bloquear. Para uma tentativa de acesso ao roteador, bloqueie o endereço exato na lista de tentativas.`,
      );
    }
  }

  /** The incident of the event that started a router access attempt. */
  protected findIncidentOfAttempt(attempt: RouterAccessAttempt): Incident | undefined {
    if (attempt.linkedIncidentId) return this.state.incidents.find((i) => i.id === attempt.linkedIncidentId);
    const ip = canonicalIp(attempt.srcIp);
    const distance = (e: OpenShieldEventV1) => Math.abs(Date.parse(e.occurredAt) - Date.parse(attempt.firstSeenAt));
    const [event] = this.state.events
      .filter(
        (e) =>
          e.eventType === 'router.access_attempt' &&
          typeof e.payload.srcIp === 'string' &&
          canonicalIp(e.payload.srcIp) === ip &&
          this.state.integrations.find((i) => i.id === e.sourceIntegrationId)?.siteId === attempt.siteId,
      )
      .sort((a, b) => distance(a) - distance(b));
    return event && this.state.incidents.find((i) => i.eventIds.includes(event.eventId));
  }

  /** Refuses if the device that made the attempt no longer has the address. */
  protected assertAttemptIsCurrent(attempt: RouterAccessAttempt, origin: Incident | undefined): void {
    const ip = canonicalIp(attempt.srcIp);
    if (origin) {
      this.assertDeviceHoldsIp(origin, ip, attempt.siteId);
      const device = this.findIncidentDevice(origin);
      if (origin.srcIp || !device) return;
      const hasIp = canonicalIp(device.ip) === ip || this.addressesSharedWith(device, device.ip).includes(ip);
      if (hasIp && (!attempt.siteId || device.siteId === attempt.siteId)) return;
      throw new Error(
        `Bloqueio não aplicado: "${device.hostname}" não usa mais o endereço ${attempt.srcIp}, e agora está em ${device.ip}. Bloqueie a partir do incidente do dispositivo.`,
      );
    }
    // The event is no longer in the recent list.
    const periodOf = (d: NetworkDevice) =>
      d.addresses?.find((a) => a.siteId === attempt.siteId && canonicalIp(a.ip) === ip);
    const holder = this.state.devices.find((d) => d.siteId === attempt.siteId && canonicalIp(d.ip) === ip);
    const heldSince = holder && periodOf(holder)?.firstAt;
    const earlier = this.state.devices.find((d) => d !== holder && periodOf(d));
    if (holder && heldSince && earlier && Date.parse(attempt.firstSeenAt) < Date.parse(heldSince)) {
      throw new Error(
        `Bloqueio não aplicado: o endereço ${attempt.srcIp} era de "${earlier.hostname}" e agora é usado por "${holder.hostname}".`,
      );
    }
  }

  async proposePolicyAction(input: {
    incidentId: string;
    policyId: string;
    ttlSeconds?: number;
  }): Promise<{ execution: ActionExecution; state: WorkspaceState }> {
    this.assertCanMutate('operator');
    const incident = this.state.incidents.find((i) => i.id === input.incidentId);
    const policy = this.state.policies.find((p) => p.id === input.policyId);
    if (!incident || !policy) {
      throw new Error('Incidente ou política inválida.');
    }
    if (!policy.enabled) {
      throw new Error(`Política "${policy.name}" está desabilitada.`);
    }

    if (this.state.context.killSwitchActive) {
      this.state.metrics.authorizationDeniedTotal += 1;
      this.addAudit({
        eventType: 'authorization.denied',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: incident.id,
        outcome: 'denied',
        detail: 'Execução bloqueada: Kill Switch global está ativo.',
      });
      this.notify();
      throw new Error('Kill Switch ativo: nenhuma ação automatizada pode ser executada.');
    }

    const globalCeiling = this.state.context.globalAutonomy;
    const effectiveLevel =
      AUTONOMY_RANK[policy.maxAutonomyLevel] <= AUTONOMY_RANK[globalCeiling]
        ? policy.maxAutonomyLevel
        : globalCeiling;

    const ttl = Math.max(30, Math.min(input.ttlSeconds ?? policy.defaultTtlSeconds, 3600));
    const actionType: ActionExecution['actionType'] =
      effectiveLevel === 'L0'
        ? 'dry_run_only'
        : policy.id === 'pol-dns-tracker'
          ? 'dns_block_domain'
          : policy.id === 'pol-iot-quarantine'
            ? 'isolate_iot_segment'
            : 'nftables_temp_drop';

    const targetDomain =
      actionType === 'dns_block_domain' || policy.id === 'pol-dns-tracker'
        ? this.resolveIncidentTargetDomain(incident)
        : undefined;
    const { targetIp, targetSegment } = this.resolveIncidentTargetIp(incident);
    if (actionType !== 'dns_block_domain' && actionType !== 'dry_run_only') {
      this.assertDeviceHoldsIp(incident, targetIp);
      this.assertAddressNotShared(incident, targetIp);
    }
    const executionId = `act-${crypto.randomUUID().slice(0, 8)}`;

    const needsApproval = effectiveLevel === 'L3';
    const execution: ActionExecution = {
      id: executionId,
      incidentId: incident.id,
      policyId: policy.id,
      targetLabel: targetDomain
        ? `${incident.deviceHostname} · ${targetDomain}`
        : targetIp && incident.deviceHostname !== targetIp
          ? `${incident.deviceHostname} (${targetIp}) · ${incident.recommendedAction}`
          : `${incident.deviceHostname} · ${incident.recommendedAction}`,
      targetDomain,
      targetIp,
      targetSegment,
      enforcementMode: 'simulated',
      actionType,
      autonomyLevel: effectiveLevel,
      status: needsApproval ? 'awaiting_approval' : 'dry_run',
      ttlSeconds: ttl,
      expiresAt: null,
      executedBy: this.currentActor().actor,
      verificationDetail: needsApproval
        ? 'Aguardando aprovação humana explícita (L3) antes de aplicar contenção no adaptador.'
        : 'Modo L0 (Observar): simulação concluída sem alterar firewall, DNS ou encaminhamento.',
      rollbackAvailable: false,
      createdAt: new Date().toISOString(),
    };

    if (effectiveLevel === 'L1' || effectiveLevel === 'L2') {
      await this.applyBlock(execution, incident, incident.siteId, `Ação ${effectiveLevel}.`);
    } else {
      this.state.executions.unshift(execution);
    }
    this.addAudit({
      eventType: effectiveLevel === 'L0' ? 'action.proposed' : 'action.executed',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: execution.id,
      outcome: execution.enforcementMode === 'simulated' ? 'simulated' : 'success',
      detail: `${execution.verificationDetail} (Política: ${policy.name})`,
    });

    this.notify();
    return { execution: structuredClone(execution), state: this.getState() };
  }

  async approveL3Execution(executionId: string): Promise<WorkspaceState> {
    this.assertCanMutate('policy_admin');
    if (this.state.context.killSwitchActive) {
      throw new Error('Kill Switch ativo: aprovação bloqueada.');
    }
    const exec = this.state.executions.find((e) => e.id === executionId);
    if (!exec || exec.status !== 'awaiting_approval') {
      throw new Error('Execução não está aguardando aprovação L3.');
    }

    const inc = this.state.incidents.find((i) => i.id === exec.incidentId);
    const currentIp = inc && isFirewallBlock(exec) ? this.resolveIncidentTargetIp(inc).targetIp : undefined;
    if (inc && currentIp) this.assertAddressNotShared(inc, currentIp);
    if (currentIp && canonicalIp(currentIp) !== canonicalIp(exec.targetIp ?? '')) {
      throw new Error(
        `Bloqueio não aplicado: o alvo mudou de ${exec.targetIp} para ${currentIp}, e o endereço antigo pode ser de outro dispositivo. Proponha o bloqueio novamente.`,
      );
    }
    if (inc && isFirewallBlock(exec)) this.assertDeviceHoldsIp(inc, currentIp);
    await this.applyBlock(exec, inc, inc?.siteId, `Aprovado por ${this.currentActor().actor}.`);

    this.addAudit({
      eventType: 'action.approved',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: exec.id,
      outcome: exec.enforcementMode === 'live' ? 'success' : 'simulated',
      detail: `Ação L3 "${exec.targetLabel}": ${exec.verificationDetail}`,
    });
    this.notify();
    return this.getState();
  }

  async rollbackExecution(executionId: string): Promise<WorkspaceState> {
    this.assertCanMutate('operator');
    const exec = this.state.executions.find((e) => e.id === executionId);
    if (!exec || !exec.rollbackAvailable) {
      throw new Error('Esta execução não possui rollback disponível no momento.');
    }

    const by = this.currentActor();
    this.beginRemoval(exec, 'rolled_back', by);
    this.notify();
    await this.attemptRemoval(exec.id, by);
    return this.getState();
  }

  async triggerKillSwitch(active: boolean): Promise<WorkspaceState> {
    if (active) {
      this.assertCanMutate('operator');
      this.state.context.killSwitchActive = true;
      this.state.context.globalAutonomy = 'L0';
      const by = this.currentActor();
      const affected = this.state.executions.filter((e) =>
        ['awaiting_approval', 'applying', 'active', 'verified', 'removal_pending'].includes(e.status),
      );
      for (const exec of affected) {
        if (exec.status === 'awaiting_approval') this.finishRemoval(exec, 'aborted_kill_switch', by);
        else this.beginRemoval(exec, 'aborted_kill_switch', by);
      }
      const pending = affected.filter((e) => e.status === 'removal_pending');
      // Not awaited: an offline gateway or DNS server must not delay the kill switch.
      for (const exec of pending) void this.attemptRemoval(exec.id, by);
      const summary = `${affected.length - pending.length} ação(ões) encerrada(s) e ${pending.length} bloqueio(s) real(is) em remoção, pendente(s) de confirmação`;

      this.addAudit({
        eventType: 'kill_switch.triggered',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: 'global-kill-switch',
        outcome: 'success',
        detail: `Parada de Emergência acionada: ${summary}; autonomia travada em L0. Tráfego do gateway preservado.`,
      });

      void this.dispatchAlertToDestinations(
        {
          trigger: 'kill_switch',
          severity: 'critical',
          title: 'Parada de Emergência (Kill Switch) Acionada',
          summary: `Kill Switch ativado por ${this.currentActor().actor}. ${summary}; autonomia travada em L0.`,
          source: 'kill-switch',
          occurredAt: new Date().toISOString(),
        },
        ['kill_switch'],
      );
    } else {
      this.assertCanMutate('policy_admin');
      this.state.context.killSwitchActive = false;
      this.addAudit({
        eventType: 'kill_switch.reset',
        actor: this.currentActor().actor,
        role: this.currentActor().role,
        targetId: 'global-kill-switch',
        outcome: 'success',
        detail:
          'Kill Switch liberado pelo administrador; sistema permanece em L0 (Observar) até ajuste explícito.',
      });
    }

    this.notify();
    return this.getState();
  }
}
