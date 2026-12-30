import crypto from 'node:crypto';
import type { DnsInsight, WorkspaceState } from '../../src/types/openshield.ts';
import { pushDnsRuleLive } from '../adapters/dnsAdapters.ts';
import { IntegrationStore } from './integrations.ts';

/** Manual DNS lists. */
export abstract class DnsStore extends IntegrationStore {
  /** Tries every live DNS server. If any fails, records the result of each one and throws. */
  protected async pushDnsRuleToServers(
    eventType: 'dns.added' | 'dns.list_updated',
    domain: string,
    listStatus: DnsInsight['listStatus'],
  ): Promise<string[]> {
    const by = this.currentActor();
    const notes: string[] = [];
    let failed = false;
    for (const server of this.state.integrations.filter((a) => a.domain === 'dns' && a.mode === 'live')) {
      const cred = this.getCredential(server);
      try {
        notes.push(
          await pushDnsRuleLive(server.kind, server.name, server.liveEndpointUrl, domain, listStatus, {
            username: cred?.username,
            secret: cred?.secret,
          }),
        );
      } catch (err) {
        failed = true;
        notes.push(`${server.name}: falhou (${err instanceof Error ? err.message : 'erro desconhecido'})`);
      }
    }
    if (failed) {
      const detail = `Alteração de "${domain}" para "${listStatus}" incompleta. ${notes.join(' · ')}`;
      this.addAudit({ eventType, ...by, targetId: domain, outcome: 'denied', detail });
      this.notify();
      throw new Error(detail);
    }
    return notes;
  }

  async addDnsInsight(input: {
    domain: string;
    category?: DnsInsight['category'];
    classification?: DnsInsight['classification'];
    deviceHostname?: string;
    listStatus?: DnsInsight['listStatus'];
  }): Promise<WorkspaceState> {
    this.assertCanMutate('operator');
    const normalized = input.domain.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    if (!normalized || !/^[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]$/i.test(normalized) || !normalized.includes('.')) {
      throw new Error('Informe um domínio válido (ex.: tracker.exemplo.com).');
    }

    const listStatus: DnsInsight['listStatus'] = input.listStatus ?? 'monitored';
    const classification: DnsInsight['classification'] = input.classification ?? 'tracker';
    const category: DnsInsight['category'] =
      input.category ??
      (classification === 'tracker'
        ? 'Telemetria & Rastreador'
        : classification === 'suspicious'
          ? 'Suspeito / DGA'
          : 'Serviço Local');
    const hostname = input.deviceHostname?.trim() || 'manual-lan';

    this.assertManualDnsChange(normalized, listStatus);
    // A new domain has no rule to remove.
    const mayHaveRule = this.state.dnsInsights.some(
      (d) => d.domain.trim().toLowerCase() === normalized && d.listStatus !== 'monitored',
    );
    const syncNotes =
      listStatus === 'monitored' && !mayHaveRule
        ? []
        : await this.pushDnsRuleToServers('dns.added', normalized, listStatus);

    const matchingEntries = this.state.dnsInsights.filter(
      (d) => d.domain.trim().toLowerCase() === normalized,
    );
    if (matchingEntries.length > 0) {
      for (const entry of matchingEntries) {
        entry.category = category;
        entry.classification = classification;
        entry.listStatus = listStatus;
        entry.lastQueriedAt = new Date().toISOString();
      }
      matchingEntries[0].deviceHostname = hostname;
    } else {
      this.state.dnsInsights.unshift({
        id: `dns-${crypto.randomUUID().slice(0, 8)}`,
        domain: normalized,
        category,
        classification,
        deviceId: this.state.devices.find((d) => d.hostname === hostname)?.id ?? 'manual',
        deviceHostname: hostname,
        queriesCount: 1,
        blockedCount: listStatus === 'blocked' ? 1 : 0,
        listStatus,
        lastQueriedAt: new Date().toISOString(),
      });
    }

    const suffix = syncNotes.length > 0 ? ` (${syncNotes.join(' · ')})` : '';
    this.addAudit({
      eventType: 'dns.added',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: normalized,
      outcome: 'success',
      detail: `Domínio "${normalized}" adicionado em Privacidade DNS com status "${listStatus}".${suffix}`,
    });
    this.notify();
    return this.getState();
  }

  async updateDnsListStatus(
    id: string,
    listStatus: DnsInsight['listStatus'],
  ): Promise<WorkspaceState> {
    this.assertCanMutate('operator');
    const item = this.state.dnsInsights.find((d) => d.id === id);
    if (!item) {
      throw new Error('Domínio DNS não encontrado.');
    }

    this.assertManualDnsChange(item.domain, listStatus);
    const syncNotes = await this.pushDnsRuleToServers('dns.list_updated', item.domain, listStatus);

    const suffix = syncNotes.length > 0 ? ` (${syncNotes.join(' · ')})` : '';
    const domLow = item.domain.trim().toLowerCase();
    for (const d of this.state.dnsInsights) {
      if (d.domain.trim().toLowerCase() === domLow) {
        d.listStatus = listStatus;
      }
    }
    this.addAudit({
      eventType: 'dns.list_updated',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: item.domain,
      outcome: 'success',
      detail: `Domínio "${item.domain}" movido para status "${listStatus}".${suffix}`,
    });
    this.notify();
    return this.getState();
  }
}
