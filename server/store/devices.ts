import crypto from 'node:crypto';
import type {
  Incident,
  NetworkDevice,
  OpenShieldEventV1,
  WorkspaceState,
} from '../../src/types/openshield.ts';
import type { ClientQueryStats } from '../adapters/dnsAdapters.ts';
import { canonicalIp } from '../adapters/firewallAdapter.ts';
import {
  type DiscoveredDeviceHint,
  mapOpenWrtNeighbors,
  normalizeIpAddress,
  parseIp4NeighText,
  parseOpenWrtCommandOutput,
} from '../adapters/openwrtAdapter.ts';
import { BlockStore } from './blocks.ts';
import { isDnsBlock, isFirewallBlock, macKey } from './shared.ts';

/** Devices, their addresses and the sites they move between. */
export abstract class DeviceStore extends BlockStore {
  /**
   * A router can still list a device that left. So a device moves only when it appears at another
   * site, or when its own site no longer lists it.
   */
  protected hasMovedToSite(device: NetworkDevice, siteId: string): boolean {
    const isListed = (site: string) =>
      Date.now() - (Date.parse(device.listedAt?.[site] ?? '') || 0) < this.recentListingMs();
    return !isListed(siteId) || !isListed(device.siteId);
  }

  /** How long a live listing counts as recent. */
  protected recentListingMs(): number {
    const intervalSeconds = this.state.context.periodicSync?.intervalSeconds || 60;
    return Math.max(15 * 60, 3 * intervalSeconds) * 1000;
  }

  protected moveDeviceToSite(device: NetworkDevice, siteId: string, ip: string): void {
    const siteName = (id: string) => this.state.context.sites.find((s) => s.id === id)?.name ?? id;
    this.addAudit({
      eventType: 'device.updated',
      ...this.currentActor(),
      targetId: device.id,
      outcome: 'success',
      detail: `Dispositivo "${device.hostname}" mudou do site "${siteName(device.siteId)}" (${device.ip}) para "${siteName(siteId)}" (${ip}).`,
    });
    device.siteId = siteId;
    device.ip = ip;
    // A block at the old site does not contain the device at the new one.
    if (device.status === 'isolated') device.status = 'attention';
    const isBlocked = this.listOutstandingBlocks({ ip }).some((e) => this.isBlockTarget(e, device));
    if (isBlocked && device.deviceType !== 'router') device.status = 'isolated';
    for (const incident of this.state.incidents) {
      if (['open', 'investigating', 'contained'].includes(incident.status)) this.followDevice(incident);
    }
  }

  /** Moves an incident to the site of its device. */
  protected followDevice(incident: Incident): void {
    const device = this.state.devices.find((d) => d.id === incident.deviceId);
    // An incident with srcIp is about an external source, which stays where it was seen.
    if (incident.srcIp || !device || incident.siteId === device.siteId) return;
    const executions = this.state.executions.filter((e) => e.incidentId === incident.id);
    for (const exec of executions) {
      if (exec.status !== 'awaiting_approval') exec.siteId ??= incident.siteId;
    }
    incident.siteId = device.siteId;
    // A firewall block at the old site no longer contains the device. A DNS block still does.
    const isContained = executions.some(
      (e) =>
        (e.status === 'active' || e.status === 'verified') &&
        (isDnsBlock(e) || (isFirewallBlock(e) && this.isBlockTarget(e, device))),
    );
    if (incident.status === 'contained' && !isContained) incident.status = 'investigating';
  }

  protected noteAddress(device: NetworkDevice, siteId: string, ip: string, nowIso: string): void {
    const now = Date.parse(nowIso);
    const age = (iso: string) => now - Date.parse(iso);
    const DAY_MS = 24 * 60 * 60 * 1000;
    const addresses = (device.addresses ?? []).filter((a) => age(a.lastAt) < 7 * DAY_MS);
    if (!device.addresses && device.ip && device.ip !== ip) {
      addresses.push({ siteId: device.siteId, ip: device.ip, firstAt: device.lastSeenAt, lastAt: device.lastSeenAt });
    }
    const current = addresses.find((a) => a.siteId === siteId && a.ip === ip && age(a.lastAt) < DAY_MS);
    if (current) current.lastAt = nowIso;
    else addresses.push({ siteId, ip, firstAt: nowIso, lastAt: nowIso });
    device.addresses = addresses;
  }

  /** Other addresses that the device had at the same time as `ip`, as machines behind a repeater do. */
  protected addressesSharedWith(device: NetworkDevice, ip: string): string[] {
    const inSite = (device.addresses ?? []).filter((a) => a.siteId === device.siteId);
    const periods = inSite.filter((a) => canonicalIp(a.ip) === canonicalIp(ip));
    return inSite
      .filter((a) => !periods.includes(a) && periods.some((p) => a.firstAt <= p.lastAt && p.firstAt <= a.lastAt))
      .map((a) => canonicalIp(a.ip));
  }

  /** Only the latest sync of a gateway counts, while the gateway is in use at the site. */
  protected isCurrentReport(gatewayId: string, siteId: string, at: string): boolean {
    const gateway = this.state.integrations.find((i) => i.id === gatewayId);
    return gateway?.mode === 'live' && gateway.siteId === siteId && at >= (gateway.lastSyncedAt ?? '');
  }

  /** Tells if a gateway that still answers lists the device as live, and did so shortly before `at`. */
  protected isListedLive(device: NetworkDevice, siteId: string, at: string, exceptGatewayId?: string): boolean {
    return Object.entries(device.liveOn ?? {}).some(
      ([id, seenAt]) =>
        id !== exceptGatewayId &&
        this.isCurrentReport(id, siteId, seenAt) &&
        this.state.integrations.find((i) => i.id === id)?.status === 'connected' &&
        Date.parse(at) - Date.parse(seenAt) < this.recentListingMs(),
    );
  }

  /** Tells if a stale row has an address that the device had before its last live listing. */
  protected isOldAddress(device: NetworkDevice, siteId: string, ip: string, gatewayId = ''): boolean {
    const liveAt = device.listedAt?.[siteId];
    const periods = (device.addresses ?? []).filter((a) => a.siteId === siteId && a.ip === ip);
    if (!liveAt || !periods.some((a) => a.firstAt <= liveAt)) return false;
    // A neighbour table has one row for each address. If another device had this row since, the device took it back.
    const isTakenBack = this.state.devices.some((d) => {
      const seenAt = d !== device && d.siteId === siteId && d.ip === ip ? d.liveOn?.[gatewayId] : undefined;
      return seenAt !== undefined && periods.every((a) => a.lastAt < seenAt);
    });
    return !isTakenBack;
  }

  protected upsertDiscoveredDevices(hints: DiscoveredDeviceHint[], siteId: string, gatewayId?: string): number {
    let addedOrUpdated = 0;
    const nowIso = new Date().toISOString();
    const key = gatewayId ?? siteId;
    const before = new Map(this.state.devices.map((d) => [d.id, d.remembered?.[key]?.ips]));
    const remember = (device: NetworkDevice, ips: string[]) => {
      const entry = device.remembered?.[key];
      const known = entry?.at === nowIso ? entry.ips : {};
      const added = ips.map(canonicalIp).map((ip) => [ip, before.get(device.id)?.[ip] ?? nowIso]);
      const updated = { siteId, at: nowIso, ips: { ...known, ...Object.fromEntries(added) } };
      device.remembered = { ...device.remembered, [key]: updated };
    };

    for (const hint of hints) {
      const remembered = hint.rememberedIps;
      const isLive = !remembered && !hint.isStale;
      const hintMacUp = hint.mac?.trim().toUpperCase();
      const validHintMac =
        hintMacUp && hintMacUp !== 'NÃO INFORMADO' && hintMacUp !== '00:00:00:00:00:00'
          ? hintMacUp
          : undefined;

      const hintMac = macKey(validHintMac);
      const { devices } = this.state;
      // An address can be reused by another device, and by another site. A known MAC tells them apart.
      const existing =
        devices.find((d) => hint.id && d.id === hint.id) ??
        devices.find((d) => hintMac && macKey(d.mac) === hintMac) ??
        devices.find(
          (d) => d.siteId === siteId && d.ip === hint.ip && (!hintMac || !macKey(d.mac) || macKey(d.mac) === hintMac),
        );

      let isNewHolder = isLive;
      if (existing) {
        if (gatewayId) existing.listedBy = [...new Set([...(existing.listedBy ?? []), gatewayId])];
        const isElsewhere = existing.siteId !== siteId && hintMac !== '' && macKey(existing.mac) === hintMac;
        const hasMoved = isElsewhere && this.hasMovedToSite(existing, siteId);
        if (remembered) remember(existing, remembered);
        if (isLive) {
          existing.listedAt = { ...existing.listedAt, [siteId]: nowIso };
          if (gatewayId) existing.liveOn = { ...existing.liveOn, [gatewayId]: nowIso };
        }
        if (isElsewhere && !(isLive && hasMoved)) continue;
        if (hasMoved) this.moveDeviceToSite(existing, siteId, hint.ip);
        let isOldAddress = Boolean(remembered);
        if (hint.isStale && hint.ip !== existing.ip) {
          isOldAddress = this.isOldAddress(existing, siteId, hint.ip, gatewayId);
          // It is not clear who has the address if another device holds it, or if another gateway sees this one live.
          const isUnclear = isOldAddress
            ? devices.some((d) => d !== existing && d.siteId === siteId && d.ip === hint.ip)
            : this.isListedLive(existing, siteId, nowIso, gatewayId);
          if (isUnclear) {
            remember(existing, [hint.ip]);
            isOldAddress = true;
          }
        }
        if (!remembered && hint.ip && (existing.ip === hint.ip || (hintMac && macKey(existing.mac) === hintMac))) {
          this.noteAddress(existing, siteId, hint.ip, nowIso);
        }
        existing.lastSeenAt = nowIso;
        if (validHintMac && (!existing.mac || existing.mac === 'Não informado')) {
          existing.mac = validHintMac;
        }
        // A remembered address may belong to another machine by now.
        if (hint.ip && hintMac && macKey(existing.mac) === hintMac && !(existing.ip && isOldAddress)) {
          isNewHolder ||= existing.ip !== hint.ip;
          existing.ip = hint.ip;
        }
        if (
          hint.hostname &&
          hint.hostname !== '(sem-nome)' &&
          (!existing.hostname ||
            existing.hostname === '(sem-nome)' ||
            existing.hostname.startsWith('host-'))
        ) {
          existing.hostname = hint.hostname;
        }
        // A name entry does not tell the interface.
        if (hint.interfaceName && !remembered) {
          existing.interfaceName = hint.interfaceName;
        }
        if (hint.segment && !remembered) {
          existing.segment = hint.segment;
        }
        if (
          hint.vendor &&
          (existing.vendor === 'Configurado manualmente' ||
            existing.vendor === 'Descoberto via Rede')
        ) {
          existing.vendor = hint.vendor;
        }
        addedOrUpdated += 1;
      } else {
        isNewHolder = !remembered;
        const cleanId =
          hint.id?.trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-') ||
          `dev-${hint.hostname.toLowerCase().replace(/[^a-z0-9]/g, '-').slice(0, 18)}-${crypto.randomUUID().slice(0, 4)}`;
        const added: NetworkDevice = {
          id: cleanId,
          hostname: hint.hostname,
          ip: hint.ip,
          mac: validHintMac || 'Não informado',
          listedAt: isLive ? { [siteId]: nowIso } : {},
          liveOn: isLive && gatewayId ? { [gatewayId]: nowIso } : {},
          listedBy: gatewayId ? [gatewayId] : [],
          addresses: hint.ip && !remembered ? [{ siteId, ip: hint.ip, firstAt: nowIso, lastAt: nowIso }] : [],
          vendor: hint.vendor || 'Descoberto via Rede',
          interfaceName: hint.interfaceName || 'br-lan',
          segment: hint.segment,
          siteId,
          riskScore: 8,
          status: 'nominal',
          lastSeenAt: nowIso,
          dnsQueries24h: 0,
          blockedQueries24h: 0,
          deviceType: hint.deviceType,
        };
        if (remembered) remember(added, remembered);
        this.state.devices.push(added);
        addedOrUpdated += 1;
      }
      // Lookups by address use the first match, so the current holder goes before a device that had it earlier.
      const holder = hintMac && isNewHolder ? this.state.devices.find((d) => d.siteId === siteId && macKey(d.mac) === hintMac) : undefined;
      const first = holder && this.state.devices.find((d) => d.siteId === siteId && d.ip === holder.ip);
      if (holder && first !== holder) {
        this.state.devices = [holder, ...this.state.devices.filter((d) => d !== holder)];
      }
    }
    return addedOrUpdated;
  }

  protected findDeviceForTelemetry(ref: {
    deviceId?: string;
    ip?: string;
    hostname?: string;
    siteId: string;
  }): NetworkDevice | undefined {
    const id = ref.deviceId?.trim();
    if (id && id !== 'lan-client' && id !== 'manual') {
      const byId = this.state.devices.find((d) => d.id === id);
      if (byId) return byId;
    }

    // Sites can use the same private addresses and names.
    const siteDevices = this.state.devices.filter((d) => d.siteId === ref.siteId);
    const rawHost = ref.hostname?.trim();
    const cleanedHostIp = rawHost ? normalizeIpAddress(rawHost) : '';
    const cleanedRefIp = ref.ip ? normalizeIpAddress(ref.ip) : '';
    const ipCandidate =
      cleanedRefIp ||
      (cleanedHostIp && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(cleanedHostIp) ? cleanedHostIp : '');
    if (ipCandidate) {
      const byIp = siteDevices.find((d) => normalizeIpAddress(d.ip) === ipCandidate);
      if (byIp) return byIp;
    }

    if (
      rawHost &&
      rawHost !== '(sem-nome)' &&
      rawHost !== '(unnamed)' &&
      rawHost !== 'cliente-lan' &&
      rawHost !== 'lan-client'
    ) {
      const hostLower = rawHost.toLowerCase();
      const byExactHost = siteDevices.find(
        (d) => d.hostname.toLowerCase() === hostLower,
      );
      if (byExactHost) return byExactHost;

      const baseHost = hostLower.split('.')[0];
      if (baseHost && baseHost.length >= 2) {
        const byBaseHost = siteDevices.find((d) => {
          const dLower = d.hostname.toLowerCase();
          if (dLower === '(sem-nome)' || dLower === '(unnamed)') return false;
          return dLower.split('.')[0] === baseHost;
        });
        if (byBaseHost) return byBaseHost;
      }
    }

    return undefined;
  }

  protected refreshDeviceFlowCounters(
    matchedIds: Set<string>,
    siteId: string,
    clientStats?: ClientQueryStats[],
  ): void {
    const statsByDeviceId = new Map<string, { queries: number; blocked: number }>();
    if (clientStats) {
      for (const stat of clientStats) {
        const dev = this.findDeviceForTelemetry({ ip: stat.ip, hostname: stat.hostname, siteId });
        if (!dev) continue;
        const prev = statsByDeviceId.get(dev.id) ?? { queries: 0, blocked: 0 };
        prev.queries += stat.queries;
        prev.blocked += stat.blocked;
        statsByDeviceId.set(dev.id, prev);
        matchedIds.add(dev.id);
      }
    }

    for (const devId of matchedIds) {
      const dev = this.state.devices.find((d) => d.id === devId);
      if (!dev) continue;

      let sumQueries = 0;
      let sumBlocked = 0;
      let suspiciousHits = 0;
      for (const ins of this.state.dnsInsights) {
        const sameSite = !ins.siteId || ins.siteId === dev.siteId;
        if (ins.deviceId === dev.id || (sameSite && dev.ip && ins.deviceIp === dev.ip)) {
          sumQueries += ins.queriesCount;
          sumBlocked += ins.blockedCount;
          if (ins.classification === 'suspicious') suspiciousHits += 1;
        }
      }

      const statTotals = statsByDeviceId.get(dev.id);
      dev.dnsQueries24h = Math.max(
        dev.dnsQueries24h,
        sumQueries,
        statTotals?.queries ?? 0,
      );
      dev.blockedQueries24h = Math.max(
        dev.blockedQueries24h,
        sumBlocked,
        statTotals?.blocked ?? 0,
      );

      if (dev.blockedQueries24h > 0 || suspiciousHits > 0) {
        const computedRisk = Math.min(
          92,
          12 + Math.min(35, dev.blockedQueries24h * 2) + suspiciousHits * 15,
        );
        if (computedRisk > dev.riskScore) {
          dev.riskScore = computedRisk;
        }
        if (dev.status === 'nominal' && dev.riskScore >= 50) {
          dev.status = 'attention';
        }
      }
    }
  }

  addDevice(input: {
    id?: string;
    hostname: string;
    ip: string;
    mac?: string;
    vendor?: string;
    interfaceName?: string;
    segment: NetworkDevice['segment'];
    siteId?: string;
    deviceType: NetworkDevice['deviceType'];
  }): WorkspaceState {
    this.assertCanMutate('operator');
    const hostname = input.hostname.trim();
    const ip = input.ip.trim();
    if (!hostname || !ip) {
      throw new Error('Hostname e endereço IP do dispositivo são obrigatórios.');
    }

    const cleanId =
      input.id?.trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-') ||
      `dev-${hostname.toLowerCase().replace(/[^a-z0-9]/g, '-').slice(0, 18)}-${crypto.randomUUID().slice(0, 4)}`;

    if (this.state.devices.some((d) => d.id === cleanId)) {
      throw new Error(`Dispositivo "${cleanId}" já existe no inventário.`);
    }

    const newDevice: NetworkDevice = {
      id: cleanId,
      hostname,
      ip,
      mac: input.mac?.trim() || 'Não informado',
      vendor: input.vendor?.trim() || 'Configurado manualmente',
      interfaceName: input.interfaceName?.trim() || 'br-lan',
      segment: input.segment,
      siteId: input.siteId?.trim() || this.state.context.activeSiteId,
      riskScore: 10,
      status: 'nominal',
      lastSeenAt: new Date().toISOString(),
      dnsQueries24h: 0,
      blockedQueries24h: 0,
      deviceType: input.deviceType,
    };

    this.state.devices.push(newDevice);
    this.addAudit({
      eventType: 'device.added',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: newDevice.id,
      outcome: 'success',
      detail: `Dispositivo "${newDevice.hostname}" (${newDevice.ip}) adicionado em ${newDevice.segment}.`,
    });
    this.notify();
    return this.getState();
  }

  importOpenWrtMapping(input: {
    rawOutput?: string;
    netDump?: unknown;
    hostHints?: unknown;
    ipNeighText?: string;
    siteId?: string;
  }): {
    discoveredCount: number;
    devices: DiscoveredDeviceHint[];
    state: WorkspaceState;
  } {
    this.assertCanMutate('operator');
    const siteId = input.siteId?.trim() || this.state.context.activeSiteId;

    let hints: DiscoveredDeviceHint[] = [];
    if (input.ipNeighText || input.netDump || input.hostHints) {
      const ipNeighRows = parseIp4NeighText(input.ipNeighText ?? '');
      hints = mapOpenWrtNeighbors({
        netDump: input.netDump,
        hostHints: input.hostHints,
        ipNeighRows,
        defaultVendor: 'Mapeado via OpenWrt (ubus + ip neigh)',
      });
    } else if (input.rawOutput?.trim()) {
      hints = parseOpenWrtCommandOutput(input.rawOutput);
    }

    if (hints.length === 0) {
      throw new Error(
        'Nenhum dispositivo válido encontrado na saída OpenWrt. Formato esperado: <NOME> <MAC> <IP> <INTERFACE>.',
      );
    }

    const discoveredCount = this.upsertDiscoveredDevices(hints, siteId);
    const interfacesFound = Array.from(
      new Set(hints.map((h) => h.interfaceName).filter(Boolean)),
    );

    const gatewaySourceId =
      this.state.integrations.find((i) => i.domain === 'gateway')?.id ?? 'openwrt-gateway';
    const nowIso = new Date().toISOString();
    const discoveryEvent: OpenShieldEventV1 = {
      eventId: `ev-${crypto.randomUUID().slice(0, 8)}`,
      schemaVersion: 'openshield.event.v1',
      occurredAt: nowIso,
      sourceIntegrationId: gatewaySourceId,
      eventType: 'gateway.discovery',
      severity: 'info',
      dataSource: 'live',
      summary: `Mapeamento OpenWrt (ubus + ip -4 neigh) aplicado: ${discoveredCount} dispositivo(s) em ${interfacesFound.join(', ') || 'br-lan'}.`,
      payload: {
        discoveredCount,
        interfaces: interfacesFound,
        mappingMethod: 'ubus_network_interface_host_hints_ip4_neigh',
      },
    };
    this.persistence.persistEvent(discoveryEvent);
    this.state.events.unshift(discoveryEvent);
    if (this.state.events.length > 150) {
      this.state.events.length = 150;
    }

    this.addAudit({
      eventType: 'device.added',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: siteId,
      outcome: 'success',
      detail: `Mapeamento OpenWrt importado: ${discoveredCount} dispositivo(s) sincronizado(s) na topologia.`,
    });
    this.notify();

    return {
      discoveredCount,
      devices: hints,
      state: this.getState(),
    };
  }

  updateDevice(
    id: string,
    patch: Partial<
      Pick<
        NetworkDevice,
        'hostname' | 'ip' | 'mac' | 'vendor' | 'interfaceName' | 'segment' | 'siteId' | 'deviceType' | 'status'
      >
    >,
  ): WorkspaceState {
    this.assertCanMutate('operator');
    const dev = this.state.devices.find((d) => d.id === id);
    if (!dev) {
      throw new Error(`Dispositivo "${id}" não encontrado.`);
    }

    if (patch.hostname !== undefined && patch.hostname.trim()) dev.hostname = patch.hostname.trim();
    if (patch.mac !== undefined) dev.mac = patch.mac.trim() || 'Não informado';
    if (patch.vendor !== undefined) dev.vendor = patch.vendor.trim() || 'Configurado manualmente';
    if (patch.interfaceName !== undefined && patch.interfaceName.trim()) dev.interfaceName = patch.interfaceName.trim();
    if (patch.segment !== undefined) dev.segment = patch.segment;
    if (patch.deviceType !== undefined) dev.deviceType = patch.deviceType;
    if (patch.status !== undefined) dev.status = patch.status;
    const ip = patch.ip?.trim() || dev.ip;
    const siteId = patch.siteId?.trim() || dev.siteId;
    if (siteId !== dev.siteId) this.moveDeviceToSite(dev, siteId, ip);
    if (ip !== dev.ip) {
      dev.addresses = undefined;
      dev.remembered = undefined;
      dev.liveOn = undefined;
    }
    dev.ip = ip;
    dev.lastSeenAt = new Date().toISOString();

    this.addAudit({
      eventType: 'device.updated',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: dev.id,
      outcome: 'success',
      detail: `Dispositivo "${dev.hostname}" (${dev.ip}) atualizado.`,
    });
    this.notify();
    return this.getState();
  }

  removeDevice(id: string): WorkspaceState {
    this.assertCanMutate('operator');
    const idx = this.state.devices.findIndex((d) => d.id === id);
    if (idx < 0) {
      throw new Error(`Dispositivo "${id}" não encontrado.`);
    }
    const [removed] = this.state.devices.splice(idx, 1);
    for (const incident of this.state.incidents) {
      if (incident.deviceId === id) incident.removedDeviceMac = macKey(removed.mac) || undefined;
    }
    this.addAudit({
      eventType: 'device.removed',
      actor: this.currentActor().actor,
      role: this.currentActor().role,
      targetId: id,
      outcome: 'success',
      detail: `Dispositivo "${removed.hostname}" (${removed.ip}) removido do inventário.`,
    });
    this.notify();
    return this.getState();
  }
}
