import { Laptop, Router, Server, Smartphone, Video } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { type DeviceHealthInfo } from '../lib/deviceHealth';
import type { DnsInsight, NetworkDevice, WorkspaceState } from '../types/openshield';

export const DEFAULT_SEGMENTS: NetworkDevice['segment'][] = ['LAN Confiável', 'IoT / Convidados', 'Escritório / VPN'];

export const OPENWRT_MAP_COMMAND = `NET=$(ubus call network.interface dump); HINTS=$(ubus call luci-rpc getHostHints); ip -4 neigh show | awk '{
  ip=$1; dev=""; mac="";
  for(i=1;i<=NF;i++){
    if($i=="dev") dev=$(i+1);
    if($i=="lladdr") mac=$(i+1);
  }
  if(mac!="" && dev!="") print mac, ip, dev
}' | while read MAC IP DEV; do
  MAC_UP=$(echo "$MAC" | awk '{print toupper($0)}')
  NAME=$(echo "$HINTS" | jsonfilter -e "@['$MAC_UP'].name" 2>/dev/null)
  [ -z "$NAME" ] && NAME=$(echo "$HINTS" | jsonfilter -e "@['$MAC'].name" 2>/dev/null)
  IFACE=$(echo "$NET" | jsonfilter -e "@.interface[@.l3_device='$DEV'].interface" | head -n1)
  [ -z "$IFACE" ] && IFACE=$(echo "$NET" | jsonfilter -e "@.interface[@.device='$DEV'].interface" | head -n1)
  printf "%-22s %-18s %-16s %s\\n" "\${NAME:-(sem-nome)}" "$MAC" "$IP" "\${IFACE:-$DEV}"
done`;

export function DeviceIcon({ type }: { type: NetworkDevice['deviceType'] }) {
  if (type === 'router') return <Router className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />;
  if (type === 'server') return <Server className="w-4 h-4 text-slate-600 dark:text-slate-300 shrink-0" />;
  if (type === 'iot') return <Video className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />;
  if (type === 'mobile') return <Smartphone className="w-4 h-4 text-slate-600 dark:text-slate-300 shrink-0" />;
  return <Laptop className="w-4 h-4 text-slate-600 dark:text-slate-300 shrink-0" />;
}

export function DeviceHealthBadge({ health }: { health: DeviceHealthInfo }) {
  const { t } = useTranslation();

  const meta =
    health.status === 'offline'
      ? {
          label: t('common.offline'),
          badgeClass:
            'border-red-200 bg-red-50 text-red-700 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300',
          dotClass: 'bg-red-500 dark:bg-red-400',
        }
      : health.status === 'high_latency'
        ? {
            label: t('devices.healthHighLatency'),
            badgeClass:
              'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-300',
            dotClass: 'bg-amber-500 dark:bg-amber-400',
          }
        : {
            label: t('common.online'),
            badgeClass:
              'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-800/70 dark:bg-emerald-950/40 dark:text-emerald-300',
            dotClass: 'bg-emerald-500 dark:bg-emerald-400',
          };

  const titleParts = [meta.label];
  if (health.latencyMs !== null) {
    titleParts.push(t('devices.healthLatencyMs', { ms: health.latencyMs }));
  }
  if (health.lastSeenMinutesAgo !== null) {
    titleParts.push(t('devices.healthLastSeenAgo', { minutes: health.lastSeenMinutesAgo }));
  }

  return (
    <span
      title={titleParts.join(' · ')}
      className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border text-[10px] font-medium leading-none whitespace-nowrap shrink-0 ${meta.badgeClass}`}
    >
      <span aria-hidden="true" className={`w-1.5 h-1.5 rounded-full shrink-0 ${meta.dotClass}`} />
      <span>{meta.label}</span>
    </span>
  );
}

export interface AggregatedDomainFlow {
  domain: string;
  category: DnsInsight['category'] | 'Evento de Rede';
  classification: DnsInsight['classification'];
  listStatus: DnsInsight['listStatus'];
  queriesCount: number;
  blockedCount: number;
  lastQueriedAt: string;
}

export function normalizeIp(raw?: unknown): string {
  if (typeof raw !== 'string') return '';
  let val = raw.trim();
  if (!val) return '';
  if (val.startsWith('[') && val.includes(']')) {
    val = val.slice(1, val.indexOf(']'));
  }
  if (val.toLowerCase().startsWith('::ffff:')) {
    val = val.slice(7);
  }
  return val.toLowerCase();
}

export function getTopDomainsForDevice(
  device: NetworkDevice,
  state: WorkspaceState,
  limit = 5,
): AggregatedDomainFlow[] {
  const byDomain = new Map<string, AggregatedDomainFlow>();
  const hostLower = device.hostname.toLowerCase();
  const normDeviceIp = normalizeIp(device.ip);
  const hostBase =
    hostLower !== '(sem-nome)' && hostLower !== '(unnamed)' ? hostLower.split('.')[0] : '';

  for (const insight of state.dnsInsights) {
    const insHostLower = insight.deviceHostname.toLowerCase();
    const insHostBase =
      insHostLower !== '(sem-nome)' && insHostLower !== '(unnamed)'
        ? insHostLower.split('.')[0]
        : '';
    const matchesInsight =
      insight.deviceId === device.id ||
      (Boolean(normDeviceIp) && normalizeIp(insight.deviceIp) === normDeviceIp) ||
      (Boolean(normDeviceIp) && normalizeIp(insHostLower) === normDeviceIp) ||
      (hostLower !== '(sem-nome)' && hostLower !== '(unnamed)' && insHostLower === hostLower) ||
      (Boolean(hostBase) && hostBase.length >= 2 && insHostBase === hostBase);

    if (matchesInsight) {
      const key = insight.domain.trim().toLowerCase();
      if (!key) continue;
      const existing = byDomain.get(key);
      if (existing) {
        existing.queriesCount += insight.queriesCount;
        existing.blockedCount += insight.blockedCount;
        if (Date.parse(insight.lastQueriedAt) > Date.parse(existing.lastQueriedAt)) {
          existing.lastQueriedAt = insight.lastQueriedAt;
          existing.listStatus = insight.listStatus;
          existing.classification = insight.classification;
          existing.category = insight.category;
        }
      } else {
        byDomain.set(key, {
          domain: key,
          category: insight.category,
          classification: insight.classification,
          listStatus: insight.listStatus,
          queriesCount: insight.queriesCount,
          blockedCount: insight.blockedCount,
          lastQueriedAt: insight.lastQueriedAt,
        });
      }
    }
  }

  for (const ev of state.events) {
    const matchesDevice =
      ev.deviceId === device.id ||
      (Boolean(normDeviceIp) && normalizeIp(ev.payload?.srcIp) === normDeviceIp) ||
      (Boolean(normDeviceIp) && normalizeIp(ev.payload?.clientIp) === normDeviceIp) ||
      (hostLower !== '(sem-nome)' &&
        hostLower !== '(unnamed)' &&
        String(ev.payload?.deviceHostname ?? '').toLowerCase() === hostLower);

    if (!matchesDevice) continue;

    const rawDom =
      ev.payload?.domain ??
      ev.payload?.qname ??
      ev.payload?.targetDomain ??
      ev.payload?.hostname;

    if (typeof rawDom !== 'string') continue;
    const key = rawDom.trim().toLowerCase();
    if (!key || !key.includes('.')) continue;

    const countRaw = Number(ev.payload?.queriesInWindow ?? ev.payload?.count ?? 1);
    const evCount = Number.isFinite(countRaw) && countRaw > 0 ? Math.round(countRaw) : 1;
    const isBlocked = String(ev.payload?.action ?? '').toLowerCase() === 'blocked';

    const existing = byDomain.get(key);
    if (existing) {
      if (evCount > existing.queriesCount) {
        existing.queriesCount = evCount;
      }
      if (isBlocked && existing.blockedCount === 0) {
        existing.blockedCount = evCount;
      }
    } else {
      byDomain.set(key, {
        domain: key,
        category: 'Evento de Rede',
        classification:
          ev.severity === 'critical' || ev.severity === 'high'
            ? 'suspicious'
            : ev.severity === 'medium'
              ? 'tracker'
              : 'benign',
        listStatus: isBlocked ? 'blocked' : 'monitored',
        queriesCount: evCount,
        blockedCount: isBlocked ? evCount : 0,
        lastQueriedAt: ev.occurredAt,
      });
    }
  }

  return Array.from(byDomain.values())
    .sort(
      (a, b) =>
        b.queriesCount - a.queriesCount ||
        b.blockedCount - a.blockedCount ||
        a.domain.localeCompare(b.domain),
    )
    .slice(0, limit);
}
