import { useMemo, useState, type FormEvent } from 'react';
import {
  Activity,
  ArrowRight,
  Ban,
  Check,
  CheckCircle2,
  Copy,
  Eye,
  GitBranch,
  Globe,
  Laptop,
  Network,
  Plus,
  Router,
  Save,
  Server,
  ShieldAlert,
  Smartphone,
  Terminal,
  Trash2,
  Video,
  X,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { getIntlLocale } from '../i18n';
import { deriveDeviceHealth, type DeviceHealthInfo } from '../lib/deviceHealth';
import { DevicesTopologySvg } from './DevicesTopologySvg';
import { PaginationControls, usePagination } from './PaginationControls';
import type { DnsInsight, NetworkDevice, WorkspaceState } from '../types/openshield';

interface DevicesTopologyViewProps {
  state: WorkspaceState;
  searchQuery: string;
  onAddDevice: (payload: {
    hostname: string;
    ip: string;
    mac?: string;
    vendor?: string;
    interfaceName?: string;
    segment: NetworkDevice['segment'];
    siteId?: string;
    deviceType: NetworkDevice['deviceType'];
  }) => Promise<void>;
  onUpdateDevice: (
    id: string,
    patch: Partial<
      Pick<
        NetworkDevice,
        'hostname' | 'ip' | 'mac' | 'vendor' | 'interfaceName' | 'segment' | 'siteId' | 'deviceType'
      >
    >,
  ) => Promise<void>;
  onRemoveDevice: (id: string, hostname: string) => Promise<void>;
  onImportOpenWrtMap?: (payload: { rawOutput: string }) => Promise<void>;
  busyKey: string | null;
}

const DEFAULT_SEGMENTS: NetworkDevice['segment'][] = ['LAN Confiável', 'IoT / Convidados', 'Escritório / VPN'];

const OPENWRT_MAP_COMMAND = `NET=$(ubus call network.interface dump); HINTS=$(ubus call luci-rpc getHostHints); ip -4 neigh show | awk '{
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

function DeviceIcon({ type }: { type: NetworkDevice['deviceType'] }) {
  if (type === 'router') return <Router className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />;
  if (type === 'server') return <Server className="w-4 h-4 text-slate-600 dark:text-slate-300 shrink-0" />;
  if (type === 'iot') return <Video className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />;
  if (type === 'mobile') return <Smartphone className="w-4 h-4 text-slate-600 dark:text-slate-300 shrink-0" />;
  return <Laptop className="w-4 h-4 text-slate-600 dark:text-slate-300 shrink-0" />;
}

function DeviceHealthBadge({ health }: { health: DeviceHealthInfo }) {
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
        : health.status === 'unchecked'
          ? {
              label: t('common.unchecked'),
              badgeClass:
                'border-slate-200 bg-slate-50 text-slate-700 dark:border-slate-700 dark:bg-slate-800/60 dark:text-slate-300',
              dotClass: 'bg-slate-400 dark:bg-slate-500',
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

interface AggregatedDomainFlow {
  domain: string;
  category: DnsInsight['category'] | 'Evento de Rede';
  classification: DnsInsight['classification'];
  listStatus: DnsInsight['listStatus'];
  queriesCount: number;
  blockedCount: number;
  lastQueriedAt: string;
}

function normalizeIp(raw?: unknown): string {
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

function getTopDomainsForDevice(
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

export function DevicesTopologyView({
  state,
  searchQuery,
  onAddDevice,
  onUpdateDevice,
  onRemoveDevice,
  onImportOpenWrtMap,
  busyKey,
}: DevicesTopologyViewProps) {
  const { t, i18n } = useTranslation();
  const locale = getIntlLocale(i18n.language);

  const [viewMode, setViewMode] = useState<'topology' | 'flow'>('topology');
  const [segmentFilter, setSegmentFilter] = useState<'all' | NetworkDevice['segment']>('all');
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);
  const [flowDeviceId, setFlowDeviceId] = useState<string | null>(null);
  const [showAddForm, setShowAddForm] = useState(false);
  const [showOpenWrtMapper, setShowOpenWrtMapper] = useState(false);
  const [openWrtRawOutput, setOpenWrtRawOutput] = useState('');
  const [copiedCmd, setCopiedCmd] = useState(false);

  // Add device form state
  const [hostname, setHostname] = useState('');
  const [ip, setIp] = useState('');
  const [mac, setMac] = useState('');
  const [vendor, setVendor] = useState('');
  const [interfaceName, setInterfaceName] = useState('br-lan');
  const [segment, setSegment] = useState<NetworkDevice['segment']>('LAN Confiável');
  const [siteId, setSiteId] = useState(state.context.activeSiteId);
  const [deviceType, setDeviceType] = useState<NetworkDevice['deviceType']>('server');

  // Drawer inline edit state
  const [editingDevice, setEditingDevice] = useState<{
    hostname: string;
    ip: string;
    mac: string;
    vendor: string;
    interfaceName: string;
    segment: NetworkDevice['segment'];
    siteId: string;
    deviceType: NetworkDevice['deviceType'];
  } | null>(null);

  const renderListStatusIndicator = (status: DnsInsight['listStatus']) => {
    if (status === 'blocked') {
      return (
        <span className="inline-flex items-center gap-1 text-red-700 dark:text-red-400 font-medium whitespace-nowrap">
          <Ban className="w-3 h-3 shrink-0" />
          <span>{t('common.blocked')}</span>
        </span>
      );
    }
    if (status === 'allowed') {
      return (
        <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 font-medium whitespace-nowrap">
          <CheckCircle2 className="w-3 h-3 shrink-0" />
          <span>{t('common.allowed')}</span>
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-300 font-medium whitespace-nowrap">
        <Eye className="w-3 h-3 shrink-0" />
        <span>{t('common.monitored')}</span>
      </span>
    );
  };

  const translateSegment = (seg: NetworkDevice['segment']) =>
    t(`devices.segments.${seg}`, { defaultValue: seg });

  const translateDomainCategory = (cat: AggregatedDomainFlow['category']) => {
    if (cat === 'Evento de Rede') return t('devices.networkEventCategory');
    return t(`dns.categories.${cat}`, { defaultValue: cat });
  };

  const selectedDevice = useMemo(
    () => state.devices.find((d) => d.id === selectedDeviceId) ?? null,
    [state.devices, selectedDeviceId],
  );

  const siteScopedDevices = useMemo(() => {
    const isBusiness = state.context.profile === 'business';
    return state.devices.filter((d) => isBusiness || d.siteId === state.context.activeSiteId);
  }, [state.devices, state.context.profile, state.context.activeSiteId]);

  const availableSegments = useMemo(() => {
    const seen = new Set<string>();
    const list: string[] = [];
    for (const dev of siteScopedDevices) {
      const seg = dev.segment?.trim() || dev.interfaceName?.trim() || 'br-lan';
      if (!seen.has(seg)) {
        seen.add(seg);
        list.push(seg);
      }
    }
    return list;
  }, [siteScopedDevices]);

  const segmentSuggestions = useMemo(
    () => Array.from(new Set([...availableSegments, ...DEFAULT_SEGMENTS])),
    [availableSegments],
  );

  const effectiveSegmentFilter =
    segmentFilter === 'all' || availableSegments.includes(segmentFilter) ? segmentFilter : 'all';

  const visibleSegments = useMemo(
    () =>
      effectiveSegmentFilter === 'all' ? availableSegments : [effectiveSegmentFilter],
    [availableSegments, effectiveSegmentFilter],
  );

  const scopedDevices = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return siteScopedDevices.filter((d) => {
      if (effectiveSegmentFilter !== 'all' && d.segment !== effectiveSegmentFilter) return false;
      if (!q) return true;
      return (
        d.hostname.toLowerCase().includes(q) ||
        d.ip.toLowerCase().includes(q) ||
        d.mac.toLowerCase().includes(q) ||
        d.vendor.toLowerCase().includes(q) ||
        d.interfaceName.toLowerCase().includes(q) ||
        d.segment.toLowerCase().includes(q)
      );
    });
  }, [siteScopedDevices, effectiveSegmentFilter, searchQuery]);

  const devicePaginationResetKey = `${state.context.profile}|${state.context.activeSiteId}|${effectiveSegmentFilter}|${searchQuery}`;
  const deviceTablePagination = usePagination(scopedDevices, 10, devicePaginationResetKey);
  const flowPagination = usePagination(scopedDevices, 10, devicePaginationResetKey);

  const relatedEvents = useMemo(() => {
    if (!selectedDevice) return [];
    const normIp = normalizeIp(selectedDevice.ip);
    const hostLower = selectedDevice.hostname.toLowerCase();
    const hasNamedHost = hostLower !== '(sem-nome)' && hostLower !== '(unnamed)';
    return state.events.filter(
      (e) =>
        e.deviceId === selectedDevice.id ||
        (Boolean(normIp) && normalizeIp(e.payload?.srcIp) === normIp) ||
        (Boolean(normIp) && normalizeIp(e.payload?.clientIp) === normIp) ||
        (hasNamedHost && String(e.payload?.deviceHostname ?? '').toLowerCase() === hostLower),
    );
  }, [selectedDevice, state.events]);

  const activeFlowDevice = useMemo(
    () =>
      scopedDevices.find((d) => d.id === flowDeviceId) ??
      state.devices.find((d) => d.id === flowDeviceId) ??
      null,
    [scopedDevices, state.devices, flowDeviceId],
  );

  const flowTopDomains = useMemo(() => {
    if (!activeFlowDevice) return [];
    return getTopDomainsForDevice(activeFlowDevice, state, 5);
  }, [activeFlowDevice, state]);

  const selectedDrawerTopDomains = useMemo(() => {
    if (!selectedDevice) return [];
    return getTopDomainsForDevice(selectedDevice, state, 5);
  }, [selectedDevice, state]);

  const deviceHealthMap = useMemo(() => {
    const map = new Map<string, DeviceHealthInfo>();
    const nowMs = Date.now();
    for (const dev of state.devices) {
      map.set(dev.id, deriveDeviceHealth(dev, state, nowMs));
    }
    return map;
  }, [state]);

  const handleCreateDevice = async (e: FormEvent) => {
    e.preventDefault();
    await onAddDevice({
      hostname,
      ip,
      mac: mac || undefined,
      vendor: vendor || undefined,
      interfaceName,
      segment,
      siteId,
      deviceType,
    });
    setHostname('');
    setIp('');
    setMac('');
    setVendor('');
    setShowAddForm(false);
  };

  const openDrawer = (dev: NetworkDevice) => {
    setSelectedDeviceId(dev.id);
    setEditingDevice({
      hostname: dev.hostname,
      ip: dev.ip,
      mac: dev.mac,
      vendor: dev.vendor,
      interfaceName: dev.interfaceName,
      segment: dev.segment,
      siteId: dev.siteId,
      deviceType: dev.deviceType,
    });
  };

  const handleSaveDeviceEdit = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedDevice || !editingDevice) return;
    await onUpdateDevice(selectedDevice.id, editingDevice);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50 text-balance">
            {t('devices.title')}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 max-w-2xl">{t('devices.subtitle')}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* View Mode Switcher: Topology vs Network Flow */}
          <div
            className="inline-flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#131C31] border border-slate-200 dark:border-slate-800"
            role="tablist"
            aria-label={t('devices.viewModeAria')}
          >
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'topology'}
              onClick={() => setViewMode('topology')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                viewMode === 'topology'
                  ? 'bg-emerald-600 text-white'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-white dark:text-slate-400 dark:hover:text-slate-200 dark:hover:bg-slate-800/60'
              }`}
            >
              <Network className="w-3.5 h-3.5" />
              <span>{t('devices.tabTopology')}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'flow'}
              onClick={() => setViewMode('flow')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                viewMode === 'flow'
                  ? 'bg-emerald-600 text-white'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-white dark:text-slate-400 dark:hover:text-slate-200 dark:hover:bg-slate-800/60'
              }`}
            >
              <GitBranch className="w-3.5 h-3.5" />
              <span>{t('devices.tabFlow')}</span>
            </button>
          </div>

          <div className="inline-flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-[#131C31] border border-slate-200 dark:border-slate-800">
            <button
              type="button"
              onClick={() => setSegmentFilter('all')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                effectiveSegmentFilter === 'all'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100 dark:shadow-none'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              {t('common.all')}
            </button>
            {availableSegments.map((seg) => (
              <button
                key={seg}
                type="button"
                onClick={() => setSegmentFilter(seg)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  effectiveSegmentFilter === seg
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100 dark:shadow-none'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                }`}
              >
                {translateSegment(seg)}
              </button>
            ))}
          </div>

          {onImportOpenWrtMap && (
            <button
              type="button"
              onClick={() => {
                setShowOpenWrtMapper((prev) => !prev);
                setShowAddForm(false);
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131C31] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:border-slate-600 dark:hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Terminal className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
              <span>{t('devices.mapOpenwrtBtn')}</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => {
              setSiteId(state.context.activeSiteId);
              setShowAddForm((prev) => !prev);
              setShowOpenWrtMapper(false);
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 text-white hover:bg-emerald-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>{showAddForm ? t('devices.closeForm') : t('devices.addDevice')}</span>
          </button>
        </div>
      </div>

      {/* OpenWrt Router Neighbor Mapping Panel */}
      {showOpenWrtMapper && onImportOpenWrtMap && (
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!openWrtRawOutput.trim()) return;
            await onImportOpenWrtMap({ rawOutput: openWrtRawOutput });
            setOpenWrtRawOutput('');
            setShowOpenWrtMapper(false);
          }}
          className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#131C31] shadow-xs dark:shadow-none p-5 space-y-4"
        >
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                <Terminal className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                <span>{t('devices.mapOpenwrtTitle')}</span>
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5 max-w-3xl">
                {t('devices.mapOpenwrtSubtitle')}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setShowOpenWrtMapper(false)}
              className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              aria-label={t('common.close')}
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-700 dark:text-slate-300 font-medium">{t('devices.commandLabel')}</span>
              <button
                type="button"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(OPENWRT_MAP_COMMAND);
                    setCopiedCmd(true);
                    window.setTimeout(() => setCopiedCmd(false), 2000);
                  } catch {
                    // Clipboard restricted
                  }
                }}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11px] font-medium cursor-pointer"
              >
                {copiedCmd ? (
                  <>
                    <Check className="w-3 h-3 text-emerald-600 dark:text-emerald-400" />
                    <span className="text-emerald-700 dark:text-emerald-300">{t('devices.copiedCommand')}</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3 text-slate-500 dark:text-slate-400" />
                    <span>{t('devices.copyCommand')}</span>
                  </>
                )}
              </button>
            </div>
            <pre className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3 text-[11px] font-mono text-slate-800 dark:text-slate-300 overflow-x-auto leading-relaxed">
              {OPENWRT_MAP_COMMAND}
            </pre>
          </div>

          <label className="block space-y-1.5 text-xs">
            <span className="text-slate-700 dark:text-slate-300 font-medium">{t('devices.pasteOutputLabel')}</span>
            <textarea
              rows={5}
              required
              value={openWrtRawOutput}
              onChange={(e) => setOpenWrtRawOutput(e.target.value)}
              placeholder={t('devices.pasteOutputPlaceholder')}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-600 font-mono text-xs focus:outline-none focus:border-emerald-500"
            />
          </label>

          <div className="flex justify-end gap-2.5">
            <button
              type="button"
              onClick={() => setShowOpenWrtMapper(false)}
              className="px-4 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-transparent text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              {t('common.cancel')}
            </button>
            <button
              type="submit"
              disabled={busyKey === 'import-openwrt-map' || !openWrtRawOutput.trim()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 text-white hover:bg-emerald-500 cursor-pointer disabled:opacity-50"
            >
              <Network className="w-3.5 h-3.5" />
              <span>{t('devices.applyMapping')}</span>
            </button>
          </div>
        </form>
      )}

      {/* Add Device Form */}
      {showAddForm && (
        <form
          onSubmit={handleCreateDevice}
          className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#131C31] shadow-xs dark:shadow-none p-5 space-y-4"
        >
          <div className="border-b border-slate-200 dark:border-slate-800 pb-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{t('devices.newDeviceTitle')}</h2>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">{t('devices.newDeviceSubtitle')}</p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3.5">
            <label className="block space-y-1 text-xs">
              <span className="text-slate-700 dark:text-slate-300 font-medium">{t('devices.hostname')}</span>
              <input
                type="text"
                required
                placeholder={t('devices.hostnamePlaceholder')}
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-600 text-xs focus:outline-none focus:border-emerald-500"
              />
            </label>

            <label className="block space-y-1 text-xs">
              <span className="text-slate-700 dark:text-slate-300 font-medium">{t('devices.ipAddress')}</span>
              <input
                type="text"
                required
                placeholder={t('devices.ipPlaceholder')}
                value={ip}
                onChange={(e) => setIp(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-600 font-mono text-xs focus:outline-none focus:border-emerald-500"
              />
            </label>

            <label className="block space-y-1 text-xs">
              <span className="text-slate-700 dark:text-slate-300 font-medium">{t('devices.macOptional')}</span>
              <input
                type="text"
                placeholder={t('devices.macPlaceholder')}
                value={mac}
                onChange={(e) => setMac(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-600 font-mono text-xs focus:outline-none focus:border-emerald-500"
              />
            </label>

            <label className="block space-y-1 text-xs">
              <span className="text-slate-700 dark:text-slate-300 font-medium">{t('devices.type')}</span>
              <select
                value={deviceType}
                onChange={(e) => setDeviceType(e.target.value as NetworkDevice['deviceType'])}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 text-xs focus:outline-none focus:border-emerald-500"
              >
                <option value="router">{t('devices.typeRouter')}</option>
                <option value="server">{t('devices.typeServer')}</option>
                <option value="workstation">{t('devices.typeWorkstation')}</option>
                <option value="mobile">{t('devices.typeMobile')}</option>
                <option value="iot">{t('devices.typeIot')}</option>
              </select>
            </label>

            <label className="block space-y-1 text-xs">
              <span className="text-slate-700 dark:text-slate-300 font-medium">{t('devices.segment')}</span>
              <input
                type="text"
                required
                list="openshield-segment-options"
                value={segment}
                onChange={(e) => setSegment(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 text-xs focus:outline-none focus:border-emerald-500"
              />
            </label>

            <label className="block space-y-1 text-xs">
              <span className="text-slate-700 dark:text-slate-300 font-medium">{t('devices.networkSite')}</span>
              <select
                value={siteId}
                onChange={(e) => setSiteId(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 text-xs focus:outline-none focus:border-emerald-500"
              >
                {state.context.sites.map((site) => (
                  <option key={site.id} value={site.id}>
                    {site.name}
                  </option>
                ))}
              </select>
            </label>

            <label className="block space-y-1 text-xs">
              <span className="text-slate-700 dark:text-slate-300 font-medium">{t('devices.openwrtInterface')}</span>
              <input
                type="text"
                value={interfaceName}
                onChange={(e) => setInterfaceName(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 font-mono text-xs focus:outline-none focus:border-emerald-500"
              />
            </label>

            <label className="block space-y-1 text-xs">
              <span className="text-slate-700 dark:text-slate-300 font-medium">{t('devices.vendorOptional')}</span>
              <input
                type="text"
                placeholder={t('devices.vendorPlaceholder')}
                value={vendor}
                onChange={(e) => setVendor(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-600 text-xs focus:outline-none focus:border-emerald-500"
              />
            </label>
          </div>

          <div className="flex justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={() => setShowAddForm(false)}
              className="px-4 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-transparent text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              {t('common.cancel')}
            </button>
            <button
              type="submit"
              disabled={busyKey === 'add-device'}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 text-white hover:bg-emerald-500 cursor-pointer disabled:opacity-50"
            >
              <Save className="w-3.5 h-3.5" />
              <span>{t('devices.saveDevice')}</span>
            </button>
          </div>
        </form>
      )}

      {/* Topology OR Network Flow Visualization */}
      {viewMode === 'topology' ? (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#131C31] shadow-xs dark:shadow-none p-5 space-y-5">
          <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {t('devices.logicalMapTitle')}
            </h2>
            <span className="text-xs text-slate-600 dark:text-slate-400 tabular-nums">
              {t('devices.visibleDevicesCount', { count: scopedDevices.length })}
            </span>
          </div>

          <DevicesTopologySvg
            devices={scopedDevices}
            segments={availableSegments}
            segmentFilter={effectiveSegmentFilter}
            selectedDeviceId={selectedDeviceId}
            state={state}
            onSelectDevice={openDrawer}
            translateSegment={translateSegment}
          />

          <div className="space-y-3 pt-1">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
              {t('devices.logicalCardsTitle')}
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {visibleSegments.map((seg) => {
              const items = scopedDevices.filter((d) => d.segment === seg);
              return (
                <div
                  key={seg}
                  className="rounded-lg border border-slate-200 dark:border-slate-800/90 bg-slate-50 dark:bg-slate-950/60 p-4 space-y-3"
                >
                  <div className="flex items-center justify-between text-xs border-b border-slate-200 dark:border-slate-800 pb-2">
                    <span className="font-semibold text-slate-800 dark:text-slate-200">{translateSegment(seg)}</span>
                    <span className="text-slate-600 dark:text-slate-400 tabular-nums">
                      {t('devices.activeCount', { count: items.length })}
                    </span>
                  </div>
                  {items.length === 0 ? (
                    <p className="text-xs text-slate-500 py-2">
                      {t('devices.noDevicesInSegment')}
                    </p>
                  ) : (
                    <div className="space-y-2 max-h-[300px] overflow-y-auto pr-1">
                      {items.map((dev) => {
                        const health = deviceHealthMap.get(dev.id) ?? {
                          status: 'online' as const,
                          latencyMs: null,
                          lastSeenMinutesAgo: null,
                        };
                        return (
                          <button
                            key={dev.id}
                            type="button"
                            onClick={() => openDrawer(dev)}
                            className="w-full text-left flex items-center justify-between gap-2 px-2.5 py-2 rounded-md hover:bg-white dark:hover:bg-slate-900 transition-colors cursor-pointer"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <DeviceIcon type={dev.deviceType} />
                              <div className="min-w-0">
                                <div className="text-xs font-medium text-slate-800 dark:text-slate-200 truncate">
                                  {dev.hostname}
                                </div>
                                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                                  {dev.ip}
                                </div>
                              </div>
                            </div>
                            <div className="flex items-center gap-2 shrink-0">
                              <DeviceHealthBadge health={health} />
                              <span
                                className={`text-xs font-mono tabular-nums whitespace-nowrap ${
                                  dev.riskScore >= 70
                                    ? 'text-red-700 dark:text-red-400'
                                    : dev.riskScore >= 40
                                      ? 'text-amber-700 dark:text-amber-400'
                                      : 'text-emerald-700 dark:text-emerald-400'
                                }`}
                              >
                                {t('common.risk')} {dev.riskScore}
                              </span>
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
            </div>
          </div>
        </section>
      ) : (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#131C31] shadow-xs dark:shadow-none p-5 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                <GitBranch className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                <span>{t('devices.flowTitle')}</span>
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">{t('devices.flowSubtitle')}</p>
            </div>
            <span className="text-xs text-slate-600 dark:text-slate-400 tabular-nums">
              {t('devices.aggregatedDomainsCount', { count: state.dnsInsights.length })}
            </span>
          </div>

          {scopedDevices.length > 0 &&
            scopedDevices.every((d) => d.dnsQueries24h === 0) &&
            state.dnsInsights.length === 0 && (
              <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/25 px-4 py-3 text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                <strong className="text-emerald-800 dark:text-emerald-300 font-semibold">
                  {t('devices.flowZeroHintTitle')}
                </strong>{' '}
                {t('devices.flowZeroHintBody')}
              </div>
            )}

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
            {/* Left: Interactive Gateway -> Segment -> Device Flow Map */}
            <div className="xl:col-span-7 space-y-4">
              {/* Gateway Root Node */}
              <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/70 bg-emerald-50/70 dark:bg-[#0B1120] p-3.5 flex items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <Router className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  <div>
                    <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {t('devices.gatewayPerimeterTitle')}
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-400 font-mono">
                      {t('devices.gatewayPerimeterMeta', {
                        dnsCount: state.integrations.filter((i) => i.domain === 'dns').length,
                        queries: scopedDevices
                          .reduce((sum, d) => sum + d.dnsQueries24h, 0)
                          .toLocaleString(locale),
                      })}
                    </div>
                  </div>
                </div>
                <span className="inline-flex items-center gap-1.5 text-xs text-emerald-700 dark:text-emerald-400 font-medium whitespace-nowrap">
                  <Activity className="w-3.5 h-3.5" />
                  <span>
                    {state.context.gatewayForwardingActive
                      ? t('devices.forwarding')
                      : t('common.paused')}
                  </span>
                </span>
              </div>

              {/* Segments & Device Flow Nodes */}
              {scopedDevices.length === 0 ? (
                <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1120]/60 p-8 text-center text-xs text-slate-600 dark:text-slate-400">
                  {t('devices.noDevicesFlowFilter')}
                </div>
              ) : (
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B1120]/40 overflow-hidden">
                  <div className="space-y-3 max-h-[540px] overflow-y-auto p-3">
                    {visibleSegments.map((seg) => {
                      const allSegDevices = scopedDevices.filter((d) => d.segment === seg);
                      const segDevices = flowPagination.pagedItems.filter((d) => d.segment === seg);
                      if (segDevices.length === 0) return null;
                      return (
                        <div
                          key={seg}
                          className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1120]/70 p-3.5 space-y-2.5"
                        >
                          <div className="flex items-center justify-between text-xs border-b border-slate-200 dark:border-slate-800/80 pb-2">
                            <span className="font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                              <ArrowRight className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                              <span>{translateSegment(seg)}</span>
                            </span>
                            <span className="text-[11px] text-slate-600 dark:text-slate-400 tabular-nums">
                              {t('devices.dnsReqsShort', {
                                count: allSegDevices
                                  .reduce((s, d) => s + d.dnsQueries24h, 0)
                                  .toLocaleString(locale),
                              })}
                            </span>
                          </div>

                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                            {segDevices.map((dev) => {
                              const selected = activeFlowDevice?.id === dev.id;
                              const domainCount = getTopDomainsForDevice(dev, state, 50).length;
                              const health = deviceHealthMap.get(dev.id) ?? {
                                status: 'online' as const,
                                latencyMs: null,
                                lastSeenMinutesAgo: null,
                              };
                              return (
                                <button
                                  key={dev.id}
                                  type="button"
                                  onClick={() => setFlowDeviceId(dev.id)}
                                  className={`text-left rounded-lg border p-3 transition-colors cursor-pointer space-y-2 ${
                                    selected
                                      ? 'border-emerald-600 bg-emerald-50 dark:border-emerald-500 dark:bg-emerald-950/35'
                                      : 'border-slate-200 bg-slate-50/70 hover:border-slate-300 dark:border-slate-800 dark:bg-[#131C31]/60 dark:hover:border-slate-700'
                                  }`}
                                >
                                  <div className="flex items-start justify-between gap-2">
                                    <div className="flex items-center gap-2 min-w-0">
                                      <DeviceIcon type={dev.deviceType} />
                                      <div className="min-w-0">
                                        <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                                          {dev.hostname}
                                        </div>
                                        <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                                          {dev.ip} · {dev.interfaceName}
                                        </div>
                                      </div>
                                    </div>
                                    <div className="flex flex-col items-end gap-1 shrink-0">
                                      <DeviceHealthBadge health={health} />
                                      <span
                                        className={`text-[11px] font-mono tabular-nums ${
                                          dev.riskScore >= 70
                                            ? 'text-red-700 dark:text-red-400'
                                            : dev.riskScore >= 40
                                              ? 'text-amber-700 dark:text-amber-400'
                                              : 'text-emerald-700 dark:text-emerald-400'
                                        }`}
                                      >
                                        {t('common.risk')} {dev.riskScore}
                                      </span>
                                    </div>
                                  </div>

                                  <div className="flex items-center justify-between text-[11px] text-slate-600 dark:text-slate-400 pt-1 border-t border-slate-200 dark:border-slate-800/70 tabular-nums">
                                    <span>
                                      {t('devices.queriesBlockedShort', {
                                        queries: dev.dnsQueries24h.toLocaleString(locale),
                                        blocked: dev.blockedQueries24h.toLocaleString(locale),
                                      })}
                                    </span>
                                    <span className="text-emerald-700 dark:text-emerald-300 font-medium">
                                      {t('devices.domainsCount', { count: domainCount })}
                                    </span>
                                  </div>
                                </button>
                              );
                            })}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                  <PaginationControls
                    page={flowPagination.page}
                    pageSize={flowPagination.pageSize}
                    totalItems={flowPagination.totalItems}
                    totalPages={flowPagination.totalPages}
                    onPageChange={flowPagination.setPage}
                    onPageSizeChange={flowPagination.setPageSize}
                    compact
                  />
                </div>
              )}
            </div>

            {/* Right: Top 5 Domains Inspector for Clicked Device */}
            <div className="xl:col-span-5">
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1120] p-4 space-y-4 h-full">
                {!activeFlowDevice ? (
                  <div className="py-12 text-center space-y-2">
                    <Globe className="w-7 h-7 text-slate-400 dark:text-slate-600 mx-auto" />
                    <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                      {t('devices.selectFlowPromptTitle')}
                    </div>
                    <p className="text-[11px] text-slate-600 dark:text-slate-400 max-w-xs mx-auto">
                      {t('devices.selectFlowPromptBody')}
                    </p>
                  </div>
                ) : (
                  <>
                    <div className="flex items-start justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
                      <div className="flex items-start gap-2.5 min-w-0">
                        <DeviceIcon type={activeFlowDevice.deviceType} />
                        <div className="min-w-0">
                          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                            {activeFlowDevice.hostname}
                          </div>
                          <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 tabular-nums">
                            {activeFlowDevice.ip} → {activeFlowDevice.interfaceName} (
                            {translateSegment(activeFlowDevice.segment)})
                          </div>
                        </div>
                      </div>

                      <button
                        type="button"
                        onClick={() => openDrawer(activeFlowDevice)}
                        className="text-xs text-emerald-700 hover:text-emerald-600 dark:text-emerald-400 dark:hover:text-emerald-300 font-medium whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        {t('devices.editEvents')}
                      </button>
                    </div>

                    <div className="grid grid-cols-3 gap-2 text-center">
                      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#131C31]/70 p-2.5">
                        <div className="text-[10px] uppercase tracking-wider text-slate-600 dark:text-slate-400">
                          {t('devices.queries24h')}
                        </div>
                        <div className="text-sm font-bold text-slate-900 dark:text-slate-100 font-mono tabular-nums mt-0.5">
                          {activeFlowDevice.dnsQueries24h.toLocaleString(locale)}
                        </div>
                      </div>
                      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#131C31]/70 p-2.5">
                        <div className="text-[10px] uppercase tracking-wider text-slate-600 dark:text-slate-400">
                          {t('devices.blocks')}
                        </div>
                        <div className="text-sm font-bold text-amber-700 dark:text-amber-300 font-mono tabular-nums mt-0.5">
                          {activeFlowDevice.blockedQueries24h.toLocaleString(locale)}
                        </div>
                      </div>
                      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#131C31]/70 p-2.5">
                        <div className="text-[10px] uppercase tracking-wider text-slate-600 dark:text-slate-400">
                          {t('devices.riskScore')}
                        </div>
                        <div
                          className={`text-sm font-bold font-mono tabular-nums mt-0.5 ${
                            activeFlowDevice.riskScore >= 70
                              ? 'text-red-700 dark:text-red-400'
                              : activeFlowDevice.riskScore >= 40
                                ? 'text-amber-700 dark:text-amber-400'
                                : 'text-emerald-700 dark:text-emerald-400'
                          }`}
                        >
                          {activeFlowDevice.riskScore}/100
                        </div>
                      </div>
                    </div>

                    <div className="space-y-3">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                          <Globe className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                          <span>{t('devices.top5Title')}</span>
                        </span>
                        <span className="text-[11px] text-slate-600 dark:text-slate-400">
                          {t('devices.stateAggregatedNote')}
                        </span>
                      </div>

                      {flowTopDomains.length === 0 ? (
                        <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-800 p-5 text-center text-xs text-slate-600 dark:text-slate-400 space-y-1">
                          <div>{t('devices.noDomainsDevice')}</div>
                          <p className="text-[11px] text-slate-500">
                            {t('devices.noDomainsDeviceHint')}
                          </p>
                        </div>
                      ) : (
                        <div className="space-y-2.5">
                          {flowTopDomains.map((dom, idx) => {
                            const maxQueries = flowTopDomains[0]?.queriesCount || 1;
                            const pct = Math.max(
                              6,
                              Math.round((dom.queriesCount / maxQueries) * 100),
                            );
                            return (
                              <div
                                key={dom.domain}
                                className="rounded-lg border border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#131C31]/60 p-3 space-y-2"
                              >
                                <div className="flex items-start justify-between gap-2 text-xs">
                                  <div className="flex items-center gap-2 min-w-0">
                                    <span className="font-mono text-[11px] text-slate-500 tabular-nums shrink-0">
                                      #{idx + 1}
                                    </span>
                                    <span className="font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                                      {dom.domain}
                                    </span>
                                  </div>
                                  <span className="font-mono text-xs font-semibold text-slate-800 dark:text-slate-200 tabular-nums whitespace-nowrap shrink-0">
                                    {t('devices.reqsCount', { count: dom.queriesCount.toLocaleString(locale) })}
                                  </span>
                                </div>

                                <div className="h-1.5 w-full rounded-full bg-slate-200 dark:bg-slate-900 overflow-hidden">
                                  <div
                                    className={`h-full rounded-full ${
                                      dom.listStatus === 'blocked'
                                        ? 'bg-red-500'
                                        : dom.classification === 'suspicious'
                                          ? 'bg-amber-400'
                                          : 'bg-emerald-600 dark:bg-emerald-500'
                                    }`}
                                    style={{ width: `${pct}%` }}
                                  />
                                </div>

                                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-600 dark:text-slate-400">
                                  <span>{translateDomainCategory(dom.category)}</span>
                                  <div className="flex items-center gap-3 tabular-nums">
                                    {dom.blockedCount > 0 && (
                                      <span className="font-mono text-red-700 dark:text-red-300">
                                        {t('devices.blockedShortCount', { count: dom.blockedCount.toLocaleString(locale) })}
                                      </span>
                                    )}
                                    {renderListStatusIndicator(dom.listStatus)}
                                  </div>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  </>
                )}
              </div>
            </div>
          </div>
        </section>
      )}

      {/* High-density Device Inventory Table */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#131C31] shadow-xs dark:shadow-none overflow-hidden">
        <div className="m-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/40 dark:bg-[#0B1120]/40 max-h-[520px] overflow-auto">
          <table className="w-full text-left border-collapse">
            <thead className="sticky top-0 z-10 bg-slate-100 dark:bg-[#0B1120] shadow-[0_1px_0_0_rgb(226,232,240)] dark:shadow-[0_1px_0_0_rgb(30,41,59)]">
              <tr className="text-xs font-medium text-slate-600 dark:text-slate-400">
                <th className="py-3 px-4">{t('devices.colDevice')}</th>
                <th className="py-3 px-4">{t('devices.colIpInterface')}</th>
                <th className="py-3 px-4">{t('devices.colSegment')}</th>
                <th className="py-3 px-4 text-right">{t('devices.colQueries24h')}</th>
                <th className="py-3 px-4 text-right">{t('devices.colBlocks')}</th>
                <th className="py-3 px-4 text-right">{t('devices.colRisk')}</th>
                <th className="py-3 px-4 text-right">{t('devices.colActions')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80 text-xs">
              {scopedDevices.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-slate-600 dark:text-slate-400 space-y-2">
                    <div>{t('devices.emptyTable')}</div>
                    <button
                      type="button"
                      onClick={() => setShowAddForm(true)}
                      className="text-emerald-700 hover:text-emerald-600 dark:text-emerald-400 dark:hover:text-emerald-300 font-medium cursor-pointer"
                    >
                      {t('devices.addFirstDevice')}
                    </button>
                  </td>
                </tr>
              ) : (
                deviceTablePagination.pagedItems.map((dev) => (
                  <tr
                    key={dev.id}
                    className="h-[44px] hover:bg-slate-100/70 dark:hover:bg-slate-900/40 transition-colors"
                  >
                    <td className="px-4 py-2">
                      <div className="flex items-center gap-2.5">
                        <DeviceIcon type={dev.deviceType} />
                        <div>
                          <div className="font-medium text-slate-900 dark:text-slate-100">{dev.hostname}</div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">{dev.vendor}</div>
                        </div>
                      </div>
                    </td>
                    <td className="px-4 py-2 font-mono text-slate-700 dark:text-slate-300 tabular-nums">
                      {dev.ip} · {dev.interfaceName}
                    </td>
                    <td className="px-4 py-2 text-slate-700 dark:text-slate-300">{translateSegment(dev.segment)}</td>
                    <td className="px-4 py-2 text-right font-mono text-slate-700 dark:text-slate-300 tabular-nums">
                      {dev.dnsQueries24h.toLocaleString(locale)}
                    </td>
                    <td className="px-4 py-2 text-right font-mono text-slate-700 dark:text-slate-300 tabular-nums">
                      {dev.blockedQueries24h.toLocaleString(locale)}
                    </td>
                    <td className="px-4 py-2 text-right font-mono tabular-nums">
                      <span
                        className={
                          dev.riskScore >= 70
                            ? 'text-red-700 dark:text-red-400 font-semibold'
                            : dev.riskScore >= 40
                              ? 'text-amber-700 dark:text-amber-400 font-semibold'
                              : 'text-emerald-700 dark:text-emerald-400'
                        }
                      >
                        {dev.riskScore}/100
                      </span>
                    </td>
                    <td className="px-4 py-2 text-right">
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => {
                            setFlowDeviceId(dev.id);
                            setViewMode('flow');
                          }}
                          className="text-slate-700 hover:text-emerald-700 dark:text-slate-300 dark:hover:text-emerald-300 font-medium whitespace-nowrap cursor-pointer"
                        >
                          {t('devices.viewFlow')}
                        </button>
                        <button
                          type="button"
                          onClick={() => openDrawer(dev)}
                          className="text-emerald-700 hover:text-emerald-600 dark:text-emerald-400 dark:hover:text-emerald-300 font-medium whitespace-nowrap cursor-pointer"
                        >
                          {t('devices.editInspect')}
                        </button>
                        <button
                          type="button"
                          disabled={busyKey === `rm-dev-${dev.id}`}
                          onClick={() => onRemoveDevice(dev.id, dev.hostname)}
                          className="text-red-700 hover:text-red-600 dark:text-red-400 dark:hover:text-red-300 font-medium whitespace-nowrap cursor-pointer disabled:opacity-50"
                        >
                          {t('common.remove')}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        <PaginationControls
          page={deviceTablePagination.page}
          pageSize={deviceTablePagination.pageSize}
          totalItems={deviceTablePagination.totalItems}
          totalPages={deviceTablePagination.totalPages}
          onPageChange={deviceTablePagination.setPage}
          onPageSizeChange={deviceTablePagination.setPageSize}
        />
      </section>

      {/* Progressive Disclosure & Edit Drawer */}
      {selectedDevice && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-slate-900/40 dark:bg-black/60"
          onClick={() => setSelectedDeviceId(null)}
        >
          <aside
            className="w-full max-w-lg bg-white dark:bg-[#0F172A] border-l border-slate-200 dark:border-slate-800 h-full overflow-y-auto p-6 space-y-6 shadow-xl dark:shadow-none"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                  {selectedDevice.id} · {selectedDevice.mac}
                </div>
                <div className="flex flex-wrap items-center gap-2 mt-1">
                  <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                    {selectedDevice.hostname}
                  </h2>
                  <DeviceHealthBadge
                    health={
                      deviceHealthMap.get(selectedDevice.id) ?? {
                        status: 'online',
                        latencyMs: null,
                        lastSeenMinutesAgo: null,
                      }
                    }
                  />
                </div>
              </div>
              <button
                type="button"
                aria-label={t('devices.closeDrawerAria')}
                onClick={() => setSelectedDeviceId(null)}
                className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {editingDevice && (
              <form onSubmit={handleSaveDeviceEdit} className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3">
                  <label className="block space-y-1">
                    <span className="text-slate-600 dark:text-slate-400">{t('devices.hostname')}</span>
                    <input
                      type="text"
                      required
                      value={editingDevice.hostname}
                      onChange={(e) =>
                        setEditingDevice({ ...editingDevice, hostname: e.target.value })
                      }
                      className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-500"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-slate-600 dark:text-slate-400">{t('devices.ipAddress')}</span>
                    <input
                      type="text"
                      required
                      value={editingDevice.ip}
                      onChange={(e) =>
                        setEditingDevice({ ...editingDevice, ip: e.target.value })
                      }
                      className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 font-mono focus:outline-none focus:border-emerald-500"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-slate-600 dark:text-slate-400">MAC</span>
                    <input
                      type="text"
                      value={editingDevice.mac}
                      onChange={(e) =>
                        setEditingDevice({ ...editingDevice, mac: e.target.value })
                      }
                      className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 font-mono focus:outline-none focus:border-emerald-500"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-slate-600 dark:text-slate-400">{t('devices.drawerInterface')}</span>
                    <input
                      type="text"
                      value={editingDevice.interfaceName}
                      onChange={(e) =>
                        setEditingDevice({ ...editingDevice, interfaceName: e.target.value })
                      }
                      className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 font-mono focus:outline-none focus:border-emerald-500"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-slate-600 dark:text-slate-400">{t('devices.segment')}</span>
                    <input
                      type="text"
                      required
                      list="openshield-segment-options"
                      value={editingDevice.segment}
                      onChange={(e) =>
                        setEditingDevice({
                          ...editingDevice,
                          segment: e.target.value,
                        })
                      }
                      className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-500"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-slate-600 dark:text-slate-400">{t('devices.type')}</span>
                    <select
                      value={editingDevice.deviceType}
                      onChange={(e) =>
                        setEditingDevice({
                          ...editingDevice,
                          deviceType: e.target.value as NetworkDevice['deviceType'],
                        })
                      }
                      className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-500"
                    >
                      <option value="router">{t('devices.drawerTypeRouter')}</option>
                      <option value="server">{t('devices.drawerTypeServer')}</option>
                      <option value="workstation">{t('devices.drawerTypeWorkstation')}</option>
                      <option value="mobile">{t('devices.drawerTypeMobile')}</option>
                      <option value="iot">{t('devices.drawerTypeIot')}</option>
                    </select>
                  </label>
                </div>

                <label className="block space-y-1">
                  <span className="text-slate-600 dark:text-slate-400">{t('devices.vendorNote')}</span>
                  <input
                    type="text"
                    value={editingDevice.vendor}
                    onChange={(e) =>
                      setEditingDevice({ ...editingDevice, vendor: e.target.value })
                    }
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-500"
                  />
                </label>

                <div className="flex items-center justify-between pt-2">
                  <button
                    type="button"
                    disabled={busyKey === `rm-dev-${selectedDevice.id}`}
                    onClick={async () => {
                      await onRemoveDevice(selectedDevice.id, selectedDevice.hostname);
                      setSelectedDeviceId(null);
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-red-300 dark:border-red-900/60 bg-white dark:bg-transparent text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/50 cursor-pointer disabled:opacity-50"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>{t('devices.removeDevice')}</span>
                  </button>

                  <button
                    type="submit"
                    disabled={busyKey === `upd-dev-${selectedDevice.id}`}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-emerald-600 text-white hover:bg-emerald-500 cursor-pointer disabled:opacity-50"
                  >
                    <Save className="w-3.5 h-3.5" />
                    <span>{t('common.saveChanges')}</span>
                  </button>
                </div>
              </form>
            )}

            <div className="space-y-3 border-t border-slate-200 dark:border-slate-800 pt-4">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                <Globe className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                <span>{t('devices.top5Title')}</span>
              </h3>
              {selectedDrawerTopDomains.length === 0 ? (
                <p className="text-xs text-slate-600 dark:text-slate-400">{t('devices.drawerNoDomains')}</p>
              ) : (
                <div className="space-y-2">
                  {selectedDrawerTopDomains.map((dom, idx) => (
                    <div
                      key={dom.domain}
                      className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 px-3 py-2 flex items-center justify-between gap-2 text-xs"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                          #{idx + 1}
                        </span>
                        <span className="font-mono text-slate-900 dark:text-slate-100 truncate">{dom.domain}</span>
                      </div>
                      <div className="flex items-center gap-3 shrink-0 tabular-nums">
                        <span className="font-mono text-slate-700 dark:text-slate-300">
                          {t('devices.reqsCount', { count: dom.queriesCount.toLocaleString(locale) })}
                        </span>
                        {renderListStatusIndicator(dom.listStatus)}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-3 border-t border-slate-200 dark:border-slate-800 pt-4">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                <span>{t('devices.correlatedEvents')}</span>
              </h3>
              {relatedEvents.length === 0 ? (
                <p className="text-xs text-slate-600 dark:text-slate-400">{t('devices.noRelatedEvents')}</p>
              ) : (
                <div className="space-y-3">
                  {relatedEvents.map((ev) => (
                    <div
                      key={ev.eventId}
                      className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 p-3 space-y-2 text-xs"
                    >
                      <div className="flex items-center justify-between text-slate-600 dark:text-slate-400 font-mono">
                        <span>{ev.eventType}</span>
                        <span>
                          {t('devices.sourceLabel')} {ev.sourceIntegrationId}
                        </span>
                      </div>
                      <p className="text-slate-800 dark:text-slate-200">{ev.summary}</p>
                      <pre className="text-[11px] font-mono text-slate-700 dark:text-slate-400 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 p-2.5 rounded overflow-x-auto">
                        {JSON.stringify(ev.payload, null, 2)}
                      </pre>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </aside>
        </div>
      )}
      <datalist id="openshield-segment-options">
        {segmentSuggestions.map((seg) => (
          <option key={seg} value={seg}>
            {translateSegment(seg)}
          </option>
        ))}
      </datalist>
    </div>
  );
}
