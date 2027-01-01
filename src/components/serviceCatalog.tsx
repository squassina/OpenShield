import { Activity, Cpu, GlobeLock, Router, Server, ShieldAlert } from 'lucide-react';
import type { IntegrationAdapter } from '../types/openshield';

export type ServiceCatalogKey =
  | 'openwrt-rpcd'
  | 'opnsense-api'
  | 'mikrotik-rest'
  | 'wireguard-vpn'
  | 'nginx-proxy-manager'
  | 'pihole-v6'
  | 'adguard-home'
  | 'technitium-dns'
  | 'suricata-eve'
  | 'zeek-json'
  | 'wazuh-api'
  | 'crowdsec-lapi'
  | 'home-assistant'
  | 'uptime-kuma'
  | 'netdata-agent'
  | 'ollama-http'
  | 'custom-http';

export type ServiceCategory = 'all' | 'dns' | 'network' | 'security' | 'homelab';

export interface ServiceTemplate {
  key: ServiceCatalogKey;
  category: Exclude<ServiceCategory, 'all'>;
  label: string;
  shortDesc: string;
  domain: IntegrationAdapter['domain'];
  kind: string;
  defaultIdPrefix: string;
  defaultNamePrefix: string;
  urlPlaceholder: string;
  showsUsername: boolean;
  usernameLabel?: string;
  usernamePlaceholder?: string;
  showsSecret: boolean;
  secretLabel?: string;
  showsModelName: boolean;
  showsBoardFields: boolean;
  showsCustomDomainKind: boolean;
}

export const SERVICE_CATALOG: ServiceTemplate[] = [
  // DNS & Bloqueio
  {
    key: 'pihole-v6',
    category: 'dns',
    label: 'Pi-hole DNS',
    shortDesc: 'Filtragem DNS e bloqueio de rastreadores (múltiplas instâncias)',
    domain: 'dns',
    kind: 'pihole-v6',
    defaultIdPrefix: 'pihole-dns',
    defaultNamePrefix: 'Pi-hole DNS',
    urlPlaceholder: 'http://192.168.1.12',
    showsUsername: false,
    showsSecret: true,
    secretLabel: 'App Password / Token Pi-hole (write-only)',
    showsModelName: false,
    showsBoardFields: false,
    showsCustomDomainKind: false,
  },
  {
    key: 'adguard-home',
    category: 'dns',
    label: 'AdGuard Home',
    shortDesc: 'DNS com bloqueio de anúncios, DoH/DoT e reescrita local',
    domain: 'dns',
    kind: 'adguard-home',
    defaultIdPrefix: 'adguard-dns',
    defaultNamePrefix: 'AdGuard Home',
    urlPlaceholder: 'http://192.168.1.13:3000',
    showsUsername: true,
    usernameLabel: 'Usuário Admin AdGuard (opcional)',
    usernamePlaceholder: 'ex: admin',
    showsSecret: true,
    secretLabel: 'Senha Admin AdGuard (write-only)',
    showsModelName: false,
    showsBoardFields: false,
    showsCustomDomainKind: false,
  },
  {
    key: 'technitium-dns',
    category: 'dns',
    label: 'Technitium DNS',
    shortDesc: 'Servidor DNS autoritativo/recursivo com DoH e blocklists',
    domain: 'dns',
    kind: 'technitium-dns',
    defaultIdPrefix: 'technitium-dns',
    defaultNamePrefix: 'Technitium DNS',
    urlPlaceholder: 'http://192.168.1.14:5380',
    showsUsername: false,
    showsSecret: true,
    secretLabel: 'Token de API Technitium (write-only)',
    showsModelName: false,
    showsBoardFields: false,
    showsCustomDomainKind: false,
  },
  // Roteadores, Firewall, VPN e Proxy
  {
    key: 'openwrt-rpcd',
    category: 'network',
    label: 'OpenWrt Gateway',
    shortDesc: 'Roteador / Firewall via ubus/rpcd ou Node FastAPI',
    domain: 'gateway',
    kind: 'openwrt-rpcd',
    defaultIdPrefix: 'openwrt-gw',
    defaultNamePrefix: 'Gateway OpenWrt',
    urlPlaceholder: 'http://192.168.1.1/ubus',
    showsUsername: true,
    usernameLabel: 'Usuário ubus / RPC (opcional)',
    usernamePlaceholder: 'ex: openshield ou root',
    showsSecret: true,
    secretLabel: 'Senha / Token ubus (write-only)',
    showsModelName: false,
    showsBoardFields: true,
    showsCustomDomainKind: false,
  },
  {
    key: 'opnsense-api',
    category: 'network',
    label: 'OPNsense',
    shortDesc: 'Firewall de perímetro, VLANs e estado via API REST',
    domain: 'gateway',
    kind: 'opnsense-api',
    defaultIdPrefix: 'opnsense-fw',
    defaultNamePrefix: 'Firewall OPNsense',
    urlPlaceholder: 'https://192.168.1.1/api/core/firmware/status',
    showsUsername: true,
    usernameLabel: 'API Key (usuário)',
    usernamePlaceholder: 'Cole a API Key gerada no OPNsense',
    showsSecret: true,
    secretLabel: 'API Secret (write-only)',
    showsModelName: false,
    showsBoardFields: true,
    showsCustomDomainKind: false,
  },
  {
    key: 'mikrotik-rest',
    category: 'network',
    label: 'MikroTik RouterOS',
    shortDesc: 'Roteador / Firewall com RouterOS v7 via API REST',
    domain: 'gateway',
    kind: 'mikrotik-rest',
    defaultIdPrefix: 'mikrotik-gw',
    defaultNamePrefix: 'MikroTik',
    urlPlaceholder: 'https://192.168.88.1',
    showsUsername: true,
    usernameLabel: 'Usuário RouterOS',
    usernamePlaceholder: 'ex: openshield',
    showsSecret: true,
    secretLabel: 'Senha RouterOS (write-only)',
    showsModelName: false,
    showsBoardFields: true,
    showsCustomDomainKind: false,
  },
  {
    key: 'wireguard-vpn',
    category: 'network',
    label: 'WireGuard / wg-easy',
    shortDesc: 'VPN leve / acesso remoto seguro para residência e escritório',
    domain: 'gateway',
    kind: 'wireguard-vpn',
    defaultIdPrefix: 'wireguard-vpn',
    defaultNamePrefix: 'WireGuard VPN',
    urlPlaceholder: 'http://192.168.1.10:51821/api/wireguard/client',
    showsUsername: false,
    showsSecret: true,
    secretLabel: 'Senha / Token wg-easy (write-only)',
    showsModelName: false,
    showsBoardFields: false,
    showsCustomDomainKind: false,
  },
  {
    key: 'nginx-proxy-manager',
    category: 'network',
    label: 'Nginx Proxy Manager',
    shortDesc: 'Proxy reverso local com SSL/TLS Let’s Encrypt para serviços',
    domain: 'gateway',
    kind: 'nginx-proxy-manager',
    defaultIdPrefix: 'npm-proxy',
    defaultNamePrefix: 'Nginx Proxy Manager',
    urlPlaceholder: 'http://192.168.1.10:81/api/',
    showsUsername: true,
    usernameLabel: 'E-mail / Usuário (opcional)',
    usernamePlaceholder: 'ex: admin@rede.local',
    showsSecret: true,
    secretLabel: 'Token / Senha API (write-only)',
    showsModelName: false,
    showsBoardFields: false,
    showsCustomDomainKind: false,
  },
  // Detecção, SIEM e Threat Intel
  {
    key: 'suricata-eve',
    category: 'security',
    label: 'Suricata IDS',
    shortDesc: 'Alertas de intrusão e assinaturas via EVE JSON na LAN',
    domain: 'ids',
    kind: 'suricata-eve',
    defaultIdPrefix: 'suricata-ids',
    defaultNamePrefix: 'Suricata IDS',
    urlPlaceholder: 'http://192.168.1.10:9090/eve',
    showsUsername: false,
    showsSecret: false,
    showsModelName: false,
    showsBoardFields: false,
    showsCustomDomainKind: false,
  },
  {
    key: 'zeek-json',
    category: 'security',
    label: 'Zeek Analytics',
    shortDesc: 'Metadados de fluxos de rede, conexões e sessões TLS',
    domain: 'analytics',
    kind: 'zeek-json',
    defaultIdPrefix: 'zeek-meta',
    defaultNamePrefix: 'Zeek Network Metadata',
    urlPlaceholder: 'http://192.168.1.10:9091/zeek',
    showsUsername: false,
    showsSecret: false,
    showsModelName: false,
    showsBoardFields: false,
    showsCustomDomainKind: false,
  },
  {
    key: 'wazuh-api',
    category: 'security',
    label: 'Wazuh SIEM / HIDS',
    shortDesc: 'Monitoramento de integridade, logs e alertas de hosts',
    domain: 'ids',
    kind: 'wazuh-api',
    defaultIdPrefix: 'wazuh-siem',
    defaultNamePrefix: 'Wazuh SIEM',
    urlPlaceholder: 'https://192.168.1.10:55000',
    showsUsername: true,
    usernameLabel: 'Usuário API Wazuh (opcional)',
    usernamePlaceholder: 'ex: wazuh-wui',
    showsSecret: true,
    secretLabel: 'Senha API Wazuh (write-only)',
    showsModelName: false,
    showsBoardFields: false,
    showsCustomDomainKind: false,
  },
  {
    key: 'crowdsec-lapi',
    category: 'security',
    label: 'CrowdSec Intel',
    shortDesc: 'Reputação comunitária colaborativa e bloqueio de IPs',
    domain: 'threat_intel',
    kind: 'crowdsec-lapi',
    defaultIdPrefix: 'crowdsec-ti',
    defaultNamePrefix: 'CrowdSec Threat Intel',
    urlPlaceholder: 'http://192.168.1.10:8080/v1/decisions/stream',
    showsUsername: false,
    showsSecret: true,
    secretLabel: 'API Key CrowdSec LAPI (opcional, write-only)',
    showsModelName: false,
    showsBoardFields: false,
    showsCustomDomainKind: false,
  },
  // Automação Residencial, Observabilidade & IA Local
  {
    key: 'home-assistant',
    category: 'homelab',
    label: 'Home Assistant',
    shortDesc: 'Automação residencial, dispositivos IoT e presença na LAN',
    domain: 'analytics',
    kind: 'home-assistant',
    defaultIdPrefix: 'home-assistant',
    defaultNamePrefix: 'Home Assistant',
    urlPlaceholder: 'http://homeassistant.local:8123/api/',
    showsUsername: false,
    showsSecret: true,
    secretLabel: 'Long-Lived Access Token (write-only)',
    showsModelName: false,
    showsBoardFields: false,
    showsCustomDomainKind: false,
  },
  {
    key: 'uptime-kuma',
    category: 'homelab',
    label: 'Uptime Kuma',
    shortDesc: 'Monitoramento leve de disponibilidade HTTP/TCP/DNS',
    domain: 'analytics',
    kind: 'uptime-kuma',
    defaultIdPrefix: 'uptime-kuma',
    defaultNamePrefix: 'Uptime Kuma',
    urlPlaceholder: 'http://192.168.1.10:3001/metrics',
    showsUsername: true,
    usernameLabel: 'Usuário / Key (se protegido)',
    usernamePlaceholder: 'Opcional',
    showsSecret: true,
    secretLabel: 'API Key / Senha /metrics (write-only)',
    showsModelName: false,
    showsBoardFields: false,
    showsCustomDomainKind: false,
  },
  {
    key: 'netdata-agent',
    category: 'homelab',
    label: 'Netdata / Prometheus',
    shortDesc: 'Métricas em tempo real de CPU, tráfego e contêineres',
    domain: 'analytics',
    kind: 'netdata-agent',
    defaultIdPrefix: 'netdata-host',
    defaultNamePrefix: 'Netdata Observability',
    urlPlaceholder: 'http://192.168.1.10:19999/api/v1/info',
    showsUsername: false,
    showsSecret: false,
    showsModelName: false,
    showsBoardFields: false,
    showsCustomDomainKind: false,
  },
  {
    key: 'ollama-http',
    category: 'homelab',
    label: 'Ollama IA Local',
    shortDesc: 'Análise local-first de incidentes sem saída de dados',
    domain: 'ai_runtime',
    kind: 'ollama-http',
    defaultIdPrefix: 'ollama-ai',
    defaultNamePrefix: 'Ollama Local AI',
    urlPlaceholder: 'http://127.0.0.1:11434',
    showsUsername: false,
    showsSecret: false,
    showsModelName: true,
    showsBoardFields: false,
    showsCustomDomainKind: false,
  },
  {
    key: 'custom-http',
    category: 'homelab',
    label: 'Outro Serviço',
    shortDesc: 'Adaptador HTTP customizado na rede local',
    domain: 'analytics',
    kind: 'custom-http',
    defaultIdPrefix: 'custom-svc',
    defaultNamePrefix: 'Serviço LAN Customizado',
    urlPlaceholder: 'http://192.168.1.20:8080/api',
    showsUsername: true,
    usernameLabel: 'Usuário / Key (opcional)',
    usernamePlaceholder: 'Opcional',
    showsSecret: true,
    secretLabel: 'Token / Senha (opcional, write-only)',
    showsModelName: false,
    showsBoardFields: false,
    showsCustomDomainKind: true,
  },
];

export const CATEGORY_TABS: { id: ServiceCategory; labelKey: string }[] = [
  { id: 'all', labelKey: 'settings.catAll' },
  { id: 'dns', labelKey: 'settings.catDns' },
  { id: 'network', labelKey: 'settings.catNetwork' },
  { id: 'security', labelKey: 'settings.catSecurity' },
  { id: 'homelab', labelKey: 'settings.catHomelab' },
];

export function getTemplateForAdapter(adapter: IntegrationAdapter): ServiceTemplate {
  return (
    SERVICE_CATALOG.find((t) => t.kind === adapter.kind) ??
    SERVICE_CATALOG[SERVICE_CATALOG.length - 1]
  );
}

export function ServiceIcon({ domain }: { domain: IntegrationAdapter['domain'] }) {
  if (domain === 'gateway') return <Router className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />;
  if (domain === 'dns') return <GlobeLock className="w-4 h-4 text-teal-600 dark:text-teal-400 shrink-0" />;
  if (domain === 'ids') return <ShieldAlert className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />;
  if (domain === 'ai_runtime') return <Cpu className="w-4 h-4 text-emerald-700 dark:text-emerald-300 shrink-0" />;
  if (domain === 'threat_intel') return <Activity className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />;
  return <Server className="w-4 h-4 text-slate-600 dark:text-slate-300 shrink-0" />;
}
