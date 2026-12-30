import type { PolicyRule, WorkspaceState } from '../../src/types/openshield.ts';
import { DEFAULT_AI_SENSITIVITY } from './shared.ts';

export function createInitialState(): WorkspaceState {
  const policies: PolicyRule[] = [
    {
      id: 'pol-dns-tracker',
      name: 'Bloqueio DNS de Rastreadores Comprovados',
      description:
        'Adiciona domínios classificados como telemetria abusiva às listas de bloqueio dos servidores Pi-hole.',
      eventPattern: 'dns.query · classification=tracker',
      maxAutonomyLevel: 'L1',
      maxScope: 'Apenas domínio específico nos servidores DNS ativos',
      defaultTtlSeconds: 1800,
      rollbackSupported: true,
      enabled: true,
    },
    {
      id: 'pol-iot-quarantine',
      name: 'Contenção Temporária de Saída Anômala IoT',
      description:
        'Bloqueia porta e IP externo específico no firewall nftables mantendo acesso local e encaminhamento geral.',
      eventPattern: 'ids.alert + threat.ioc · segment=IoT',
      maxAutonomyLevel: 'L2',
      maxScope: '1 dispositivo IoT · 1 destino/porta por até 30 min',
      defaultTtlSeconds: 900,
      rollbackSupported: true,
      enabled: true,
    },
    {
      id: 'pol-host-isolate',
      name: 'Isolamento Completo de Estação de Trabalho',
      description:
        'Isola completamente um host corporativo na VLAN de quarentena. Requer aprovação humana.',
      eventPattern: 'severity=critical · segment=Escritório',
      maxAutonomyLevel: 'L3',
      maxScope: '1 estação de trabalho (requer aprovação Administrador)',
      defaultTtlSeconds: 1800,
      rollbackSupported: true,
      enabled: true,
    },
  ];

  return {
    context: {
      profile: 'residential',
      simulatedRole: 'admin',
      globalAutonomy: 'L0',
      killSwitchActive: false,
      nodeAvailable: true,
      gatewayForwardingActive: true,
      cloudAiOptIn: false,
      activeSiteId: 'site-home',
      sites: [
        { id: 'site-home', name: 'Residência Principal', profile: 'residential' },
        { id: 'site-office-sp', name: 'Escritório Centro (Matriz)', profile: 'business' },
        { id: 'site-office-filial', name: 'Escritório Coworking (Filial)', profile: 'business' },
      ],
      aiSensitivity: { ...DEFAULT_AI_SENSITIVITY },
    },
    integrations: [],
    devices: [],
    events: [],
    dnsInsights: [],
    incidents: [],
    incidentSourcesFilled: true,
    policies,
    executions: [],
    auditLog: [
      {
        id: 'aud-init-01',
        timestamp: new Date().toISOString(),
        eventType: 'context.updated',
        actor: 'openshield-core',
        role: 'system',
        targetId: 'workspace',
        outcome: 'success',
        detail: 'OpenShield pronto: adicione seus serviços e dispositivos em Configurações.',
        profile: 'residential',
      },
    ],
    metrics: {
      httpRequestsTotal: 0,
      eventsIngestedTotal: 0,
      gatewayConnectionsTotal: 0,
      gatewayHeartbeatsTotal: 0,
      authorizationDeniedTotal: 0,
      outboxPendingTotal: 0,
    },
    latencyHistory: [],
    notifications: [],
    notificationHistory: [],
    aiUsageHistory: [],
    routerAccessAttempts: [],
  };
}
