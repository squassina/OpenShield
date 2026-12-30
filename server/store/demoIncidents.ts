import type { Incident, OpenShieldEventV1 } from '../../src/types/openshield.ts';
import { minutesAgoIso } from './shared.ts';

export function demoEvents(): OpenShieldEventV1[] {
  return [
    {
      eventId: 'ev-8f21a104',
      schemaVersion: 'openshield.event.v1',
      occurredAt: minutesAgoIso(4),
      sourceIntegrationId: 'suricata-lan',
      eventType: 'ids.alert',
      severity: 'high',
      deviceId: 'dev-cam-04',
      dataSource: 'mock',
      summary:
        'Tentativa repetida de conexão de saída para porta SSH/2222 não usual a partir da Câmera Garagem.',
      payload: {
        signature: 'ET POLICY Outbound SSH on non-standard port',
        dstPort: 2222,
        proto: 'TCP',
        srcIp: '192.168.10.44',
        externalIndicator: '185.220.101.42',
      },
    },
    {
      eventId: 'ev-7b40e219',
      schemaVersion: 'openshield.event.v1',
      occurredAt: minutesAgoIso(5),
      sourceIntegrationId: 'crowdsec-ti',
      eventType: 'threat.ioc',
      severity: 'high',
      deviceId: 'dev-cam-04',
      dataSource: 'mock',
      summary:
        'IP externo 185.220.101.42 listado na base comunitária CrowdSec por varredura de credenciais IoT.',
      payload: {
        indicator: '185.220.101.42',
        reputation: 'malicious',
        confidence: 0.91,
        scenario: 'crowdsecurity/ssh-bf',
      },
    },
    {
      eventId: 'ev-5c11d090',
      schemaVersion: 'openshield.event.v1',
      occurredAt: minutesAgoIso(9),
      sourceIntegrationId: 'pihole-dns-1',
      eventType: 'dns.query',
      severity: 'medium',
      deviceId: 'dev-tv-sala',
      dataSource: 'mock',
      summary:
        'Smart TV realizou 184 consultas em 10 minutos para domínio de telemetria e rastreamento.',
      payload: {
        domain: 'metrics-eu.smartview-telemetry.example',
        queryType: 'A',
        action: 'blocked',
        queriesInWindow: 184,
      },
    },
    {
      eventId: 'ev-4a09c871',
      schemaVersion: 'openshield.event.v1',
      occurredAt: minutesAgoIso(12),
      sourceIntegrationId: 'zeek-meta',
      eventType: 'zeek.connection',
      severity: 'low',
      deviceId: 'dev-ws-office',
      dataSource: 'mock',
      summary:
        'Sessão TLS estabelecida para atualização corporativa sem anomalia de certificado.',
      payload: {
        service: 'ssl',
        bytesSent: 14820,
        bytesRecv: 192440,
        srcIp: '192.168.1.52',
      },
    },
    {
      eventId: 'ev-1d02b112',
      schemaVersion: 'openshield.event.v1',
      occurredAt: minutesAgoIso(18),
      sourceIntegrationId: 'home-gateway',
      eventType: 'gateway.discovery',
      severity: 'info',
      dataSource: 'mock',
      summary:
        'Descoberta de placa e interfaces OpenWrt (br-lan, eth0.2, wg0) concluída via rpcd/ubus.',
      payload: {
        board: 'FriendlyElec NanoPi R4S',
        release: 'OpenWrt 23.05.4',
        interfaces: ['br-lan', 'wan', 'iot-vlan'],
      },
    },
  ];
}

export function demoIncidents(): Incident[] {
  return [
    {
      id: 'inc-2026-001',
      title: 'Conexão de saída suspeita em dispositivo IoT correlacionada com IOC CrowdSec',
      summary:
        'A câmera IP da garagem tentou conexões SSH repetidas na porta 2222 para um endereço listado por varredura de força bruta.',
      severity: 'high',
      status: 'open',
      riskScore: 84,
      riskFactors: [
        'Alerta IDS Suricata (ET POLICY Outbound SSH) em segmento IoT',
        'Correspondência positiva no feed CrowdSec (confiança 91%)',
        'Dispositivo IoT sem necessidade operacional de conexões SSH de saída',
      ],
      deviceId: 'dev-cam-04',
      deviceHostname: 'cam-garagem-ip04',
      siteId: 'site-home',
      dataSource: 'mock',
      eventIds: ['ev-8f21a104', 'ev-7b40e219'],
      timeline: [
        {
          timestamp: minutesAgoIso(5),
          sourceIntegrationId: 'crowdsec-ti',
          eventId: 'ev-7b40e219',
          description:
            'Indicador 185.220.101.42 marcado com reputação maliciosa no feed comunitário.',
          severity: 'high',
        },
        {
          timestamp: minutesAgoIso(4),
          sourceIntegrationId: 'suricata-lan',
          eventId: 'ev-8f21a104',
          description:
            'Suricata detectou 6 tentativas de conexão TCP/2222 vindas de cam-garagem-ip04.',
          severity: 'high',
        },
      ],
      recommendedPolicyId: 'pol-iot-quarantine',
      recommendedAction:
        'Aplicar bloqueio temporário de saída TCP/2222 para IP externo (TTL 15 min)',
      investigation: {
        provider: 'local-ollama-mock',
        modelVersion: 'llama3.1:8b-instruct (local-first simulado)',
        promptTemplateVersion: 'openshield.local.v1.4',
        generatedAt: minutesAgoIso(3),
        confidence: 'alta',
        observedFacts: [
          '6 pacotes SYN de saída da interface iot-vlan para 185.220.101.42:2222 registrados pelo Suricata.',
          'Feed CrowdSec classifica o destino como originador de varredura ssh-bf.',
        ],
        inferredHypotheses: [
          'Possível firmware desatualizado tentando callback para servidor remoto não autorizado.',
          'Baixa probabilidade de tráfego administrativo legítimo por estar na sub-rede IoT.',
        ],
        recommendedSteps: [
          'Simular ou aplicar bloqueio temporário L2 com TTL de 900s via nftables.',
          'Verificar versão de firmware da câmera e restringir DNS/saída da VLAN IoT.',
        ],
        sanitizedPayloadPreview:
          '{\n  "incidentTitle": "Conexão de saída suspeita em [DISPOSITIVO_INTERNO]",\n  "severity": "high",\n  "riskScore": 84\n}',
        promptInjectionGuardNote:
          'Análise local-first concluída sem envio externo; evidências delimitadas contra prompt injection.',
      },
    },
    {
      id: 'inc-2026-002',
      title: 'Pico de telemetria DNS em Smart TV bloqueado pelo Pi-hole',
      summary:
        'Volume elevado de requisições periódicas para domínio de rastreamento publicitário na sala.',
      severity: 'medium',
      status: 'investigating',
      riskScore: 46,
      riskFactors: [
        '184 consultas em janela de 10 minutos',
        'Domínio categorizado como Telemetria & Rastreador',
      ],
      deviceId: 'dev-tv-sala',
      deviceHostname: 'smart-tv-sala',
      siteId: 'site-home',
      dataSource: 'mock',
      eventIds: ['ev-5c11d090'],
      timeline: [
        {
          timestamp: minutesAgoIso(9),
          sourceIntegrationId: 'pihole-dns-1',
          eventId: 'ev-5c11d090',
          description:
            'Pi-hole Primário interceptou rajada de consultas para metrics-eu.smartview-telemetry.example.',
          severity: 'medium',
        },
      ],
      recommendedPolicyId: 'pol-dns-tracker',
      recommendedAction: 'Manter domínio na lista de bloqueio DNS (baixo impacto L1)',
      investigation: {
        provider: 'local-ollama-mock',
        modelVersion: 'llama3.1:8b-instruct (local-first simulado)',
        promptTemplateVersion: 'openshield.local.v1.4',
        generatedAt: minutesAgoIso(8),
        confidence: 'alta',
        observedFacts: [
          'Pi-hole já bloqueou 100% das 184 tentativas recentes sem quebra de streaming.',
        ],
        inferredHypotheses: [
          'Comportamento padrão de SDK de telemetria tentando retentativas após bloqueio DNS.',
        ],
        recommendedSteps: [
          'Manter bloqueio na lista de privacidade e observar tendência nas próximas 24h.',
        ],
        promptInjectionGuardNote:
          'Análise local-first concluída sem envio externo; evidências delimitadas contra prompt injection.',
      },
    },
  ];
}
