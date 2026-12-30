import express, { type Express } from 'express';
import type {
  AiSensitivityConfig,
  AutonomyLevel,
  OpenShieldEventV1,
  OperatingProfile,
  PeriodicSyncConfig,
  RouterAccessService,
  SimulatedRole,
} from '../../src/types/openshield.ts';
import type { OpenShieldStore } from '../openshieldStore.ts';

/** Operating context, and events and router logs from the network. */
export function addContextAndIngestRoutes(app: Express, store: OpenShieldStore): void {
  // Operating context & RBAC switching
  app.patch('/api/v1/context', (req, res) => {
    try {
      const body = req.body as {
        profile?: OperatingProfile;
        simulatedRole?: SimulatedRole;
        globalAutonomy?: AutonomyLevel;
        cloudAiOptIn?: boolean;
        activeSiteId?: string;
        aiSensitivity?: AiSensitivityConfig;
        periodicSync?: PeriodicSyncConfig;
        persistentUciFirewall?: boolean;
      };
      const state = store.updateContext(body);
      res.json(state);
    } catch (err) {
      res.status(403).json({ error: err instanceof Error ? err.message : 'Operação não permitida.' });
    }
  });

  // P0 Outage simulator
  app.post('/api/v1/simulator/node-outage', (req, res) => {
    try {
      const { nodeAvailable } = req.body as { nodeAvailable: boolean };
      const state = store.toggleNodeOutage(Boolean(nodeAvailable));
      res.json(state);
    } catch (err) {
      res.status(403).json({ error: err instanceof Error ? err.message : 'Operação não permitida.' });
    }
  });

  // Real LAN ingestion endpoint (supports single event or batch array)
  app.post('/api/v1/ingest/events', (req, res) => {
    try {
      const body = req.body as
        | OpenShieldEventV1
        | { events: OpenShieldEventV1[] };
      const items = 'events' in body && Array.isArray(body.events) ? body.events : [body as OpenShieldEventV1];

      const results = items.map((ev) =>
        store.ingestEvent({
          ...ev,
          dataSource: ev.dataSource ?? 'live',
        }),
      );

      const anyAccepted = results.some((r) => r.status === 'accepted');
      res.status(anyAccepted ? 201 : 202).json({
        count: results.length,
        statuses: results.map((r) => ({
          eventId: r.event.eventId,
          status: r.status,
          correlatedIncidentId: r.correlatedIncidentId,
        })),
      });
    } catch (err) {
      res.status(403).json({ error: err instanceof Error ? err.message : 'Falha na ingestão de evento.' });
    }
  });

  // P0 Simulator event ingestion & provenance check
  app.post('/api/v1/simulator/ingest-event', (req, res) => {
    try {
      const body = req.body as {
        sourceIntegrationId: string;
        eventType: OpenShieldEventV1['eventType'];
        severity: OpenShieldEventV1['severity'];
        summary: string;
        deviceId?: string;
        payload?: Record<string, unknown>;
        simulateDuplicateId?: string;
      };
      const result = store.ingestEvent(body);
      const httpCode = result.status === 'accepted' ? 201 : 202;
      res.status(httpCode).json(result);
    } catch (err) {
      res.status(403).json({ error: err instanceof Error ? err.message : 'Proveniência rejeitada.' });
    }
  });

  // Router access attempts log ingestion (syslog / logread push)
  app.post('/api/v1/ingest/router-logs', express.text({ type: 'text/plain', limit: '1mb' }), (req, res) => {
    try {
      const querySource =
        typeof req.query.sourceIntegrationId === 'string'
          ? req.query.sourceIntegrationId.trim()
          : '';

      let sourceIntegrationId = querySource;
      let rawLog: string | undefined;
      let entries:
        | Array<{
            srcIp: string;
            service: RouterAccessService;
            targetPort?: number;
            protocol?: string;
            attemptsCount?: number;
            message?: string;
            occurredAt?: string;
          }>
        | undefined;

      if (typeof req.body === 'string') {
        rawLog = req.body;
      } else if (req.body && typeof req.body === 'object') {
        const body = req.body as {
          sourceIntegrationId?: string;
          rawLog?: string;
          entries?: typeof entries;
        };
        if (typeof body.sourceIntegrationId === 'string' && body.sourceIntegrationId.trim()) {
          sourceIntegrationId = body.sourceIntegrationId.trim();
        }
        if (typeof body.rawLog === 'string') {
          rawLog = body.rawLog;
        }
        if (Array.isArray(body.entries)) {
          entries = body.entries;
        }
      }

      if (!sourceIntegrationId) {
        res.status(400).json({ error: 'sourceIntegrationId é obrigatório.' });
        return;
      }

      const { acceptedEntries, eventsIngested } = store.ingestRouterLogs({
        sourceIntegrationId,
        rawLog,
        entries,
      });
      res.status(202).json({ acceptedEntries, eventsIngested });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Falha na ingestão de logs do roteador.';
      const status = msg.includes('Proveniência rejeitada') || msg.includes('403') ? 403 : 400;
      res.status(status).json({ error: msg });
    }
  });
}
