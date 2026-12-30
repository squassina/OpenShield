import type { Express } from 'express';
import type {
  NotificationChannelType,
  NotificationSeverityThreshold,
  NotificationTriggerEvent,
} from '../../src/types/openshield.ts';
import type { OpenShieldStore } from '../openshieldStore.ts';

/** Alert destinations and the audit trail. */
export function addNotificationAndAuditRoutes(app: Express, store: OpenShieldStore): void {
  // Notification & Alert destinations (Email, Webhook, Telegram)
  app.post('/api/v1/notifications', (req, res) => {
    try {
      const body = req.body as {
        name: string;
        type: NotificationChannelType;
        target: string;
        enabled?: boolean;
        minSeverity?: NotificationSeverityThreshold;
        triggers?: NotificationTriggerEvent[];
        emailFrom?: string;
        smtpHost?: string;
        smtpPort?: number;
        smtpSecure?: boolean;
        webhookMethod?: 'POST' | 'PUT';
        webhookFormat?: 'openshield_json' | 'slack' | 'discord';
        username?: string;
        secret?: string;
      };
      const state = store.addNotificationDestination(body);
      res.status(201).json(state);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha ao adicionar destino de alerta.' });
    }
  });

  app.patch('/api/v1/notifications/:id', (req, res) => {
    try {
      const body = req.body as {
        name?: string;
        enabled?: boolean;
        minSeverity?: NotificationSeverityThreshold;
        triggers?: NotificationTriggerEvent[];
        target?: string;
        emailFrom?: string;
        smtpHost?: string;
        smtpPort?: number;
        smtpSecure?: boolean;
        webhookMethod?: 'POST' | 'PUT';
        webhookFormat?: 'openshield_json' | 'slack' | 'discord';
        username?: string;
        secret?: string;
        clearSecret?: boolean;
      };
      const state = store.updateNotificationDestination(req.params.id, body);
      res.json(state);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha ao atualizar destino de alerta.' });
    }
  });

  app.delete('/api/v1/notifications/:id', (req, res) => {
    try {
      const state = store.removeNotificationDestination(req.params.id);
      res.json(state);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha ao remover destino de alerta.' });
    }
  });

  app.post('/api/v1/notifications/:id/test', async (req, res) => {
    try {
      const out = await store.testNotificationDestination(req.params.id);
      res.json(out);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha ao testar envio de alerta.' });
    }
  });

  // Persistent SQLite Audit endpoint (supports timestamp, action type, category, outcome & search filters)
  app.get('/api/v1/audit', (req, res) => {
    const rawLimit = Number(req.query.limit ?? 200);
    const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(1000, rawLimit)) : 200;
    const result = store.queryAuditLog({
      eventType: typeof req.query.eventType === 'string' ? req.query.eventType : undefined,
      category: typeof req.query.category === 'string' ? req.query.category : undefined,
      from: typeof req.query.from === 'string' ? req.query.from : undefined,
      to: typeof req.query.to === 'string' ? req.query.to : undefined,
      outcome: typeof req.query.outcome === 'string' ? req.query.outcome : undefined,
      search: typeof req.query.search === 'string' ? req.query.search : undefined,
      limit,
    });
    res.json(result);
  });
}
