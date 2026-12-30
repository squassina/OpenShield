import type { Express } from 'express';
import type { DnsInsight, Incident } from '../../src/types/openshield.ts';
import type { OpenShieldStore } from '../openshieldStore.ts';
import { sendError } from './replies.ts';

/** DNS lists, incidents, policies, actions, kill switch and router access. */
export function addProtectionRoutes(app: Express, store: OpenShieldStore): void {
  // P2 DNS privacy list control & manual domain entry
  app.post('/api/v1/dns', async (req, res) => {
    try {
      const body = req.body as {
        domain: string;
        category?: DnsInsight['category'];
        classification?: DnsInsight['classification'];
        deviceHostname?: string;
        listStatus?: DnsInsight['listStatus'];
      };
      const state = await store.addDnsInsight(body);
      res.status(201).json(state);
    } catch (err) {
      sendError(res, err, 400, 'Falha ao adicionar domínio DNS.');
    }
  });

  app.post('/api/v1/dns/:id/list-status', async (req, res) => {
    try {
      const { listStatus } = req.body as { listStatus: DnsInsight['listStatus'] };
      const state = await store.updateDnsListStatus(req.params.id, listStatus);
      res.json(state);
    } catch (err) {
      sendError(res, err, 403, 'Falha ao atualizar lista DNS.');
    }
  });

  // P4 Hybrid AI investigation (local-first default + optional Ollama real + optional sanitized Gemini)
  app.post('/api/v1/incidents/:id/investigate', async (req, res) => {
    try {
      const { mode } = req.body as { mode: 'local' | 'cloud_gemini' };
      const state = await store.investigateIncident(req.params.id, mode);
      res.json(state);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha na investigação.' });
    }
  });

  app.patch('/api/v1/incidents/:id/status', (req, res) => {
    try {
      const { status } = req.body as { status: Incident['status'] };
      const state = store.updateIncidentStatus(req.params.id, status);
      res.json(state);
    } catch (err) {
      res.status(403).json({ error: err instanceof Error ? err.message : 'Falha ao atualizar incidente.' });
    }
  });

  // P5 Policies, L0-L3 Execution, Approval, Rollback & Kill Switch
  app.patch('/api/v1/policies/:id', (req, res) => {
    try {
      const { enabled } = req.body as { enabled: boolean };
      const state = store.togglePolicyEnabled(req.params.id, Boolean(enabled));
      res.json(state);
    } catch (err) {
      res.status(403).json({ error: err instanceof Error ? err.message : 'Falha ao atualizar política.' });
    }
  });

  app.post('/api/v1/actions/propose', async (req, res) => {
    try {
      const body = req.body as { incidentId: string; policyId: string; ttlSeconds?: number };
      const result = await store.proposePolicyAction(body);
      res.status(201).json(result);
    } catch (err) {
      sendError(res, err, 403, 'Ação bloqueada pela política.');
    }
  });

  app.post('/api/v1/actions/:id/approve', async (req, res) => {
    try {
      const state = await store.approveL3Execution(req.params.id);
      res.json(state);
    } catch (err) {
      sendError(res, err, 403, 'Falha ao aprovar ação L3.');
    }
  });

  app.post('/api/v1/actions/:id/rollback', async (req, res) => {
    try {
      const state = await store.rollbackExecution(req.params.id);
      res.json(state);
    } catch (err) {
      sendError(res, err, 403, 'Falha ao executar rollback.');
    }
  });

  app.post('/api/v1/actions/:id/close', (req, res) => {
    try {
      const { confirmManualCleanup } = (req.body ?? {}) as { confirmManualCleanup?: unknown };
      res.json(store.closeExecutionManually(req.params.id, confirmManualCleanup === true));
    } catch (err) {
      sendError(res, err, 403, 'Falha ao encerrar bloqueio.');
    }
  });

  app.post('/api/v1/kill-switch', async (req, res) => {
    try {
      const { active } = req.body as { active: boolean };
      const state = await store.triggerKillSwitch(Boolean(active));
      res.json(state);
    } catch (err) {
      res.status(403).json({ error: err instanceof Error ? err.message : 'Falha ao acionar Kill Switch.' });
    }
  });

  // Router access attempts containment & triage
  app.post('/api/v1/router-access/:id/block', async (req, res) => {
    try {
      const body = (req.body ?? {}) as { ttlSeconds?: number };
      const result = await store.blockRouterAccessAttempt(req.params.id, body.ttlSeconds);
      res.status(201).json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Falha ao bloquear IP no roteador.';
      const status =
        msg.includes('Kill Switch') || msg.includes('RBAC') || msg.includes('Permissão')
          ? 403
          : 400;
      sendError(res, err, status, msg);
    }
  });

  app.patch('/api/v1/router-access/:id/status', (req, res) => {
    try {
      const { status } = (req.body ?? {}) as { status?: string };
      if (status !== 'observed' && status !== 'ignored') {
        res.status(400).json({ error: 'Status inválido; use "observed" ou "ignored".' });
        return;
      }
      const state = store.updateRouterAccessStatus(req.params.id, status);
      res.json(state);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Falha ao atualizar tentativa de acesso.';
      const status = msg.includes('RBAC') || msg.includes('Permissão') ? 403 : 400;
      res.status(status).json({ error: msg });
    }
  });
}
