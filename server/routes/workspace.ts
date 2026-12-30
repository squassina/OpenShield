import type { Express } from 'express';
import type { OperatingProfile } from '../../src/types/openshield.ts';
import type { OpenShieldStore } from '../openshieldStore.ts';
import { sendError } from './replies.ts';

/** Demo data, reset, backup and sites. */
export function addWorkspaceRoutes(app: Express, store: OpenShieldStore): void {
  // Optional Demo Scenario, Reset & Sanitized Backup/Restore
  app.post('/api/v1/workspace/load-demo', async (_req, res) => {
    try {
      const state = await store.loadDemoScenario();
      res.json(state);
    } catch (err) {
      sendError(res, err, 400, 'Falha ao carregar cenário demo.');
    }
  });

  app.post('/api/v1/workspace/reset', async (_req, res) => {
    try {
      const state = await store.resetWorkspace();
      res.json(state);
    } catch (err) {
      sendError(res, err, 400, 'Falha ao limpar inventário.');
    }
  });

  app.get('/api/v1/workspace/backup', (_req, res) => {
    res.json(store.exportSanitizedBackup());
  });

  app.post('/api/v1/workspace/restore', async (req, res) => {
    try {
      const state = await store.restoreSanitizedBackup(req.body);
      res.json(state);
    } catch (err) {
      sendError(res, err, 400, 'Falha ao restaurar backup.');
    }
  });

  // Multi-site management
  app.post('/api/v1/sites', (req, res) => {
    try {
      const body = req.body as { name: string; profile: OperatingProfile };
      const state = store.addSite(body);
      res.status(201).json(state);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha ao adicionar site.' });
    }
  });

  app.delete('/api/v1/sites/:id', (req, res) => {
    try {
      const state = store.removeSite(req.params.id);
      res.json(state);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha ao remover site.' });
    }
  });
}
