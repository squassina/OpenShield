import type { Express } from 'express';
import type { IntegrationAdapter, NetworkDevice, ServiceProviderMode } from '../../src/types/openshield.ts';
import type { OpenShieldStore } from '../openshieldStore.ts';
import { sendError } from './replies.ts';

/** Connected services and devices. */
export function addNetworkRoutes(app: Express, store: OpenShieldStore): void {
  // Integrations: handshake, mode switch (mock <-> live), real sync, manual registration
  app.post('/api/v1/integrations/:id/handshake', (req, res) => {
    try {
      const state = store.runGatewayHandshake(req.params.id);
      res.json(state);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha no handshake.' });
    }
  });

  app.post('/api/v1/integrations/sync-all', async (_req, res) => {
    try {
      const out = await store.syncAllIntegrations();
      res.json(out);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha na sincronização em lote.' });
    }
  });

  app.post('/api/v1/integrations/:id/sync', async (req, res) => {
    try {
      const out = await store.syncIntegration(req.params.id);
      res.json(out);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha ao sincronizar adaptador.' });
    }
  });

  app.patch('/api/v1/integrations/:id/mode', async (req, res) => {
    try {
      const { mode, liveEndpointUrl } = req.body as {
        mode: ServiceProviderMode;
        liveEndpointUrl?: string;
      };
      const result = await store.testAndSwitchIntegrationMode(req.params.id, mode, liveEndpointUrl);
      res.json(result);
    } catch (err) {
      sendError(res, err, 400, 'Falha ao alternar modo.');
    }
  });

  app.patch('/api/v1/integrations/:id/config', async (req, res) => {
    try {
      const body = req.body as {
        name?: string;
        liveEndpointUrl?: string;
        siteId?: string;
        mode?: ServiceProviderMode;
        modelName?: string;
        boardInfo?: IntegrationAdapter['boardInfo'];
        username?: string;
        secret?: string;
        clearSecret?: boolean;
      };
      const state = await store.updateIntegrationConfig(req.params.id, body);
      res.json(state);
    } catch (err) {
      sendError(res, err, 400, 'Falha ao salvar configuração.');
    }
  });

  app.delete('/api/v1/integrations/:id', async (req, res) => {
    try {
      const state = await store.removeIntegration(req.params.id);
      res.json(state);
    } catch (err) {
      sendError(res, err, 400, 'Falha ao remover serviço.');
    }
  });

  app.post('/api/v1/integrations', (req, res) => {
    try {
      const body = req.body as {
        id: string;
        name: string;
        domain: IntegrationAdapter['domain'];
        kind: string;
        liveEndpointUrl: string;
        siteId?: string;
        mode?: ServiceProviderMode;
        modelName?: string;
        boardInfo?: IntegrationAdapter['boardInfo'];
        username?: string;
        secret?: string;
        configMetadata?: Record<string, string>;
      };
      const state = store.registerManualIntegration(body);
      res.status(201).json(state);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha ao registrar serviço.' });
    }
  });

  // Dynamic Network Devices CRUD
  app.post('/api/v1/devices', (req, res) => {
    try {
      const body = req.body as {
        id?: string;
        hostname: string;
        ip: string;
        mac?: string;
        vendor?: string;
        interfaceName?: string;
        segment: NetworkDevice['segment'];
        siteId?: string;
        deviceType: NetworkDevice['deviceType'];
      };
      const state = store.addDevice(body);
      res.status(201).json(state);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha ao adicionar dispositivo.' });
    }
  });

  app.post('/api/v1/devices/import-openwrt-map', (req, res) => {
    try {
      const body = req.body as {
        rawOutput?: string;
        netDump?: unknown;
        hostHints?: unknown;
        ipNeighText?: string;
        siteId?: string;
      };
      const result = store.importOpenWrtMapping(body);
      res.status(200).json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Falha ao importar mapeamento OpenWrt.',
      });
    }
  });

  app.patch('/api/v1/devices/:id', (req, res) => {
    try {
      const body = req.body as Partial<
        Pick<
          NetworkDevice,
          'hostname' | 'ip' | 'mac' | 'vendor' | 'interfaceName' | 'segment' | 'siteId' | 'deviceType' | 'status'
        >
      >;
      const state = store.updateDevice(req.params.id, body);
      res.json(state);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha ao atualizar dispositivo.' });
    }
  });

  app.delete('/api/v1/devices/:id', (req, res) => {
    try {
      const state = store.removeDevice(req.params.id);
      res.json(state);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha ao remover dispositivo.' });
    }
  });
}
