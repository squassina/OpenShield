import type { Express, Response } from 'express';
import { HostMetricsCollector } from '../hostMetrics.ts';
import type { OpenShieldStore } from '../openshieldStore.ts';

/** Health, metrics, the full state and its live stream. Returns the open streams, for the shutdown. */
export function addSystemRoutes(app: Express, store: OpenShieldStore): Set<Response> {
  const hostMetrics = new HostMetricsCollector(store.getPersistence().getDbFilePath());

  // Health check
  app.get('/api/health', (_req, res) => {
    const state = store.getState();
    res.json({
      status: state.context.nodeAvailable ? 'ready' : 'node_simulated_offline',
      gatewayForwardingActive: state.context.gatewayForwardingActive,
      schemaVersion: 'openshield.event.v1',
    });
  });

  // Safe environment variable presence check (booleans only, zero secrets exposed)
  app.get('/api/v1/system/env-status', (_req, res) => {
    res.json({ variables: store.getEnvStatus() });
  });

  // Live host CPU, RAM, and storage utilization telemetry
  app.get('/api/v1/system/host-metrics', (_req, res) => {
    res.json(hostMetrics.collect());
  });

  // Prometheus-compatible text metrics
  app.get('/metrics', (_req, res) => {
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(store.renderPrometheusMetrics());
  });

  // Full workspace snapshot
  app.get('/api/v1/state', (_req, res) => {
    res.json(store.getState());
  });

  // Server-Sent Events stream for real-time TTL, sync & outbox updates
  const openStreams = new Set<Response>();

  app.get('/api/v1/stream', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    const sendState = () => {
      res.write(`data: ${JSON.stringify(store.getState())}\n\n`);
    };

    openStreams.add(res);
    sendState();
    const unsubscribe = store.subscribe(sendState);
    const keepAlive = setInterval(() => {
      res.write(': keepalive\n\n');
    }, 15000);

    req.on('close', () => {
      openStreams.delete(res);
      clearInterval(keepAlive);
      unsubscribe();
    });
  });

  return openStreams;
}
