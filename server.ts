import dotenv from 'dotenv';
import express from 'express';
import { createServer, type Server } from 'node:http';
import path from 'node:path';
import { AuthService } from './server/auth.ts';
import { OpenShieldStore } from './server/openshieldStore.ts';
import { parseProtectedIps } from './server/protectedAddresses.ts';
import { isAllowedOrigin } from './server/requestGuards.ts';
import { addAuthRoutes } from './server/routes/auth.ts';
import { addContextAndIngestRoutes } from './server/routes/ingest.ts';
import { addNetworkRoutes } from './server/routes/network.ts';
import { addNotificationAndAuditRoutes } from './server/routes/notifications.ts';
import { addProtectionRoutes } from './server/routes/protection.ts';
import { addSystemRoutes } from './server/routes/system.ts';
import { addWorkspaceRoutes } from './server/routes/workspace.ts';

dotenv.config();

try {
  parseProtectedIps();
} catch (err) {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
}

const PORT = Number(process.env.PORT) || 3000;
const app = express();
const store = openStore();
const authService = new AuthService(store.getPersistence());

/** Stops with a clear message when the database or the credentials key cannot be used. */
function openStore(): OpenShieldStore {
  try {
    return new OpenShieldStore();
  } catch (err) {
    console.error(err instanceof Error ? err.message : err);
    process.exit(1);
  }
}

// Before body parsing, so a refused request is never read
app.use('/api', (req, res, next) => {
  if (!isAllowedOrigin(req.method, req.headers)) {
    res.status(403).json({ error: 'Requisição de outro site recusada.', code: 'CROSS_ORIGIN' });
    return;
  }
  next();
});

app.use(express.json({ limit: '1mb' }));
// Express 5 leaves the body undefined when a request has none; the routes expect an object
app.use((req, _res, next) => {
  req.body ??= {};
  next();
});

// Track API request telemetry
app.use('/api', (_req, _res, next) => {
  store.recordHttpRequest();
  next();
});

addAuthRoutes(app, store, authService);

// Tick TTL expirations every second
const ticker = setInterval(() => {
  store.tickTimers();
}, 1000);

const openStreams = addSystemRoutes(app, store);
addContextAndIngestRoutes(app, store);
addNetworkRoutes(app, store);
addWorkspaceRoutes(app, store);
addProtectionRoutes(app, store);
addNotificationAndAuditRoutes(app, store);

/** Finishes open requests and device changes before exiting, so that no block is left half applied. */
async function shutDown(httpServer: Server): Promise<void> {
  clearInterval(ticker);
  // Docker kills the process after 10 seconds. The next start recovers whatever is unfinished.
  setTimeout(() => {
    console.error('Shutdown timed out with work still in progress.');
    process.exit(1);
  }, 8000);
  let listening = true;
  httpServer.close(() => {
    listening = false;
  });
  for (const stream of openStreams) stream.end();
  while (listening || store.hasDeviceWorkInFlight()) {
    httpServer.closeIdleConnections();
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  process.exit(0);
}

function startServer() {
  const httpServer = createServer(app);

  if (process.env.NODE_ENV !== 'production') {
    let viteMiddleware: express.RequestHandler | null = null;
    let viteInitError: Error | null = null;

    const viteReady = import('vite')
      .then(({ createServer: createViteServer }) =>
        createViteServer({
          server: {
            middlewareMode: true,
            hmr: process.env.DISABLE_HMR === 'true' ? false : { server: httpServer },
            ws: { server: httpServer },
          },
          appType: 'spa',
        }),
      )
      .then((vite) => {
        viteMiddleware = vite.middlewares;
      })
      .catch((err) => {
        viteInitError = err instanceof Error ? err : new Error(String(err));
        console.error('Vite middleware initialization failed:', viteInitError);
      });

    app.use(async (req, res, next) => {
      await viteReady;
      if (viteInitError) {
        res.status(500).send('Vite initialization failed');
        return;
      }
      if (viteMiddleware) {
        viteMiddleware(req, res, next);
        return;
      }
      next();
    });
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('/{*path}', (_req, res) => {
      // With root, a dot directory in the install path is not refused as a dotfile
      res.sendFile('index.html', { root: distPath });
    });
    // Only in production: in development, Vite's open sockets would delay every Ctrl+C.
    for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, () => void shutDown(httpServer));
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`OpenShield BFF & UI listening on http://localhost:${PORT}`);
  });
}

startServer();
