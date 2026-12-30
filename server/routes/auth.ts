import type { Express } from 'express';
import type { SimulatedRole } from '../../src/types/openshield.ts';
import type { AuthService } from '../auth.ts';
import { LoginLimiter } from '../loginLimiter.ts';
import type { OpenShieldStore } from '../openshieldStore.ts';
import { hasValidIngestToken, isIngestTokenConfigured } from '../requestGuards.ts';
import { isSecureRequest } from './replies.ts';

/** Login, users and the session check for every route after it. */
export function addAuthRoutes(app: Express, store: OpenShieldStore, authService: AuthService): void {
  const loginLimiter = new LoginLimiter();

  // Auth endpoints (HttpOnly + SameSite=Strict signed session cookie)
  app.get('/api/v1/auth/status', (req, res) => {
    res.json(authService.getAuthStatus(req.headers.cookie));
  });

  app.post('/api/v1/auth/setup', (req, res) => {
    try {
      const { username, password } = (req.body ?? {}) as { username?: string; password?: string };
      const created = authService.setupInitialAdmin(String(username ?? 'admin'), String(password ?? ''));
      res.setHeader(
        'Set-Cookie',
        authService.buildSessionCookieHeader({ username: created.username, role: created.role }, isSecureRequest(req)),
      );
      store.recordAuthEvent({
        eventType: 'auth.user_updated',
        actor: created.username,
        role: created.role,
        targetId: created.username,
        outcome: 'success',
        detail: `Administrador inicial "${created.username}" configurado com senha scrypt e cookie HttpOnly/SameSite=Strict.`,
      });
      res.status(201).json({
        user: created,
        status: {
          authConfigured: true,
          authRequired: true,
          authenticated: true,
          envAdminEnabled: authService.isEnvAdminConfigured(),
          user: { username: created.username, role: created.role },
        },
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Falha ao configurar administrador.' });
    }
  });

  app.post('/api/v1/auth/login', (req, res) => {
    // Not X-Forwarded-For, which any client can set
    const address = req.socket.remoteAddress ?? '';
    const waitSeconds = loginLimiter.retryAfterSeconds(address);
    if (waitSeconds > 0) {
      // Not audited, so repeated attempts cannot fill the audit trail
      res.setHeader('Retry-After', String(waitSeconds));
      res.status(429).json({
        error: `Muitas tentativas de login. Tente novamente em ${Math.ceil(waitSeconds / 60)} min.`,
        code: 'TOO_MANY_ATTEMPTS',
      });
      return;
    }
    try {
      const { username, password } = (req.body ?? {}) as { username?: string; password?: string };
      const user = authService.login(String(username ?? ''), String(password ?? ''));
      res.setHeader(
        'Set-Cookie',
        authService.buildSessionCookieHeader(user, isSecureRequest(req)),
      );
      store.recordAuthEvent({
        eventType: 'auth.login',
        actor: user.username,
        role: user.role,
        targetId: user.username,
        outcome: 'success',
        detail: `Sessão autenticada iniciada para "${user.username}" (${user.role}).`,
      });
      res.json({
        status: {
          authConfigured: authService.isAuthConfigured(),
          authRequired: authService.isAuthRequired(),
          authenticated: true,
          envAdminEnabled: authService.isEnvAdminConfigured(),
          user,
        },
      });
    } catch (err) {
      loginLimiter.recordFailure(address);
      const blocked = loginLimiter.retryAfterSeconds(address) > 0;
      const attempted = typeof req.body?.username === 'string' ? req.body.username : 'desconhecido';
      store.recordAuthEvent({
        eventType: 'auth.login',
        actor: attempted,
        role: 'anonymous',
        targetId: attempted,
        outcome: 'denied',
        detail: `Tentativa de login rejeitada para "${attempted}", a partir de ${address}.${blocked ? ' Novas tentativas desse endereço foram bloqueadas temporariamente.' : ''}`,
      });
      res.status(401).json({ error: err instanceof Error ? err.message : 'Credenciais inválidas.' });
    }
  });

  app.post('/api/v1/auth/logout', (req, res) => {
    const current = authService.authenticateFromCookie(req.headers.cookie);
    res.setHeader('Set-Cookie', authService.buildClearCookieHeader(isSecureRequest(req)));
    if (current) {
      store.recordAuthEvent({
        eventType: 'auth.logout',
        actor: current.username,
        role: current.role,
        targetId: current.username,
        outcome: 'success',
        detail: `Sessão encerrada para "${current.username}".`,
      });
    }
    res.json({
      status: {
        authConfigured: authService.isAuthConfigured(),
        authRequired: authService.isAuthRequired(),
        authenticated: false,
        envAdminEnabled: authService.isEnvAdminConfigured(),
        user: null,
      },
    });
  });

  // Enforce session authentication and propagate real RBAC actor into AsyncLocalStorage
  app.use('/api/v1', (req, res, next) => {
    // Express matches routes without regard to case, so this check must do the same
    const routePath = req.path.toLowerCase();
    if (routePath.startsWith('/auth/') && !routePath.startsWith('/auth/users')) {
      next();
      return;
    }

    const session = authService.authenticateFromCookie(req.headers.cookie);
    const authRequired = authService.isAuthRequired();

    if (routePath.startsWith('/ingest/')) {
      const canIngest = session?.role === 'admin' || session?.role === 'operator';
      const isOpen = !authRequired && !isIngestTokenConfigured();
      if (!canIngest && !isOpen && !hasValidIngestToken(req.headers)) {
        res.status(401).json({
          error: 'Ingestão recusada: envie um token válido ou entre como Operador ou Administrador.',
          // Makes the dashboard ask for login when its session has expired
          code: authRequired && !session ? 'AUTH_REQUIRED' : undefined,
        });
        return;
      }
      store.runWithAuthUser(canIngest ? { username: session.username, role: session.role } : null, () => {
        next();
      });
      return;
    }

    if (authRequired && !session) {
      res.status(401).json({
        error: 'Autenticação necessária: faça login no painel OpenShield.',
        code: 'AUTH_REQUIRED',
      });
      return;
    }

    store.runWithAuthUser(session ? { username: session.username, role: session.role } : null, () => {
      next();
    });
  });

  app.get('/api/v1/auth/users', (_req, res) => {
    try {
      store.assertCanMutate('admin');
      res.json({ users: authService.listUsers() });
    } catch (err) {
      res.status(403).json({ error: err instanceof Error ? err.message : 'Acesso negado.' });
    }
  });

  app.post('/api/v1/auth/users', (req, res) => {
    try {
      store.assertCanMutate('admin');
      const { username, role, password } = (req.body ?? {}) as {
        username?: string;
        role?: SimulatedRole;
        password?: string;
      };
      const saved = authService.upsertUser({
        username: String(username ?? ''),
        role: role ?? 'operator',
        password: String(password ?? ''),
      });
      const session = authService.authenticateFromCookie(req.headers.cookie);
      store.recordAuthEvent({
        eventType: 'auth.user_updated',
        actor: session?.username ?? 'system',
        role: session?.role ?? 'admin',
        targetId: saved.username,
        outcome: 'success',
        detail: `Usuário "${saved.username}" salvo com papel RBAC "${saved.role}".`,
      });
      res.status(201).json({ user: saved, users: authService.listUsers() });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Falha ao salvar usuário.';
      res.status(msg.includes('RBAC') ? 403 : 400).json({ error: msg });
    }
  });

  app.delete('/api/v1/auth/users/:username', (req, res) => {
    try {
      store.assertCanMutate('admin');
      const session = authService.authenticateFromCookie(req.headers.cookie);
      authService.deleteUser(req.params.username, session?.username);
      store.recordAuthEvent({
        eventType: 'auth.user_updated',
        actor: session?.username ?? 'system',
        role: session?.role ?? 'admin',
        targetId: req.params.username,
        outcome: 'success',
        detail: `Usuário "${req.params.username}" removido do cofre local.`,
      });
      res.json({ users: authService.listUsers() });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Falha ao remover usuário.';
      res.status(msg.includes('RBAC') ? 403 : 400).json({ error: msg });
    }
  });
}
