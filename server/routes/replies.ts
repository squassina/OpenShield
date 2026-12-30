import type { Request, Response } from 'express';
import { OpenShieldError } from '../errors.ts';

/** Replies with the error's own status and code, or with the route's fallback for other errors. */
export function sendError(res: Response, err: unknown, fallbackStatus: number, fallbackMessage: string): void {
  if (err instanceof OpenShieldError) {
    res.status(err.status).json({ error: err.message, code: err.code, blockIds: err.blockIds });
    return;
  }
  res.status(fallbackStatus).json({ error: err instanceof Error ? err.message : fallbackMessage });
}

export function isSecureRequest(req: Request): boolean {
  return req.secure || req.headers['x-forwarded-proto'] === 'https';
}
