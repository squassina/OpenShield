const MAX_FAILURES = 10;
const WINDOW_MS = 5 * 60 * 1000;

/**
 * Limits failed logins per client address, in memory.
 * A successful login does not clear the count: a user could otherwise guess the password of
 * another account without limit, by logging in to their own between attempts.
 * shortcut: one count per exact address, group IPv6 by /64 if the server ever listens on IPv6.
 */
export class LoginLimiter {
  private failures = new Map<string, { count: number; resetAt: number }>();

  /** Seconds until this address may try again, or 0 when it may try now. */
  retryAfterSeconds(address: string): number {
    const entry = this.failures.get(address);
    if (!entry || entry.count < MAX_FAILURES) return 0;
    return Math.max(0, Math.ceil((entry.resetAt - Date.now()) / 1000));
  }

  recordFailure(address: string): void {
    const now = Date.now();
    for (const [key, { resetAt }] of this.failures) if (resetAt <= now) this.failures.delete(key);
    const entry = this.failures.get(address);
    if (entry) entry.count += 1;
    else this.failures.set(address, { count: 1, resetAt: now + WINDOW_MS });
  }
}
