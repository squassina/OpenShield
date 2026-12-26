import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { LoginLimiter } from '../server/loginLimiter.ts';

beforeEach(() => void vi.useFakeTimers());
afterEach(() => void vi.useRealTimers());

it('refuses an address after 10 failures, and only until its window ends', () => {
  const limiter = new LoginLimiter();
  for (let i = 0; i < 9; i++) limiter.recordFailure('192.168.1.20');
  expect(limiter.retryAfterSeconds('192.168.1.20')).toBe(0);

  vi.advanceTimersByTime(60_000);
  limiter.recordFailure('192.168.1.20');
  expect(limiter.retryAfterSeconds('192.168.1.20')).toBe(240);
  expect(limiter.retryAfterSeconds('192.168.1.21')).toBe(0);

  vi.advanceTimersByTime(240_000);
  expect(limiter.retryAfterSeconds('192.168.1.20')).toBe(0);
  limiter.recordFailure('192.168.1.20');
  expect(limiter.retryAfterSeconds('192.168.1.20')).toBe(0);
});
