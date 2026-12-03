function originOf(url: string): string | null {
  try {
    const { protocol, host } = new URL(url.trim());
    return protocol === 'http:' || protocol === 'https:' ? `${protocol}//${host}` : null;
  } catch {
    return null;
  }
}

/** True when both URLs reach the same protocol, host and port. */
export function isSameDestination(a: string, b: string): boolean {
  const origin = originOf(a);
  return origin === null ? a.trim() === b.trim() : origin === originOf(b);
}
