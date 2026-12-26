const MAX_SESSIONS = 8;
const sessionCache = new Map<string, string>();

export function putSession(key: string, value: string): void {
  if (sessionCache.has(key)) {
    sessionCache.delete(key);
  } else {
    while (sessionCache.size >= MAX_SESSIONS) {
      const oldest = sessionCache.keys().next().value;
      if (oldest === undefined) break;
      sessionCache.delete(oldest);
    }
  }
  sessionCache.set(key, value);
}

export function getSession(key: string): string | undefined {
  const existing = sessionCache.get(key);
  if (existing === undefined) return undefined;
  sessionCache.delete(key);
  sessionCache.set(key, existing);
  return existing;
}

export function sessionCacheSize(): number {
  return sessionCache.size;
}
