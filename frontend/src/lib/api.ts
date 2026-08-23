export const SESSION_EXPIRED_EVENT = 'vault:session-expired';

const REFRESH_EXEMPT = new Set([
  '/auth/login',
  '/auth/prelogin',
  '/auth/register',
  '/auth/mfa',
  '/auth/mfa/enroll',
  '/auth/mfa/confirm',
  '/auth/refresh',
]);

let refreshPromise: Promise<boolean> | null = null;

function refreshSession(): Promise<boolean> {
  if (!refreshPromise) {
    refreshPromise = (async () => {
      try {
        const res = await fetch('/api/auth/refresh', {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
        });
        return res.ok;
      } catch {
        return false;
      } finally {
        refreshPromise = null;
      }
    })();
  }
  return refreshPromise;
}

async function request<T>(path: string, init: RequestInit): Promise<T> {
  const res = await fetch(`/api${path}`, {
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    ...init,
    body: init.body,
  });

  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error((body as { error?: string }).error ?? `HTTP ${res.status}`) as Error & {
      status: number;
    };
    err.status = res.status;
    throw err;
  }
  return body as T;
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  try {
    return await request<T>(path, init);
  } catch (err) {
    const e = err as Error & { status?: number };
    const base = (path.split('?')[0] ?? path).replace(/\/$/, '');
    if (e.status === 401 && !REFRESH_EXEMPT.has(base)) {
      if (await refreshSession()) {
        return request<T>(path, init);
      }
      window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT));
    }
    throw err;
  }
}
