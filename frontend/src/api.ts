export type User = {
  id: string;
  email: string;
  display_name: string;
  role: 'admin' | 'analyst' | 'developer' | 'auditor';
  active: boolean;
};

export type Project = {
  id: string;
  name: string;
  description: string | null;
  repository_url: string | null;
  criticality: string;
  exposure: string;
  status: string;
  environments: string[];
  default_branch?: string;
  owner_id?: string | null;
  analyst_id?: string | null;
};

export class ApiError extends Error {
  constructor(public status: number) {
    super('Request failed');
  }
}

function csrfToken() {
  for (const name of ['__Host-sf_csrf', 'sf_csrf']) {
    const cookie = document.cookie
      .split('; ')
      .find((value) => value.startsWith(name + '='));
    if (cookie) return cookie.slice(name.length + 1);
  }
  return '';
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set('Accept', 'application/json');
  if (init.method && !['GET', 'HEAD'].includes(init.method)) {
    headers.set('X-CSRF-Token', csrfToken());
  }
  if (init.body) headers.set('Content-Type', 'application/json');
  const result = await fetch('/api/v1' + path, {
    ...init,
    headers,
    cache: 'no-store',
    credentials: 'same-origin',
    signal: init.signal ?? AbortSignal.timeout(10000),
  });
  if (!result.ok) throw new ApiError(result.status);
  if (result.status === 204) return undefined as T;
  return (await result.json()) as T;
}
