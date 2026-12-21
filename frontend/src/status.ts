export type Check = 'checking' | 'healthy' | 'unavailable';

export async function getCheck(
  path: 'health' | 'ready',
  signal: AbortSignal,
): Promise<Check> {
  try {
    const response = await fetch(`/api/v1/${path}`, {
      signal,
      cache: 'no-store',
      headers: { Accept: 'application/json' },
    });
    if (!response.ok) return 'unavailable';
    const data: unknown = await response.json();
    return typeof data === 'object' &&
      data !== null &&
      'status' in data &&
      data.status === 'ok'
      ? 'healthy'
      : 'unavailable';
  } catch {
    return 'unavailable';
  }
}
