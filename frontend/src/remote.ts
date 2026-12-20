import { useEffect, useState } from 'react';
import { api, ApiError } from './api';

type State<T> = { key: string; data?: T; error?: string };
export function errorMessage(err: unknown) {
  if (err instanceof ApiError) {
    if (err.status === 403)
      return 'You do not have permission to perform this action.';
    if (err.status === 404)
      return 'This resource is unavailable or you no longer have access.';
    if (err.status === 409)
      return 'The resource changed or conflicts with an existing record. Refresh and try again.';
    if (err.status === 422)
      return 'The server rejected these values. Check the requested environment, limits, and inputs.';
  }
  return 'Request failed. Check your connection and try again.';
}
export function useRemote<T>(path: string | null, onExpired: () => void) {
  const [rev, setRev] = useState(0);
  const [state, setState] = useState<State<T>>({ key: '' });
  const key = path === null ? '' : path + '#' + rev;
  useEffect(() => {
    if (path === null) return;
    const controller = new AbortController();
    const timeout = window.setTimeout(() => {
      controller.abort();
      setState({ key, error: 'Request timed out. Refresh to retry.' });
    }, 12000);
    void api<T>(path, { signal: controller.signal })
      .then((data) => {
        if (!controller.signal.aborted) setState({ key, data });
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) onExpired();
        else setState({ key, error: errorMessage(err) });
      })
      .finally(() => window.clearTimeout(timeout));
    return () => {
      window.clearTimeout(timeout);
      controller.abort();
    };
  }, [path, key, onExpired]);
  return {
    data: state.key === key ? state.data : undefined,
    error: state.key === key ? state.error : undefined,
    loading: path !== null && state.key !== key,
    reload: () => setRev((v) => v + 1),
  };
}
export function useAction(onExpired: () => void) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  async function run<T>(
    path: string,
    init: RequestInit,
    success: string,
    done: (data: T) => void,
  ) {
    setBusy(true);
    setMessage('');
    setError('');
    try {
      const data = await api<T>(path, init);
      setMessage(success);
      done(data);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onExpired();
      else setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }
  return { busy, message, error, run };
}
