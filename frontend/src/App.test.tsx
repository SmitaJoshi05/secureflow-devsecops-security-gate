import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import Infrastructure from './Infrastructure';

describe('infrastructure overview', () => {
  it('shows real availability for both checks', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({ ok: true, json: async () => ({ status: 'ok' }) })),
    );
    render(<Infrastructure />);
    expect(await screen.findAllByText('Available')).toHaveLength(2);
    expect(
      screen.getByText('Security gate not configured'),
    ).toBeInTheDocument();
  });
  it('shows readiness failure separately from liveness', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => ({
        ok: url.endsWith('/health'),
        json: async () => ({ status: 'ok' }),
      })),
    );
    render(<Infrastructure />);
    expect(await screen.findByText('Unavailable')).toBeInTheDocument();
    expect(screen.getByText('Available')).toBeInTheDocument();
  });
  it('retries checks through refresh button', async () => {
    const fetcher = vi.fn(async () => ({
      ok: true,
      json: async () => ({ status: 'ok' }),
    }));
    vi.stubGlobal('fetch', fetcher);
    render(<Infrastructure />);
    await screen.findAllByText('Available');
    fireEvent.click(screen.getByRole('button', { name: 'Refresh status' }));
    await screen.findAllByText('Available');
    expect(fetcher).toHaveBeenCalledTimes(4);
  });
});
