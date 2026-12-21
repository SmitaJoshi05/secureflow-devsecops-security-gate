import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import App from './App';

const developer = {
  id: '1',
  email: 'developer@example.test',
  display_name: 'Developer',
  role: 'developer',
  active: true,
};
const admin = { ...developer, role: 'admin' };
function response(data: unknown, status = 200) {
  return { ok: status >= 200 && status < 300, status, json: async () => data };
}

describe('identity and project UI', () => {
  it('allows login and shows only the authorized projects returned by the backend', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url.endsWith('/auth/me')) return response({}, 401);
        if (url.endsWith('/auth/login')) return response(developer);
        if (url.includes('/projects?'))
          return response([
            {
              id: 'p1',
              name: 'Authorized repo',
              description: null,
              repository_url: null,
              criticality: 'medium',
              exposure: 'internal',
              status: 'active',
              environments: ['development'],
            },
          ]);
        return response({}, 404);
      }),
    );
    render(<App />);
    fireEvent.change(await screen.findByLabelText('Email'), {
      target: { value: developer.email },
    });
    fireEvent.change(screen.getByLabelText('Password'), {
      target: { value: 'test password' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByText('Authorized repo')).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Register project' }),
    ).not.toBeInTheDocument();
  });
  it('shows project creation for administrator', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) =>
        url.endsWith('/auth/me') ? response(admin) : response([]),
      ),
    );
    render(<App />);
    expect(
      await screen.findByRole('button', { name: 'Register project' }),
    ).toBeInTheDocument();
  });
  it('signs out via backend', async () => {
    const fetcher = vi.fn(async (url: string) =>
      url.endsWith('/auth/me')
        ? response(developer)
        : url.endsWith('/auth/logout')
          ? response(null, 204)
          : response([]),
    );
    vi.stubGlobal('fetch', fetcher);
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
    expect(
      await screen.findByRole('button', { name: 'Sign in' }),
    ).toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledWith(
      '/api/v1/auth/logout',
      expect.objectContaining({ method: 'POST' }),
    );
  });
});
