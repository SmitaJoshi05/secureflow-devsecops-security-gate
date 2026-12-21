import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { AuditView, UsersView } from './AdminViews';
import PolicyEditor from './PolicyEditor';
import { parsePolicyYaml, policyYaml } from './policyYaml';
import type { Policy, Scan } from './security';

const rules = {
  warn_at: 40,
  block_at: 70,
  max_age_hours: 24,
  require_container: false,
  require_sbom: true,
};
const policy: Policy = {
  project_id: 'p1',
  environment: 'development',
  version: 0,
  rules,
};
const scan = {
  id: 's1',
  commit_sha: 'a'.repeat(40),
  branch: 'main',
  created_at: '2026-01-01T00:00:00Z',
} as Scan;
const response = (data: unknown, status = 200) => ({
  ok: status < 400,
  status,
  json: async () => data,
});
describe('phase 11 dashboard', () => {
  it('round-trips a limited policy YAML schema and rejects unsupported syntax', () => {
    expect(parsePolicyYaml(policyYaml(rules))).toEqual(rules);
    for (const input of [
      policyYaml(rules) + '\nwarn_at: 1',
      policyYaml(rules) + '\nother: true',
      'warn_at: 10\nblock_at: 5\nmax_age_hours: 24',
      policyYaml(rules).replace('true', 'yes'),
    ])
      expect(() => parsePolicyYaml(input)).toThrow();
  });
  it('dry-runs a selected scan without activating the proposed policy', async () => {
    const fetcher = vi.fn(async () =>
      response({
        scan_id: 's1',
        policy_version: 1,
        decision: 'BLOCK',
        reasons: [{ code: 'missing_sbom', action: 'BLOCK', count: 1 }],
        coverage: { sbom: 'not_requested' },
        risk_score: null,
      }),
    );
    vi.stubGlobal('fetch', fetcher);
    const changed = vi.fn();
    render(
      <PolicyEditor
        policy={policy}
        scan={scan}
        path="/projects/p1/gate-policies/development"
        changed={changed}
        onExpired={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Dry-run policy' }));
    expect(
      await screen.findByText('Dry-run completed. No decision was saved.'),
    ).toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledWith(
      expect.stringContaining('/preview'),
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({ ...rules, expected_version: 0, scan_id: 's1' }),
      }),
    );
    expect(changed).not.toHaveBeenCalled();
  });
  it('uses server-side scoped audit filters', async () => {
    const mock = vi.fn(async () => response([]));
    vi.stubGlobal('fetch', mock);
    render(<AuditView projectId="p1" onExpired={vi.fn()} />);
    fireEvent.change(screen.getByLabelText('Action (exact)'), {
      target: { value: 'gate.evaluated' },
    });
    await waitFor(() =>
      expect(mock).toHaveBeenCalledWith(
        expect.stringContaining('project_id=p1&action=gate.evaluated'),
        expect.anything(),
      ),
    );
    expect(
      await screen.findByText('No matching audit events.'),
    ).toBeInTheDocument();
  });
  it('does not show account mutation controls for operator-managed administrators', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        response([
          {
            id: 'u1',
            email: 'admin@example.test',
            display_name: 'Admin',
            role: 'admin',
            active: true,
          },
        ]),
      ),
    );
    render(<UsersView onExpired={vi.fn()} />);
    expect(await screen.findByText('Operator managed')).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Disable' }),
    ).not.toBeInTheDocument();
  });
});
