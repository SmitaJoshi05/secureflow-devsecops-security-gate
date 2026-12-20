import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import ProjectWorkspace from './ProjectWorkspace';
import type { Project, User } from './api';
import type { Overview, Scan, Finding, Policy } from './security';

const project: Project = {
  id: 'p1',
  name: 'Payments',
  description: null,
  repository_url: null,
  criticality: 'high',
  exposure: 'internal',
  status: 'active',
  environments: ['development'],
};
const user: User = {
  id: 'u1',
  email: 'test@example.test',
  display_name: 'Tester',
  role: 'admin',
  active: true,
};
const scan: Scan = {
  id: 'scan-12345',
  project_id: project.id,
  client_run_id: 'run',
  status: 'complete',
  commit_sha: 'a'.repeat(40),
  branch: 'main',
  image_reference: null,
  archive_sha256: null,
  created_at: '2026-12-20T12:00:00Z',
  finished_at: '2026-12-20T12:00:00Z',
  executions: [],
  finding_count: 1,
  bundle_sha256: 'b'.repeat(64),
};
const overview: Overview = {
  total_scans: 1,
  latest_scan: scan,
  severity_counts: { critical: 1 },
  latest_assessment: null,
  latest_decision: null,
  decision_counts: {},
};
const finding: Finding = {
  id: 'f1',
  fingerprint: 'c'.repeat(64),
  category: 'trivy:dependency',
  rule_id: 'CVE-test',
  severity: 'critical',
  target: 'requirements.txt',
  line: null,
  package: 'example',
  installed_version: '1',
  fixed_version: '2',
  cvss: 9.8,
  occurrences: 1,
};
const policy: Policy = {
  project_id: 'p1',
  environment: 'development',
  version: 0,
  rules: {
    warn_at: 40,
    block_at: 70,
    max_age_hours: 24,
    require_container: false,
  },
};
const response = (data: unknown, status = 200) => ({
  ok: status < 400,
  status,
  json: async () => data,
});
function open(role: User['role'] = 'admin', data = overview) {
  let current = policy;
  const expired = vi.fn();
  const fetcher = vi.fn(async (url: string, init?: RequestInit) => {
    if (url.endsWith('/overview')) return response(data);
    if (url.includes('/findings?')) return response([finding]);
    if (url.includes('/gate-policies/') && url.includes('/versions?'))
      return response(current.version ? [current] : []);
    if (url.includes('/gate-policies/')) {
      if (init?.method === 'POST') current = { ...current, version: 1 };
      return response(current);
    }
    return response([], 404);
  });
  vi.stubGlobal('fetch', fetcher);
  render(
    <ProjectWorkspace
      project={project}
      user={{ ...user, role }}
      onExpired={expired}
      onBack={vi.fn()}
    />,
  );
  return { fetcher, expired };
}
describe('security workspace', () => {
  it('displays real overview data and requests server-side finding filters', async () => {
    const { fetcher } = open();
    await screen.findByRole('heading', { name: 'Latest scan evidence' });
    fireEvent.click(screen.getByRole('button', { name: 'Inspect scan' }));
    expect(await screen.findByText('CVE-test')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Severity'), {
      target: { value: 'critical' },
    });
    await waitFor(() =>
      expect(
        fetcher.mock.calls.some(([url]) => url.includes('severity=critical')),
      ).toBe(true),
    );
    fireEvent.change(screen.getByLabelText('Search findings'), {
      target: { value: 'example' },
    });
    await waitFor(() =>
      expect(
        fetcher.mock.calls.some(([url]) => url.includes('q=example')),
      ).toBe(true),
    );
  });
  it('shows missing evidence rather than a passing result', async () => {
    open('auditor', {
      ...overview,
      total_scans: 0,
      latest_scan: null,
      severity_counts: {},
    });
    expect(
      await screen.findByRole('heading', { name: 'No scan evidence yet' }),
    ).toBeInTheDocument();
    expect(screen.getByText('Not evaluated')).toBeInTheDocument();
  });
  it('creates an admin policy version with optimistic version checking', async () => {
    const { fetcher } = open();
    fireEvent.click(screen.getByRole('button', { name: 'Security policies' }));
    const submit = await screen.findByRole('button', {
      name: 'Create policy version',
    });
    fireEvent.click(submit);
    await waitFor(() =>
      expect(
        fetcher.mock.calls.some(
          ([url, init]) =>
            url.includes('/gate-policies/') &&
            init?.method === 'POST' &&
            JSON.parse(String(init.body)).expected_version === 0,
        ),
      ).toBe(true),
    );
    expect(
      await screen.findByText('New policy version created.'),
    ).toBeInTheDocument();
  });
  it('does not expose policy editing to an auditor', async () => {
    open('auditor');
    fireEvent.click(screen.getByRole('button', { name: 'Security policies' }));
    await screen.findByText('Built-in default');
    expect(
      screen.queryByRole('button', { name: 'Create policy version' }),
    ).not.toBeInTheDocument();
  });
});
