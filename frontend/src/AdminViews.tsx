import { useState, type FormEvent } from 'react';
import type { Project, User } from './api';
import { useAction, useRemote } from './remote';
import { Badge, Empty, Pager, RequestState, ResultMessage } from './SecurityUI';
import { date, query, utcTime } from './security';

const size = 15;
const roles = ['admin', 'analyst', 'developer', 'auditor'];
type Expiration = { onExpired: () => void };
type Credential = {
  id: string;
  name: string;
  scopes: string[];
  expires_at: string;
  revoked_at: string | null;
  token?: string;
};
type AuditEvent = {
  id: string;
  actor_id: string | null;
  actor_kind: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  project_id: string | null;
  outcome: string;
  request_id: string;
  created_at: string;
};

export function UsersView({ onExpired }: Expiration) {
  const [offset, setOffset] = useState(0);
  const users = useRemote<User[]>(
    `/users?limit=${size}&offset=${offset}`,
    onExpired,
  );
  const action = useAction(onExpired);
  function create(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const input = Object.fromEntries(new FormData(form));
    form.reset();
    void action.run<User>(
      '/users',
      { method: 'POST', body: JSON.stringify(input) },
      'User created.',
      () => {
        setOffset(0);
        users.reload();
      },
    );
  }
  function patch(id: string, data: { role?: string; active?: boolean }) {
    void action.run<User>(
      `/users/${id}`,
      { method: 'PATCH', body: JSON.stringify(data) },
      'Account updated.',
      users.reload,
    );
  }
  return (
    <>
      <h1>Administration</h1>
      <section className="panel">
        <h2>Create user</h2>
        <form className="form-grid" onSubmit={create}>
          <label>
            Display name
            <input name="display_name" required maxLength={120} />
          </label>
          <label>
            Email
            <input type="email" name="email" required maxLength={254} />
          </label>
          <label>
            Initial password
            <input
              type="password"
              name="password"
              required
              minLength={15}
              maxLength={128}
              autoComplete="new-password"
            />
          </label>
          <label>
            Role
            <select name="role" defaultValue="developer">
              {roles.map((r) => (
                <option key={r}>{r}</option>
              ))}
            </select>
          </label>
          <button className="primary" disabled={action.busy}>
            Create user
          </button>
        </form>
        <ResultMessage {...action} />
      </section>
      <section className="panel">
        <div className="section-heading">
          <h2>User accounts</h2>
          <button onClick={users.reload}>Refresh</button>
        </div>
        <RequestState {...users} />
        {users.data && (
          <>
            {!users.data.length && <Empty>No users on this page.</Empty>}
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Name / email</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {users.data.map((u) => (
                    <tr key={u.id}>
                      <td>
                        {u.display_name}
                        <small className="table-sub">{u.email}</small>
                        <small className="table-sub break-all">{u.id}</small>
                      </td>
                      <td>{u.role}</td>
                      <td>
                        <Badge value={u.active ? 'active' : 'disabled'} />
                      </td>
                      <td>
                        {u.role === 'admin' ? (
                          'Operator managed'
                        ) : (
                          <form
                            className="action-row"
                            onSubmit={(e) => {
                              e.preventDefault();
                              patch(u.id, {
                                role: String(
                                  new FormData(e.currentTarget).get('role'),
                                ),
                              });
                            }}
                          >
                            <select
                              name="role"
                              aria-label={`Role for ${u.email}`}
                              defaultValue={u.role}
                            >
                              {roles.map((r) => (
                                <option key={r}>{r}</option>
                              ))}
                            </select>
                            <button disabled={action.busy}>Save role</button>
                            <button
                              type="button"
                              disabled={action.busy}
                              onClick={() => patch(u.id, { active: !u.active })}
                            >
                              {u.active ? 'Disable' : 'Enable'}
                            </button>
                          </form>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager
              offset={offset}
              size={size}
              count={users.data.length}
              setOffset={setOffset}
            />
          </>
        )}
      </section>
    </>
  );
}
export function ProjectAdministration({
  project,
  onExpired,
}: Expiration & { project: Project }) {
  const base = `/projects/${project.id}`;
  const [memberOffset, setMemberOffset] = useState(0);
  const [credentialOffset, setCredentialOffset] = useState(0);
  const members = useRemote<User[]>(
    `${base}/members?limit=${size}&offset=${memberOffset}`,
    onExpired,
  );
  const credentials = useRemote<Credential[]>(
    `${base}/credentials?limit=${size}&offset=${credentialOffset}`,
    onExpired,
  );
  const action = useAction(onExpired);
  const [token, setToken] = useState('');
  function add(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    void action.run<void>(
      base + '/members',
      {
        method: 'POST',
        body: JSON.stringify(Object.fromEntries(new FormData(form))),
      },
      'Member added.',
      () => {
        form.reset();
        setMemberOffset(0);
        members.reload();
      },
    );
  }
  function issue(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const data = new FormData(form);
    setToken('');
    void action.run<Credential>(
      base + '/credentials',
      {
        method: 'POST',
        body: JSON.stringify({
          name: data.get('name'),
          scopes: data.getAll('scopes'),
          expires_in_days: Number(data.get('expires_in_days')),
        }),
      },
      'Credential issued.',
      (c) => {
        setToken(c.token ?? '');
        form.reset();
        setCredentialOffset(0);
        credentials.reload();
      },
    );
  }
  return (
    <>
      <section className="panel">
        <h2>Project members</h2>
        <form className="form-grid" onSubmit={add}>
          <label>
            User ID (from Administration)
            <input
              name="user_id"
              required
              pattern="[0-9a-fA-F-]{36}"
              maxLength={36}
            />
          </label>
          <button className="primary" disabled={action.busy}>
            Add member
          </button>
        </form>
        <RequestState {...members} />
        {members.data && (
          <>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Member</th>
                    <th>Role</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {members.data.map((u) => (
                    <tr key={u.id}>
                      <td>
                        {u.display_name}
                        <small className="table-sub">{u.email}</small>
                      </td>
                      <td>{u.role}</td>
                      <td>
                        <button
                          disabled={
                            action.busy ||
                            u.id === project.owner_id ||
                            u.id === project.analyst_id
                          }
                          onClick={() =>
                            void action.run<void>(
                              base + '/members/' + u.id,
                              { method: 'DELETE' },
                              'Member removed.',
                              members.reload,
                            )
                          }
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!members.data.length && <Empty>No members on this page.</Empty>}
            <Pager
              offset={memberOffset}
              size={size}
              count={members.data.length}
              setOffset={setMemberOffset}
            />
          </>
        )}
      </section>
      <section className="panel">
        <h2>Integration credentials</h2>
        {project.status === 'active' && (
          <form className="form-grid" onSubmit={issue}>
            <label>
              Credential name
              <input name="name" required maxLength={120} />
            </label>
            <label>
              Expiry (days)
              <input
                name="expires_in_days"
                type="number"
                min={1}
                max={90}
                defaultValue={30}
                required
              />
            </label>
            <fieldset className="full-field">
              <legend>Allowed scopes (select at least one)</legend>
              {['scan:submit', 'scan:evaluate', 'sbom:submit'].map((s) => (
                <label className="check-label" key={s}>
                  <input type="checkbox" name="scopes" value={s} />
                  {s}
                </label>
              ))}
            </fieldset>
            <button className="primary" disabled={action.busy}>
              Issue credential
            </button>
          </form>
        )}
        {token && (
          <div className="inline-notice">
            <label>
              One-time token (copy to your CI secret store; it cannot be
              retrieved)
              <textarea readOnly value={token} rows={2} />
            </label>
            <button onClick={() => setToken('')}>Dismiss token</button>
          </div>
        )}
        <ResultMessage {...action} />
        <RequestState {...credentials} />
        {credentials.data && (
          <>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Scopes</th>
                    <th>Expires</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {credentials.data.map((c) => (
                    <tr key={c.id}>
                      <td>{c.name}</td>
                      <td>{c.scopes.join(', ')}</td>
                      <td>{date(c.expires_at)}</td>
                      <td>
                        <Badge
                          value={
                            c.revoked_at
                              ? 'revoked'
                              : utcTime(c.expires_at) <= Date.now()
                                ? 'expired'
                                : 'active'
                          }
                        />
                      </td>
                      <td>
                        <button
                          disabled={action.busy || !!c.revoked_at}
                          onClick={() => {
                            setToken('');
                            void action.run<void>(
                              base + '/credentials/' + c.id,
                              { method: 'DELETE' },
                              'Credential revoked.',
                              credentials.reload,
                            );
                          }}
                        >
                          Revoke
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!credentials.data.length && (
              <Empty>No credentials on this page.</Empty>
            )}
            <Pager
              offset={credentialOffset}
              size={size}
              count={credentials.data.length}
              setOffset={setCredentialOffset}
            />
          </>
        )}
      </section>
    </>
  );
}
export function AuditView({
  projectId,
  onExpired,
}: Expiration & { projectId?: string }) {
  const [offset, setOffset] = useState(0);
  const [action, setAction] = useState('');
  const [outcome, setOutcome] = useState('');
  const remote = useRemote<AuditEvent[]>(
    `/audit-events?${query({ project_id: projectId ?? '', action, outcome, limit: size, offset })}`,
    onExpired,
  );
  function download() {
    if (!remote.data) return;
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(remote.data, null, 2)], {
        type: 'application/json',
      }),
    );
    const a = document.createElement('a');
    a.href = url;
    a.download = 'secureflow-audit-page.json';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <section className="panel">
      <div className="section-heading">
        <h2>Audit events</h2>
        <button disabled={!remote.data?.length} onClick={download}>
          Export current page (JSON)
        </button>
      </div>
      <div className="filter-row">
        <label>
          Action (exact)
          <input
            maxLength={80}
            value={action}
            onChange={(e) => {
              setAction(e.target.value);
              setOffset(0);
            }}
            placeholder="gate.evaluated"
          />
        </label>
        <label>
          Outcome
          <select
            value={outcome}
            onChange={(e) => {
              setOutcome(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">All</option>
            <option>success</option>
            <option>denied</option>
            <option>failure</option>
          </select>
        </label>
      </div>
      <RequestState {...remote} />
      {remote.data && (
        <>
          {!remote.data.length && <Empty>No matching audit events.</Empty>}
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Time / action</th>
                  <th>Actor</th>
                  <th>Resource</th>
                  <th>Outcome</th>
                  <th>Request ID</th>
                </tr>
              </thead>
              <tbody>
                {remote.data.map((a) => (
                  <tr key={a.id}>
                    <td>
                      {date(a.created_at)}
                      <small className="table-sub">{a.action}</small>
                    </td>
                    <td>
                      {a.actor_kind}
                      <small className="table-sub break-all">
                        {a.actor_id ?? '—'}
                      </small>
                    </td>
                    <td>
                      {a.resource_type}
                      <small className="table-sub break-all">
                        {a.resource_id ?? '—'}
                      </small>
                      <small className="table-sub break-all">
                        {a.project_id ?? 'Global'}
                      </small>
                    </td>
                    <td>
                      <Badge value={a.outcome} />
                    </td>
                    <td className="break-all">{a.request_id}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager
            offset={offset}
            size={size}
            count={remote.data.length}
            setOffset={setOffset}
          />
        </>
      )}
    </section>
  );
}
