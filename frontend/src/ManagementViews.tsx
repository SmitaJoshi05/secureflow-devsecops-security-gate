import { useState, type FormEvent } from 'react';
import type { Project, User } from './api';
import { useAction, useRemote } from './remote';
import { Badge, Empty, Pager, RequestState, ResultMessage } from './SecurityUI';
import {
  date,
  type Exception,
  type Finding,
  type Policy,
  type Scan,
} from './security';

type Props = { project: Project; user: User; onExpired: () => void };
const SIZE = 15;
export function PoliciesView({ project, user, onExpired }: Props) {
  const [environment, setEnvironment] = useState(project.environments[0] ?? '');
  const path = `/projects/${project.id}/gate-policies/${environment}`;
  const current = useRemote<Policy>(environment ? path : null, onExpired);
  const [offset, setOffset] = useState(0);
  const history = useRemote<Policy[]>(
    environment ? `${path}/versions?limit=${SIZE}&offset=${offset}` : null,
    onExpired,
  );
  const action = useAction(onExpired);
  const policy = current.data;
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!policy) return;
    const values = new FormData(e.currentTarget);
    const warn = Number(values.get('warn_at'));
    const block = Number(values.get('block_at'));
    if (warn >= block) {
      (
        e.currentTarget.elements.namedItem('block_at') as HTMLInputElement
      ).setCustomValidity('Block threshold must exceed warning threshold.');
      e.currentTarget.reportValidity();
      return;
    }
    void action.run<Policy>(
      path,
      {
        method: 'POST',
        body: JSON.stringify({
          expected_version: policy.version,
          warn_at: warn,
          block_at: block,
          max_age_hours: Number(values.get('max_age_hours')),
          require_container: values.has('require_container'),
          require_sbom: values.has('require_sbom'),
        }),
      },
      'New policy version created.',
      () => {
        current.reload();
        history.reload();
        setOffset(0);
      },
    );
  }
  return (
    <>
      <section className="panel">
        <div className="section-heading">
          <h2>Security policies</h2>
          <button
            onClick={() => {
              current.reload();
              history.reload();
            }}
          >
            Refresh
          </button>
        </div>
        <label className="single-field">
          Environment
          <select
            value={environment}
            disabled={action.busy}
            onChange={(e) => {
              setEnvironment(e.target.value);
              setOffset(0);
            }}
          >
            {project.environments.map((env) => (
              <option key={env}>{env}</option>
            ))}
          </select>
        </label>
        <RequestState {...current} />
        {policy && (
          <>
            <div className="policy-metrics">
              <div>
                <span>Version</span>
                <strong>v{policy.version}</strong>
                <small>
                  {policy.version === 0 ? 'Built-in default' : 'Custom policy'}
                </small>
              </div>
              <div>
                <span>Warn at</span>
                <strong>{policy.rules.warn_at}</strong>
              </div>
              <div>
                <span>Block at</span>
                <strong>{policy.rules.block_at}</strong>
              </div>
              <div>
                <span>Maximum age</span>
                <strong>{policy.rules.max_age_hours}h</strong>
              </div>
            </div>
            <p>
              Container evidence:{' '}
              {policy.rules.require_container ||
              ['staging', 'production'].includes(environment)
                ? 'Required'
                : 'Required when the release includes an image'}
              .
            </p>
            <p>
              SBOM evidence:{' '}
              {policy.rules.require_sbom ? 'Required' : 'Optional'}.
            </p>
            {user.role === 'admin' && project.status === 'active' && (
              <form
                key={`${environment}-${policy.version}`}
                className="form-grid"
                onSubmit={save}
              >
                <label>
                  Warn threshold
                  <input
                    type="number"
                    name="warn_at"
                    min={0}
                    max={99}
                    required
                    defaultValue={policy.rules.warn_at}
                    onChange={(e) =>
                      (
                        e.currentTarget.form?.elements.namedItem(
                          'block_at',
                        ) as HTMLInputElement | null
                      )?.setCustomValidity('')
                    }
                  />
                </label>
                <label>
                  Block threshold
                  <input
                    type="number"
                    name="block_at"
                    min={1}
                    max={100}
                    required
                    defaultValue={policy.rules.block_at}
                    onChange={(e) => e.currentTarget.setCustomValidity('')}
                  />
                </label>
                <label>
                  Maximum age (hours)
                  <input
                    type="number"
                    name="max_age_hours"
                    min={1}
                    max={168}
                    required
                    defaultValue={policy.rules.max_age_hours}
                  />
                </label>
                <label className="check-label">
                  <input
                    type="checkbox"
                    name="require_container"
                    defaultChecked={policy.rules.require_container}
                  />{' '}
                  Require container evidence
                </label>
                <label className="check-label">
                  <input
                    type="checkbox"
                    name="require_sbom"
                    defaultChecked={policy.rules.require_sbom ?? false}
                  />{' '}
                  Require nonempty SBOM evidence
                </label>
                <button className="primary" disabled={action.busy}>
                  Create policy version
                </button>
              </form>
            )}
            <ResultMessage {...action} />
          </>
        )}
      </section>
      <section className="panel">
        <h2>Non-waivable rules</h2>
        <ul className="rules-list">
          <li>Missing or failed mandatory evidence</li>
          <li>Critical, secret, or unknown-severity findings</li>
          <li>Stale evidence or mismatched release identity</li>
          <li>Required container checks and production branch rules</li>
        </ul>
      </section>
      <section className="panel">
        <h2>Policy version history</h2>
        <RequestState {...history} />
        {history.data && (
          <>
            {history.data.length ? (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Version</th>
                      <th>Warn</th>
                      <th>Block</th>
                      <th>Age</th>
                      <th>Additional container requirement</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.data.map((p) => (
                      <tr key={p.version}>
                        <td>v{p.version}</td>
                        <td>{p.rules.warn_at}</td>
                        <td>{p.rules.block_at}</td>
                        <td>{p.rules.max_age_hours}h</td>
                        <td>{p.rules.require_container ? 'Yes' : 'No'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty>No custom policy versions.</Empty>
            )}
            <Pager
              offset={offset}
              size={SIZE}
              count={history.data.length}
              setOffset={setOffset}
            />
          </>
        )}
      </section>
    </>
  );
}

export function ExceptionsView({
  project,
  user,
  scan,
  finding,
  onExpired,
  chooseFinding,
}: Props & { scan: Scan; finding: Finding | null; chooseFinding: () => void }) {
  const [offset, setOffset] = useState(0);
  const path = `/projects/${project.id}/scans/${scan.id}/gate-exceptions`;
  const remote = useRemote<Exception[]>(
    `${path}?limit=${SIZE}&offset=${offset}`,
    onExpired,
  );
  const action = useAction(onExpired);
  const admin = user.role === 'admin';
  function create(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!finding) return;
    const form = e.currentTarget;
    const values = new FormData(form);
    void action.run<Exception>(
      path,
      {
        method: 'POST',
        body: JSON.stringify({
          environment: values.get('environment'),
          finding_id: finding.id,
          justification: values.get('justification'),
          expires_in_hours: Number(values.get('expires_in_hours')),
        }),
      },
      'Threshold exception recorded.',
      () => {
        form.reset();
        setOffset(0);
        remote.reload();
      },
    );
  }
  return (
    <>
      <section className="panel">
        <div className="section-heading">
          <h2>Risk exceptions</h2>
          <button onClick={remote.reload}>Refresh</button>
        </div>
        <p className="muted">
          Scan- and policy-version-specific exceptions only waive eligible risk
          thresholds. Critical findings, secrets and incomplete evidence cannot
          be excepted.
        </p>
        {admin &&
          project.status === 'active' &&
          (finding ? (
            <form className="form-grid" onSubmit={create}>
              <label>
                Selected finding
                <input value={finding.rule_id} readOnly />
              </label>
              <label>
                Environment
                <select name="environment" required>
                  {project.environments.map((env) => (
                    <option key={env}>{env}</option>
                  ))}
                </select>
              </label>
              <label>
                Expiry (hours)
                <input
                  type="number"
                  name="expires_in_hours"
                  min={1}
                  max={720}
                  defaultValue={24}
                  required
                />
              </label>
              <label className="full-field">
                Justification
                <textarea
                  name="justification"
                  required
                  minLength={10}
                  maxLength={500}
                  rows={3}
                />
              </label>
              <button className="primary" disabled={action.busy}>
                Create exception
              </button>
              <button type="button" onClick={chooseFinding}>
                Choose another finding
              </button>
            </form>
          ) : (
            <div className="inline-notice">
              <p>
                Choose an eligible finding from this scan before creating an
                exception.
              </p>
              <button onClick={chooseFinding}>Browse findings</button>
            </div>
          ))}
        <ResultMessage {...action} />
        <RequestState {...remote} />
        {remote.data && (
          <>
            {remote.data.length ? (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Justification / finding</th>
                      <th>Environment</th>
                      <th>Policy</th>
                      <th>Expiry</th>
                      <th>Status</th>
                      {admin && <th>Action</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {remote.data.map((ex) => (
                      <tr key={ex.id}>
                        <td className="break-all">
                          {ex.justification}
                          <small className="table-sub">{ex.finding_id}</small>
                        </td>
                        <td>{ex.environment}</td>
                        <td>v{ex.policy_version}</td>
                        <td>{date(ex.expires_at)}</td>
                        <td>
                          <Badge
                            value={ex.revoked_at ? 'revoked' : 'not_revoked'}
                          />
                        </td>
                        {admin && (
                          <td>
                            <button
                              disabled={!!ex.revoked_at || action.busy}
                              onClick={() =>
                                void action.run<void>(
                                  `${path}/${ex.id}`,
                                  { method: 'DELETE' },
                                  'Exception revoked.',
                                  () => remote.reload(),
                                )
                              }
                            >
                              Revoke
                            </button>
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty>No exceptions for this scan.</Empty>
            )}
            <Pager
              offset={offset}
              size={SIZE}
              count={remote.data.length}
              setOffset={setOffset}
            />
          </>
        )}
      </section>
    </>
  );
}

export function SettingsView({
  project,
  user,
  onExpired,
  onProject,
}: Props & { onProject: (project: Project) => void }) {
  const action = useAction(onExpired);
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const vals = new FormData(e.currentTarget);
    void action.run<Project>(
      `/projects/${project.id}`,
      {
        method: 'PATCH',
        body: JSON.stringify({
          criticality: vals.get('criticality'),
          exposure: vals.get('exposure'),
          default_branch: vals.get('default_branch'),
          environments: vals.getAll('environments'),
        }),
      },
      'Project settings updated.',
      onProject,
    );
  }
  return (
    <section className="panel">
      <h2>Project context</h2>
      <p className="muted">
        Changes affect future risk and policy evaluations, not stored historical
        decisions.
      </p>
      {user.role === 'admin' ? (
        <form
          key={JSON.stringify(project)}
          className="form-grid"
          onSubmit={save}
        >
          <label>
            Criticality
            <select name="criticality" defaultValue={project.criticality}>
              {['low', 'medium', 'high', 'critical'].map((v) => (
                <option key={v}>{v}</option>
              ))}
            </select>
          </label>
          <label>
            Exposure
            <select name="exposure" defaultValue={project.exposure}>
              {['internal', 'other', 'internet-facing'].map((v) => (
                <option key={v}>{v}</option>
              ))}
            </select>
          </label>
          <label>
            Default branch
            <input
              name="default_branch"
              required
              maxLength={255}
              defaultValue={project.default_branch ?? 'main'}
            />
          </label>
          <fieldset className="full-field">
            <legend>Registered environments</legend>
            <div className="action-row">
              {['development', 'testing', 'staging', 'production'].map(
                (env) => (
                  <label className="check-label" key={env}>
                    <input
                      type="checkbox"
                      name="environments"
                      value={env}
                      defaultChecked={project.environments.includes(env)}
                    />{' '}
                    {env}
                  </label>
                ),
              )}
            </div>
          </fieldset>
          <button className="primary" disabled={action.busy}>
            Save project settings
          </button>
        </form>
      ) : (
        <dl className="detail-grid">
          <dt>Criticality</dt>
          <dd>{project.criticality}</dd>
          <dt>Exposure</dt>
          <dd>{project.exposure}</dd>
          <dt>Default branch</dt>
          <dd>{project.default_branch ?? 'Not supplied'}</dd>
          <dt>Environments</dt>
          <dd>{project.environments.join(', ')}</dd>
        </dl>
      )}
      <ResultMessage {...action} />
    </section>
  );
}
