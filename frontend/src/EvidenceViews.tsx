import { useState, type FormEvent } from 'react';
import {
  ArrowRight,
  GitBranch,
  ShieldCheck,
  TriangleAlert,
  ScanLine,
  Gauge,
  ListChecks,
} from 'lucide-react';
import { type User, type Project } from './api';
import { useRemote, useAction } from './remote';
import {
  Badge,
  Distribution,
  Empty,
  Pager,
  RequestState,
  ResultMessage,
} from './SecurityUI';
import {
  categoryNames,
  categories,
  date,
  query,
  readable,
  severities,
  type Overview,
  type Scan,
  type Finding,
  type Assessment,
  type Ranked,
  type Decision,
} from './security';

const SIZE = 15;
type Common = { project: Project; onExpired: () => void };
type ScanProps = Common & { scan: Scan; user: User };
export function ScanTrends({
  project,
  onExpired,
  openScan,
}: Common & { openScan: (scan: Scan) => void }) {
  const recent = useRemote<Scan[]>(
    `/projects/${project.id}/scans?limit=10`,
    onExpired,
  );
  return (
    <section className="panel">
      <h2>Recent scan observations</h2>
      <p className="muted">
        Counts are observed unique findings; branches and coverage may differ.
        Incomplete scans are not proof of safety.
      </p>
      <RequestState {...recent} />
      {recent.data &&
        (recent.data.length ? (
          <div className="bar-list">
            {[...recent.data].reverse().map((s) => (
              <div key={s.id} className="bar-row">
                <button className="text-button" onClick={() => openScan(s)}>
                  {s.branch ?? 'Unknown'} · {s.id.slice(0, 8)}
                </button>
                <div className="bar-track">
                  <div
                    className="bar-fill fill-medium"
                    style={{
                      width: `${(s.finding_count / Math.max(1, ...recent.data!.map((r) => r.finding_count))) * 100}%`,
                    }}
                  />
                </div>
                <strong>
                  {s.finding_count} <Badge value={s.status} />
                </strong>
              </div>
            ))}
          </div>
        ) : (
          <Empty>No recent scans.</Empty>
        ))}
    </section>
  );
}
export function OverviewView({
  data,
  openScan,
  go,
}: {
  data: Overview;
  openScan: (scan: Scan) => void;
  go: (view: 'scans' | 'risk' | 'decisions') => void;
}) {
  const {
    latest_scan: scan,
    latest_assessment: risk,
    latest_decision: decision,
  } = data;
  return (
    <>
      <div className="metrics-grid">
        <div className="metric">
          <div>
            <ScanLine size={19} />
            <span>Recorded scans</span>
          </div>
          <strong>{data.total_scans}</strong>
          <small>All project scan runs</small>
        </div>
        <div className="metric">
          <div>
            <ListChecks size={19} />
            <span>Unique findings</span>
          </div>
          <strong>{scan?.finding_count ?? '—'}</strong>
          <small>Latest scan only</small>
        </div>
        <div className="metric">
          <div>
            <Gauge size={19} />
            <span>Contextual risk</span>
          </div>
          <strong>
            {risk?.risk_score ?? '—'}
            {risk?.risk_score != null && <small> / 100</small>}
          </strong>
          <small>
            {risk
              ? `${risk.environment} · ${risk.risk_level}`
              : 'No assessment recorded'}
          </small>
        </div>
        <div className="metric">
          <div>
            <ShieldCheck size={19} />
            <span>Latest gate decision</span>
          </div>
          <strong>
            {decision ? <Badge value={decision.decision} /> : '—'}
          </strong>
          <small>
            {decision
              ? `${decision.environment} · historical`
              : 'Not evaluated'}
          </small>
        </div>
      </div>
      {scan ? (
        <>
          <div className="dashboard-grid">
            <Distribution counts={data.severity_counts} />
            <section className="panel chart-panel">
              <h2>Release decisions</h2>
              <p className="muted">Recorded decisions for this scan</p>
              <div className="decision-bars">
                {['PASS', 'WARN', 'BLOCK'].map((value) => (
                  <div key={value}>
                    <Badge value={value} />
                    <strong>{data.decision_counts[value] ?? 0}</strong>
                  </div>
                ))}
              </div>
              {decision && (
                <div className="inline-notice">
                  <TriangleAlert size={16} />
                  <p>
                    Last evaluated {date(decision.created_at)}. Re-evaluate
                    before release; historical decisions are not deployment
                    approvals.
                  </p>
                </div>
              )}
              <button className="text-button" onClick={() => go('decisions')}>
                View gate history <ArrowRight size={15} />
              </button>
            </section>
          </div>
          <section className="panel">
            <div className="section-heading">
              <div>
                <h2>Latest scan evidence</h2>
                <p className="muted">
                  {date(scan.created_at)} ·{' '}
                  {scan.branch ?? 'Branch not recorded'}
                </p>
              </div>
              <Badge value={scan.status} />
            </div>
            <div className="execution-grid">
              {categories.map((kind) => {
                const entry = scan.executions.find(
                  (item) => item.kind === kind,
                );
                return (
                  <div className="execution" key={kind}>
                    <span>{categoryNames[kind]}</span>
                    <Badge value={entry?.status ?? 'not_requested'} />
                    <small>
                      {entry?.finding_count != null
                        ? `${entry.finding_count} reported`
                        : 'No completed evidence'}
                    </small>
                  </div>
                );
              })}
            </div>
            <div className="action-row">
              <button className="primary" onClick={() => openScan(scan)}>
                Inspect scan <ArrowRight size={15} />
              </button>
              <button onClick={() => go('risk')}>Risk assessments</button>
            </div>
          </section>
        </>
      ) : (
        <section className="panel">
          <Empty>
            <ScanLine size={30} />
            <h2>No scan evidence yet</h2>
            <p>
              Run the SecureFlow CLI to collect and submit scanner reports.
              Findings and release decisions will appear here.
            </p>
            <code>secureflow scan --help</code>
            <button onClick={() => go('scans')}>Open scan history</button>
          </Empty>
        </section>
      )}
    </>
  );
}

export function ScanList({
  project,
  onExpired,
  openScan,
}: Common & { openScan: (scan: Scan) => void }) {
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const remote = useRemote<Scan[]>(
    `/projects/${project.id}/scans?${query({ limit: SIZE, offset, q: search, status })}`,
    onExpired,
  );
  return (
    <section className="panel">
      <div className="section-heading">
        <h2>Scan history</h2>
        <button onClick={remote.reload}>Refresh</button>
      </div>
      <div className="filter-row">
        <label>
          Search branch or commit
          <input
            value={search}
            maxLength={255}
            onChange={(e) => {
              setSearch(e.target.value);
              setOffset(0);
            }}
            placeholder="main, release SHA…"
          />
        </label>
        <label>
          Status
          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">All statuses</option>
            <option value="complete">Complete</option>
            <option value="error">Error</option>
          </select>
        </label>
      </div>
      <RequestState {...remote} />
      {remote.data && (
        <>
          {remote.data.length ? (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Scan / branch</th>
                    <th>Recorded</th>
                    <th>Status</th>
                    <th>Findings</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {remote.data.map((scan) => (
                    <tr key={scan.id}>
                      <td>
                        <div className="branch">
                          <GitBranch size={15} />
                          {scan.branch ?? 'Not recorded'}
                        </div>
                        <code>
                          {scan.commit_sha?.slice(0, 12) ??
                            scan.id.slice(0, 12)}
                        </code>
                      </td>
                      <td>{date(scan.created_at)}</td>
                      <td>
                        <Badge value={scan.status} />
                      </td>
                      <td>{scan.finding_count}</td>
                      <td>
                        <button onClick={() => openScan(scan)}>
                          Inspect <ArrowRight size={14} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty>No matching scans.</Empty>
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
  );
}

export function ScanHeader({ scan }: { scan: Scan }) {
  return (
    <section className="panel compact">
      <div className="section-heading">
        <div>
          <h2>Scan {scan.id.slice(0, 8)}</h2>
          <p className="muted">
            {date(scan.created_at)} · {scan.branch ?? 'Branch not recorded'}
          </p>
        </div>
        <Badge value={scan.status} />
      </div>
      <div className="meta-grid">
        <div>
          <span>Commit</span>
          <code className="break-all">{scan.commit_sha ?? 'Not recorded'}</code>
        </div>
        <div>
          <span>Image identity</span>
          <code className="break-all">
            {scan.image_reference ?? scan.archive_sha256 ?? 'Source only'}
          </code>
        </div>
      </div>
      <div className="execution-grid">
        {categories.map((kind) => {
          const e = scan.executions.find((item) => item.kind === kind);
          return (
            <div className="execution" key={kind}>
              <span>{categoryNames[kind]}</span>
              <Badge value={e?.status ?? 'not_requested'} />
              <small>
                {e?.finding_count != null
                  ? `${e.finding_count} reported`
                  : readable(e?.error_code ?? 'No report')}
              </small>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function FindingRiskDetail({
  project,
  scan,
  finding,
  onExpired,
}: Common & { scan: Scan; finding: Finding }) {
  const path = `/projects/${project.id}/scans/${scan.id}/risk-assessments`;
  const assessments = useRemote<Assessment[]>(path + '?limit=1', onExpired);
  const latest = assessments.data?.[0];
  const ranked = useRemote<Ranked[]>(
    latest
      ? `${path}/${latest.id}/findings?finding_id=${finding.id}&limit=1`
      : null,
    onExpired,
  );
  const row = ranked.data?.[0];
  return (
    <div>
      <h3>Latest recorded risk rationale</h3>
      <RequestState {...assessments} />
      <RequestState {...ranked} />
      {assessments.data?.length === 0 && (
        <Empty>No assessment recorded for this scan.</Empty>
      )}
      {ranked.data?.length === 0 && (
        <Empty>No matching assessed finding.</Empty>
      )}
      {row && latest && (
        <>
          <p>
            <Badge value={row.level} /> {row.score}/100 ·{' '}
            {row.estimated ? 'Estimated' : 'Recorded'} · {latest.environment} ·{' '}
            {date(latest.created_at)}
          </p>
          <p>{row.rationale.technical_basis}</p>
          <dl className="detail-grid">
            {Object.entries(row.rationale.contributions).map(([k, v]) => (
              <div className="risk-contribution" key={k}>
                <dt>{readable(k)}</dt>
                <dd>{v}</dd>
              </div>
            ))}
          </dl>
        </>
      )}
    </div>
  );
}
function FindingHistory({
  project,
  scan,
  finding,
  onExpired,
}: Common & { scan: Scan; finding: Finding }) {
  const [offset, setOffset] = useState(0);
  const history = useRemote<
    {
      scan_id: string;
      finding_id: string;
      created_at: string;
      commit_sha: string | null;
      severity: string;
      occurrences: number;
    }[]
  >(
    `/projects/${project.id}/scans/${scan.id}/findings/${finding.id}/history?limit=${SIZE}&offset=${offset}`,
    onExpired,
  );
  return (
    <div>
      <h3>Observed finding history</h3>
      <p className="muted">
        Exact fingerprint on this branch. No observation is not proof of
        remediation.
      </p>
      <RequestState {...history} />
      {history.data && (
        <>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Scan / commit</th>
                  <th>Severity</th>
                  <th>Occurrences</th>
                </tr>
              </thead>
              <tbody>
                {history.data.map((r) => (
                  <tr key={r.finding_id}>
                    <td>
                      {date(r.created_at)}
                      <small className="table-sub break-all">
                        {r.scan_id} · {r.commit_sha ?? 'Unknown'}
                      </small>
                    </td>
                    <td>
                      <Badge value={r.severity} />
                    </td>
                    <td>{r.occurrences}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!history.data.length && <Empty>No observations.</Empty>}
          <Pager
            offset={offset}
            size={SIZE}
            count={history.data.length}
            setOffset={setOffset}
          />
        </>
      )}
    </div>
  );
}

export function FindingsView({
  project,
  scan,
  user,
  onExpired,
  selectException,
}: ScanProps & { selectException: (finding: Finding) => void }) {
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [category, setCategory] = useState('');
  const [selected, setSelected] = useState<Finding | null>(null);
  const remote = useRemote<Finding[]>(
    `/projects/${project.id}/scans/${scan.id}/findings?${query({ limit: SIZE, offset, q: search, severity, category })}`,
    onExpired,
  );
  return (
    <>
      <ScanHeader scan={scan} />
      <section className="panel">
        <div className="section-heading">
          <h2>Vulnerabilities & findings</h2>
          <span className="muted">{scan.finding_count} unique in scan</span>
        </div>
        <div className="filter-row">
          <label>
            Search findings
            <input
              value={search}
              maxLength={160}
              onChange={(e) => {
                setSearch(e.target.value);
                setOffset(0);
                setSelected(null);
              }}
              placeholder="Rule, file, package…"
            />
          </label>
          <label>
            Severity
            <select
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value);
                setOffset(0);
                setSelected(null);
              }}
            >
              <option value="">All severities</option>
              {severities.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </label>
          <label>
            Scanner
            <select
              value={category}
              onChange={(e) => {
                setCategory(e.target.value);
                setOffset(0);
                setSelected(null);
              }}
            >
              <option value="">All scanners</option>
              {categories.map((c) => (
                <option key={c} value={c}>
                  {categoryNames[c]}
                </option>
              ))}
            </select>
          </label>
        </div>
        <RequestState {...remote} />
        {remote.data && (
          <>
            {remote.data.length ? (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Rule / location</th>
                      <th>Severity</th>
                      <th>Scanner</th>
                      <th>CVSS</th>
                      <th>Occurrences</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {remote.data.map((f) => (
                      <tr key={f.id}>
                        <td>
                          <strong className="break-all">{f.rule_id}</strong>
                          <small className="table-sub break-all">
                            {f.target}
                            {f.line != null ? `:${f.line}` : ''}
                          </small>
                        </td>
                        <td>
                          <Badge value={f.severity} />
                        </td>
                        <td>{categoryNames[f.category] ?? f.category}</td>
                        <td>{f.cvss ?? '—'}</td>
                        <td>{f.occurrences}</td>
                        <td>
                          <button onClick={() => setSelected(f)}>
                            Details
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty>
                No matching findings. This does not establish that a release is
                secure.
              </Empty>
            )}
            <Pager
              offset={offset}
              size={SIZE}
              count={remote.data.length}
              setOffset={(v) => {
                setOffset(v);
                setSelected(null);
              }}
            />
          </>
        )}
      </section>
      {selected && (
        <section className="panel detail-panel">
          <div className="section-heading">
            <h2 className="break-all">{selected.rule_id}</h2>
            <button onClick={() => setSelected(null)}>Close details</button>
          </div>
          <Badge value={selected.severity} />
          <dl className="detail-grid">
            <dt>Fingerprint</dt>
            <dd className="break-all">
              <code>{selected.fingerprint}</code>
            </dd>
            <dt>Target</dt>
            <dd className="break-all">{selected.target}</dd>
            <dt>Package</dt>
            <dd>{selected.package ?? 'Not applicable'}</dd>
            <dt>Installed version</dt>
            <dd>{selected.installed_version ?? 'Not supplied'}</dd>
            <dt>Fixed version</dt>
            <dd>{selected.fixed_version ?? 'Not supplied'}</dd>
            <dt>CVSS</dt>
            <dd>{selected.cvss ?? 'Not supplied'}</dd>
          </dl>
          <FindingRiskDetail
            project={project}
            scan={scan}
            finding={selected}
            onExpired={onExpired}
          />
          <FindingHistory
            key={selected.id}
            project={project}
            scan={scan}
            finding={selected}
            onExpired={onExpired}
          />
          {user.role === 'admin' &&
            project.status === 'active' &&
            !['critical', 'unknown'].includes(selected.severity) &&
            selected.category !== 'gitleaks:secrets' && (
              <button onClick={() => selectException(selected)}>
                Request threshold exception
              </button>
            )}
        </section>
      )}
    </>
  );
}

export function RiskView({
  project,
  scan,
  user,
  onExpired,
  changed,
}: ScanProps & { changed: () => void }) {
  const [environment, setEnvironment] = useState(
    project.environments[0] ?? 'development',
  );
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<Assessment | null>(null);
  const [rankOffset, setRankOffset] = useState(0);
  const base = `/projects/${project.id}/scans/${scan.id}/risk-assessments`;
  const list = useRemote<Assessment[]>(
    `${base}?limit=${SIZE}&offset=${offset}`,
    onExpired,
  );
  const ranked = useRemote<Ranked[]>(
    selected
      ? `${base}/${selected.id}/findings?limit=${SIZE}&offset=${rankOffset}`
      : null,
    onExpired,
  );
  const action = useAction(onExpired);
  function create(e: FormEvent) {
    e.preventDefault();
    void action.run<Assessment>(
      base,
      { method: 'POST', body: JSON.stringify({ environment }) },
      'Assessment recorded.',
      (data) => {
        setSelected(data);
        setRankOffset(0);
        setOffset(0);
        list.reload();
        changed();
      },
    );
  }
  return (
    <>
      <section className="panel">
        <h2>Contextual risk assessments</h2>
        <p className="muted">
          Versioned risk snapshots for this scan. Current project context is
          used when creating an assessment.
        </p>
        {(user.role === 'admin' || user.role === 'analyst') &&
          project.status === 'active' && (
            <form className="form-grid" onSubmit={create}>
              <label>
                Environment
                <select
                  value={environment}
                  onChange={(e) => setEnvironment(e.target.value)}
                >
                  {project.environments.map((v) => (
                    <option key={v}>{v}</option>
                  ))}
                </select>
              </label>
              <button
                className="primary"
                disabled={action.busy || !project.environments.length}
              >
                Create assessment
              </button>
            </form>
          )}
        <ResultMessage {...action} />
        <RequestState {...list} />
        {list.data && (
          <>
            {list.data.length ? (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Environment</th>
                      <th>Score</th>
                      <th>Risk</th>
                      <th>Evidence</th>
                      <th>Created</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {list.data.map((a) => (
                      <tr key={a.id}>
                        <td>{a.environment}</td>
                        <td>{a.risk_score ?? '—'}</td>
                        <td>
                          <Badge value={a.risk_level} />
                        </td>
                        <td>
                          <Badge value={a.evidence_state} />
                        </td>
                        <td>{date(a.created_at)}</td>
                        <td>
                          <button
                            onClick={() => {
                              setSelected(a);
                              setRankOffset(0);
                            }}
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty>No risk assessments for this scan.</Empty>
            )}
            <Pager
              offset={offset}
              size={SIZE}
              count={list.data.length}
              setOffset={setOffset}
            />
          </>
        )}
      </section>
      {selected && (
        <>
          <div className="dashboard-grid">
            <section className="panel">
              <div className="section-heading">
                <h2>Assessment · {selected.environment}</h2>
                <Badge value={selected.risk_level} />
              </div>
              <div className="big-score">
                {selected.risk_score ?? 'Unknown'}
                {selected.risk_score !== null && <small>/100</small>}
              </div>
              <p>
                {selected.model_version} · {selected.criticality} criticality ·{' '}
                {selected.exposure}
              </p>
              <p>
                {selected.estimated_count} estimated of {selected.finding_count}{' '}
                findings · {selected.evidence_state} evidence
              </p>
              <p className="muted">
                Snapshot from {date(selected.created_at)}; not a release
                decision.
              </p>
            </section>
            <Distribution
              title="Contextual risk distribution"
              counts={selected.risk_counts}
            />
          </div>
          <section className="panel">
            <h2>Prioritized findings</h2>
            <RequestState {...ranked} />
            {ranked.data && (
              <>
                {ranked.data.length ? (
                  <div className="table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>Rule</th>
                          <th>Risk</th>
                          <th>Score</th>
                          <th>Explanation</th>
                        </tr>
                      </thead>
                      <tbody>
                        {ranked.data.map((r) => (
                          <tr key={r.id}>
                            <td className="break-all">
                              {r.finding.rule_id}
                              <small className="table-sub">
                                {r.finding.target}
                              </small>
                            </td>
                            <td>
                              <Badge value={r.level} />
                            </td>
                            <td>{r.score}/100</td>
                            <td>
                              <details>
                                <summary>
                                  {readable(r.rationale.technical_basis)}
                                  {r.estimated ? ' · estimated' : ''}
                                </summary>
                                {Object.entries(r.rationale.contributions).map(
                                  ([key, value]) => (
                                    <div key={key}>
                                      {readable(key)}: {value.toFixed(2)}
                                    </div>
                                  ),
                                )}
                              </details>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <Empty>No ranked findings.</Empty>
                )}
                <Pager
                  offset={rankOffset}
                  size={SIZE}
                  count={ranked.data.length}
                  setOffset={setRankOffset}
                />
              </>
            )}
          </section>
        </>
      )}
    </>
  );
}

export function DecisionsView({ project, scan, onExpired }: ScanProps) {
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<Decision | null>(null);
  const remote = useRemote<Decision[]>(
    `/projects/${project.id}/scans/${scan.id}/gate-decisions?limit=${SIZE}&offset=${offset}`,
    onExpired,
  );
  return (
    <>
      <section className="panel">
        <div className="section-heading">
          <h2>Deployment gate history</h2>
          <button onClick={remote.reload}>Refresh</button>
        </div>
        <p className="muted">
          Historical results only. Request a fresh gate decision through the
          authenticated CLI before deploying.
        </p>
        <RequestState {...remote} />
        {remote.data && (
          <>
            {remote.data.length ? (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Decision</th>
                      <th>Environment</th>
                      <th>Policy version</th>
                      <th>Risk</th>
                      <th>Evaluated</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {remote.data.map((d) => (
                      <tr key={d.id}>
                        <td>
                          <Badge value={d.decision} />
                        </td>
                        <td>{d.environment}</td>
                        <td>v{d.policy_version}</td>
                        <td>{d.risk_score ?? '—'}</td>
                        <td>{date(d.created_at)}</td>
                        <td>
                          <button onClick={() => setSelected(d)}>
                            Inspect
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty>No recorded gate decisions.</Empty>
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
      {selected && (
        <section className="panel detail-panel">
          <div className="section-heading">
            <h2>Decision details</h2>
            <Badge value={selected.decision} />
          </div>
          <p>
            Commit:{' '}
            <code className="break-all">
              {selected.release.commit_sha ?? 'Unknown'}
            </code>{' '}
            · Branch: {selected.release.branch ?? 'Unknown'}
          </p>
          <p>
            Environment: {selected.environment} · policy v
            {selected.policy_version} · Expires {date(selected.expires_at)}
          </p>
          {selected.reasons.length ? (
            <div className="reason-list">
              {selected.reasons.map((r) => (
                <div key={r.code} className="reason">
                  <Badge value={r.action} />
                  <div>
                    <strong>{readable(r.code)}</strong>
                    <p>{r.count} trigger(s)</p>
                    {r.applied_exception_ids.length > 0 && (
                      <details>
                        <summary>Applied exception IDs</summary>
                        {r.applied_exception_ids.map((id) => (
                          <code className="block break-all" key={id}>
                            {id}
                          </code>
                        ))}
                      </details>
                    )}
                    {r.sample_fingerprints.length > 0 && (
                      <details>
                        <summary>Sample fingerprints</summary>
                        {r.sample_fingerprints.map((f) => (
                          <code className="block break-all" key={f}>
                            {f}
                          </code>
                        ))}
                      </details>
                    )}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p>No policy triggers recorded.</p>
          )}
          <details>
            <summary>Release and policy snapshot</summary>
            <pre>
              {JSON.stringify(
                {
                  release: selected.release,
                  policy: selected.policy_snapshot,
                  coverage: selected.coverage,
                  context: selected.context,
                },
                null,
                2,
              )}
            </pre>
          </details>
        </section>
      )}
    </>
  );
}
