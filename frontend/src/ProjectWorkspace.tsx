import { useState } from 'react';
import {
  ArrowLeft,
  LayoutDashboard,
  ScanLine,
  ListChecks,
  Gauge,
  ShieldCheck,
  Scale,
  FileClock,
  Package,
  Settings,
  RefreshCw,
} from 'lucide-react';
import type { Project, User } from './api';
import { useRemote } from './remote';
import { Badge, Empty, RequestState } from './SecurityUI';
import {
  OverviewView,
  ScanTrends,
  ScanList,
  FindingsView,
  RiskView,
  DecisionsView,
} from './EvidenceViews';
import { AuditView, ProjectAdministration } from './AdminViews';
import InventoryView from './InventoryView';
import { PoliciesView, ExceptionsView, SettingsView } from './ManagementViews';
import { type Overview, type Scan, type Finding, date } from './security';

const nav = [
  ['overview', 'Overview', LayoutDashboard],
  ['scans', 'Scan history', ScanLine],
  ['findings', 'Findings', ListChecks],
  ['inventory', 'Software inventory', Package],
  ['risk', 'Risk assessments', Gauge],
  ['decisions', 'Gate decisions', ShieldCheck],
  ['policies', 'Security policies', Scale],
  ['exceptions', 'Exceptions', FileClock],
  ['audit', 'Audit log', FileClock],
  ['settings', 'Project settings', Settings],
] as const;
type View = (typeof nav)[number][0];

export default function ProjectWorkspace({
  project: initialProject,
  user,
  onExpired,
  onBack,
}: {
  project: Project;
  user: User;
  onExpired: () => void;
  onBack: () => void;
}) {
  const [project, setProject] = useState(initialProject);
  const [view, setView] = useState<View>('overview');
  const [chosenScan, setChosenScan] = useState<Scan | null>(null);
  const [exceptionFinding, setExceptionFinding] = useState<Finding | null>(
    null,
  );
  const overview = useRemote<Overview>(
    `/projects/${project.id}/overview`,
    onExpired,
  );
  const scan = chosenScan ?? overview.data?.latest_scan ?? null;
  const scanProps = scan ? { project, user, scan, onExpired } : null;
  function navigate(next: View) {
    if (
      scan &&
      ['findings', 'risk', 'decisions', 'exceptions', 'inventory'].includes(
        next,
      )
    )
      setChosenScan(scan);
    setView(next);
  }
  function selectScan(next: Scan) {
    setChosenScan(next);
    setExceptionFinding(null);
    setView('findings');
  }
  return (
    <div className="security-shell">
      <aside className="sidebar">
        <button className="back-link" onClick={onBack}>
          <ArrowLeft size={16} /> All projects
        </button>
        <div className="sidebar-project">
          <div className="project-mark">
            {project.name.slice(0, 2).toUpperCase()}
          </div>
          <div>
            <strong>{project.name}</strong>
            <small>
              {project.status} · {project.criticality}
            </small>
          </div>
        </div>
        <nav aria-label="Project navigation">
          {nav
            .filter(
              ([id]) =>
                id !== 'audit' || ['admin', 'auditor'].includes(user.role),
            )
            .map(([id, label, Icon]) => (
              <button
                key={id}
                onClick={() => navigate(id)}
                aria-current={view === id ? 'page' : undefined}
                className={view === id ? 'nav-active' : ''}
              >
                <Icon size={17} />
                {label}
              </button>
            ))}
        </nav>
        <div className="sidebar-footer">
          <ShieldCheck size={16} />
          <span>Project-scoped workspace</span>
        </div>
      </aside>
      <div className="security-content">
        <div className="project-heading">
          <div>
            <p className="breadcrumb">Projects / {project.name}</p>
            <h1>{nav.find(([id]) => id === view)?.[1]}</h1>
            <p>
              {project.name} · {project.exposure} exposure
            </p>
          </div>
          <div className="action-row">
            <Badge value={project.criticality} />
            <button onClick={overview.reload}>
              <RefreshCw size={15} /> Refresh overview
            </button>
          </div>
        </div>
        {['findings', 'risk', 'decisions', 'exceptions', 'inventory'].includes(
          view,
        ) && (
          <div className="selected-scan">
            <div>
              <span className="muted">Selected scan</span>
              <strong>
                {scan
                  ? `${scan.branch ?? 'Unlabelled'} · ${scan.id.slice(0, 8)} · ${date(scan.created_at)}`
                  : 'No evidence selected'}
              </strong>
            </div>
            <button onClick={() => setView('scans')}>Select scan</button>
            {chosenScan && (
              <button
                onClick={() => {
                  setChosenScan(null);
                  setExceptionFinding(null);
                }}
              >
                Use latest
              </button>
            )}
          </div>
        )}
        {view === 'overview' && (
          <>
            <RequestState {...overview} />
            {overview.data && (
              <OverviewView
                data={overview.data}
                openScan={selectScan}
                go={(next) => {
                  setChosenScan(overview.data?.latest_scan ?? null);
                  setExceptionFinding(null);
                  setView(next);
                }}
              />
            )}
            {overview.data?.total_scans ? (
              <ScanTrends
                project={project}
                onExpired={onExpired}
                openScan={selectScan}
              />
            ) : null}
          </>
        )}
        {view === 'scans' && (
          <ScanList
            project={project}
            onExpired={onExpired}
            openScan={selectScan}
          />
        )}
        {view === 'policies' && (
          <PoliciesView
            key={project.environments.join(',')}
            scan={scan}
            project={project}
            user={user}
            onExpired={onExpired}
          />
        )}
        {view === 'audit' && ['admin', 'auditor'].includes(user.role) && (
          <AuditView projectId={project.id} onExpired={onExpired} />
        )}
        {view === 'settings' && user.role === 'admin' && (
          <ProjectAdministration project={project} onExpired={onExpired} />
        )}
        {view === 'settings' && (
          <SettingsView
            project={project}
            user={user}
            onExpired={onExpired}
            onProject={(p) => {
              setProject(p);
              overview.reload();
            }}
          />
        )}
        {['findings', 'risk', 'decisions', 'exceptions', 'inventory'].includes(
          view,
        ) &&
          !scanProps && (
            <section className="panel">
              <RequestState {...overview} />
              {!overview.loading && !overview.error && (
                <Empty>
                  No scan recorded. Submit evidence or select an existing scan.
                </Empty>
              )}
            </section>
          )}
        {view === 'findings' && scanProps && (
          <FindingsView
            key={scanProps.scan.id}
            {...scanProps}
            selectException={(f) => {
              setExceptionFinding(f);
              setView('exceptions');
            }}
          />
        )}
        {view === 'inventory' && scanProps && (
          <InventoryView key={scanProps.scan.id} {...scanProps} />
        )}
        {view === 'risk' && scanProps && (
          <RiskView
            key={scanProps.scan.id}
            {...scanProps}
            changed={() => {
              setChosenScan(scanProps.scan);
              overview.reload();
            }}
          />
        )}
        {view === 'decisions' && scanProps && (
          <DecisionsView key={scanProps.scan.id} {...scanProps} />
        )}
        {view === 'exceptions' && scanProps && (
          <ExceptionsView
            key={scanProps.scan.id}
            {...scanProps}
            finding={exceptionFinding}
            chooseFinding={() => setView('findings')}
          />
        )}
      </div>
    </div>
  );
}
