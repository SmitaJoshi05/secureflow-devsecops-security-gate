import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { ArrowLeft, Folder, LogOut, ShieldCheck } from 'lucide-react';
import { api, ApiError, type Project, type User } from './api';
import { UsersView, AuditView } from './AdminViews';
import Infrastructure from './Infrastructure';
import ProjectWorkspace from './ProjectWorkspace';

function Login({ onLogin }: { onLogin: (user: User) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const values = new FormData(form);
    setBusy(true);
    setError('');
    try {
      const user = await api<User>('/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email: String(values.get('email')),
          password: String(values.get('password')),
        }),
      });
      onLogin(user);
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 429
          ? 'Too many attempts. Try again later.'
          : 'Sign-in failed. Check your credentials or connection.',
      );
    } finally {
      form.reset();
      setBusy(false);
    }
  }
  return (
    <section className="panel login-panel">
      <h1>Sign in</h1>
      <p>Access your authorized projects.</p>
      <form className="form-stack" onSubmit={(e) => void submit(e)}>
        <label>
          Email
          <input
            type="email"
            name="email"
            required
            autoComplete="username"
            maxLength={254}
          />
        </label>
        <label>
          Password
          <input
            type="password"
            name="password"
            required
            autoComplete="current-password"
            maxLength={128}
          />
        </label>
        {error && (
          <p role="alert" className="error">
            {error}
          </p>
        )}
        <button type="submit" disabled={busy} className="primary">
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
      </form>
    </section>
  );
}

function Projects({
  user,
  onExpired,
  onSelect,
}: {
  user: User;
  onExpired: () => void;
  onSelect: (project: Project) => void;
}) {
  const [projects, setProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const [error, setError] = useState('');
  const load = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError('');
      try {
        const data = await api<Project[]>(
          `/projects?limit=50&offset=${offset}&q=${encodeURIComponent(search)}`,
          { signal },
        );
        if (!signal?.aborted) setProjects(data);
      } catch (err) {
        if (signal?.aborted) return;
        if (err instanceof ApiError && err.status === 401) onExpired();
        else setError('Could not load projects. Try refreshing.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [offset, onExpired, search],
  );
  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);
  async function create(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const data = new FormData(form);
    setBusy(true);
    setError('');
    try {
      await api<Project>('/projects', {
        method: 'POST',
        body: JSON.stringify({
          name: data.get('name'),
          repository_url: data.get('repository_url') || null,
          criticality: data.get('criticality'),
          exposure: data.get('exposure'),
        }),
      });
      form.reset();
      if (offset !== 0) setOffset(0);
      else await load();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onExpired();
      else
        setError(
          'Could not create project. Verify the project name and HTTPS repository URL.',
        );
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div className="section-heading">
        <div>
          <p className="breadcrumb">Security workspace</p>
          <h1>Projects</h1>
          <p>
            Choose a project to inspect scan evidence, risk and release
            decisions.
          </p>
        </div>
        <button onClick={() => void load()} disabled={loading}>
          Refresh
        </button>
      </div>
      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}
      {user.role === 'admin' && (
        <section className="panel">
          <h2>Register project</h2>
          <form className="form-grid" onSubmit={(e) => void create(e)}>
            <label>
              Project name
              <input name="name" required maxLength={160} />
            </label>
            <label>
              Repository URL (optional)
              <input
                name="repository_url"
                type="url"
                placeholder="https://github.com/owner/repository"
              />
            </label>
            <label>
              Criticality
              <select name="criticality" defaultValue="medium">
                <option>low</option>
                <option>medium</option>
                <option>high</option>
                <option>critical</option>
              </select>
            </label>
            <label>
              Exposure
              <select name="exposure" defaultValue="internal">
                <option>internal</option>
                <option>internet-facing</option>
                <option>other</option>
              </select>
            </label>
            <button className="primary" disabled={busy}>
              {busy ? 'Registering…' : 'Register project'}
            </button>
          </form>
        </section>
      )}
      <section aria-live="polite" className="projects-list">
        <label className="single-field">
          Search projects
          <input
            value={search}
            maxLength={160}
            onChange={(e) => {
              setSearch(e.target.value);
              setOffset(0);
            }}
            placeholder="Search by project name"
          />
        </label>
        {loading ? (
          <p>Loading projects…</p>
        ) : projects.length === 0 ? (
          <p>No projects on this page.</p>
        ) : (
          <div className="status-grid">
            {projects.map((project) => (
              <article className="panel" key={project.id}>
                <Folder size={20} aria-hidden="true" />
                <h3>{project.name}</h3>
                <p>{project.description ?? 'No description'}</p>
                {project.repository_url && (
                  <p className="break-all">{project.repository_url}</p>
                )}
                <p>
                  {project.criticality} criticality · {project.exposure} ·{' '}
                  {project.status}
                </p>
                <p>{project.environments.join(', ')}</p>
                <button className="primary" onClick={() => onSelect(project)}>
                  Open workspace
                </button>
              </article>
            ))}
          </div>
        )}
        <div className="section-heading">
          <button
            disabled={offset === 0 || loading}
            onClick={() => setOffset(offset - 50)}
          >
            Previous
          </button>
          <button
            disabled={projects.length < 50 || loading}
            onClick={() => setOffset(offset + 50)}
          >
            Next
          </button>
        </div>
      </section>
    </>
  );
}

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [initial, setInitial] = useState(true);
  const [selected, setSelected] = useState<Project | null>(null);
  const [globalView, setGlobalView] = useState<'projects' | 'admin' | 'audit'>(
    'projects',
  );
  const [showStatus, setShowStatus] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const expired = useCallback(() => {
    setUser(null);
    setSelected(null);
    setGlobalView('projects');
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    void api<User>('/auth/me', { signal: controller.signal })
      .then((data) => {
        if (!controller.signal.aborted) setUser(data);
      })
      .catch(() => {
        if (!controller.signal.aborted) setUser(null);
      })
      .finally(() => {
        if (!controller.signal.aborted) setInitial(false);
      });
    return () => controller.abort();
  }, []);
  async function logout() {
    setBusy(true);
    setError('');
    try {
      await api<void>('/auth/logout', { method: 'POST' });
      setUser(null);
      setSelected(null);
      setGlobalView('projects');
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) expired();
      else setError('Sign-out could not be confirmed. Try again.');
    } finally {
      setBusy(false);
    }
  }
  if (showStatus)
    return (
      <>
        <button className="back-button" onClick={() => setShowStatus(false)}>
          <ArrowLeft size={16} /> Back
        </button>
        <Infrastructure />
      </>
    );
  return (
    <div className="min-h-screen">
      <header className="topbar">
        <div className="brand">
          <ShieldCheck size={26} aria-hidden="true" /> SecureFlow
        </div>
        <div className="header-actions">
          <button onClick={() => setShowStatus(true)}>System status</button>
          {user?.role === 'admin' && (
            <>
              <button
                onClick={() => {
                  setSelected(null);
                  setGlobalView('projects');
                }}
              >
                Projects
              </button>
              <button
                onClick={() => {
                  setSelected(null);
                  setGlobalView('admin');
                }}
              >
                Administration
              </button>
              <button
                onClick={() => {
                  setSelected(null);
                  setGlobalView('audit');
                }}
              >
                Audit log
              </button>
            </>
          )}
          {user && (
            <button onClick={() => void logout()} disabled={busy}>
              <LogOut size={16} aria-hidden="true" /> Sign out
            </button>
          )}
        </div>
      </header>
      <main className={selected && user ? 'dashboard-workspace' : 'workspace'}>
        {error && (
          <p role="alert" className="error">
            {error}
          </p>
        )}
        {initial ? (
          <p>Checking session…</p>
        ) : user ? (
          <>
            <p className="eyebrow">
              {user.display_name} · {user.role}
            </p>
            {selected ? (
              <ProjectWorkspace
                key={selected.id}
                project={selected}
                user={user}
                onExpired={expired}
                onBack={() => setSelected(null)}
              />
            ) : user.role === 'admin' && globalView === 'admin' ? (
              <UsersView onExpired={expired} />
            ) : user.role === 'admin' && globalView === 'audit' ? (
              <AuditView onExpired={expired} />
            ) : (
              <Projects
                user={user}
                onExpired={expired}
                onSelect={setSelected}
              />
            )}
          </>
        ) : (
          <Login onLogin={setUser} />
        )}
      </main>
    </div>
  );
}
