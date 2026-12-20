import { useCallback, useEffect, useRef, useState } from 'react';
import { Activity, Database, RefreshCw, ShieldCheck } from 'lucide-react';
import { getCheck, type Check } from './status';

function Status({ value }: { value: Check }) {
  const text = {
    checking: 'Checking…',
    healthy: 'Available',
    unavailable: 'Unavailable',
  }[value];
  return <span className={`status ${value}`}>{text}</span>;
}

export default function App() {
  const [api, setApi] = useState<Check>('checking');
  const [database, setDatabase] = useState<Check>('checking');
  const controller = useRef<AbortController | null>(null);
  const refresh = useCallback(async () => {
    controller.current?.abort();
    const request = new AbortController();
    controller.current = request;
    const timeout = window.setTimeout(() => request.abort(), 8000);
    setApi('checking');
    setDatabase('checking');
    try {
      const [live, ready] = await Promise.all([
        getCheck('health', request.signal),
        getCheck('ready', request.signal),
      ]);
      if (controller.current === request) {
        setApi(live);
        setDatabase(ready);
      }
    } finally {
      window.clearTimeout(timeout);
    }
  }, []);
  useEffect(() => {
    void refresh();
    return () => {
      controller.current?.abort();
      controller.current = null;
    };
  }, [refresh]);

  return (
    <div className="min-h-screen">
      <header className="topbar">
        <div className="brand">
          <ShieldCheck size={26} aria-hidden="true" /> SecureFlow
        </div>
        <span className="version">v0.1.0 · Foundation</span>
      </header>
      <main className="workspace">
        <section className="intro">
          <p className="eyebrow">System overview</p>
          <h1>Application status</h1>
          <p>
            Verify the API and database schema before configuring your security
            pipeline.
          </p>
        </section>
        <div className="section-heading">
          <h2>Infrastructure</h2>
          <button
            type="button"
            onClick={() => void refresh()}
            disabled={api === 'checking' || database === 'checking'}
          >
            <RefreshCw size={16} aria-hidden="true" /> Refresh status
          </button>
        </div>
        <div className="status-grid" aria-live="polite">
          <article className="panel">
            <Activity size={24} aria-hidden="true" />
            <h3>Backend API</h3>
            <p>Process liveness and API connectivity.</p>
            <Status value={api} />
          </article>
          <article className="panel">
            <Database size={24} aria-hidden="true" />
            <h3>Database readiness</h3>
            <p>Database connection and required schema revision.</p>
            <Status value={database} />
          </article>
        </div>
        <section className="notice">
          <h2>Security gate not configured</h2>
          <p>
            Authentication, projects, scanner integrations and deployment
            decisions will be enabled in subsequent development phases. No
            deployment can be authorized by this foundation.
          </p>
          <a href="/api/docs">View API documentation</a>
        </section>
      </main>
    </div>
  );
}
