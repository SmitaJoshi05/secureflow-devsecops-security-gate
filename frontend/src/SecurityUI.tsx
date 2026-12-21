import type { ReactNode } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { readable, severities } from './security';

export function Badge({ value }: { value: string }) {
  return (
    <span className={`security-badge tone-${value.toLowerCase()}`}>
      {readable(value)}
    </span>
  );
}
export function RequestState({
  loading,
  error,
  reload,
}: {
  loading: boolean;
  error?: string;
  reload: () => void;
}) {
  if (loading)
    return (
      <div className="empty" role="status">
        Loading security data…
      </div>
    );
  if (error)
    return (
      <div className="empty request-error" role="alert">
        <ShieldAlert size={24} />
        <p>{error}</p>
        <button onClick={reload}>
          <RefreshCw size={14} /> Retry
        </button>
      </div>
    );
  return null;
}
export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}
export function Pager({
  offset,
  size,
  count,
  setOffset,
}: {
  offset: number;
  size: number;
  count: number;
  setOffset: (offset: number) => void;
}) {
  return (
    <div className="pager">
      <span>
        {count
          ? `Showing ${offset + 1}–${offset + count}`
          : 'No rows on this page'}
      </span>
      <div>
        <button
          disabled={offset === 0}
          onClick={() => setOffset(Math.max(0, offset - size))}
        >
          <ChevronLeft size={15} /> Previous
        </button>
        <button
          disabled={count < size}
          onClick={() => setOffset(offset + size)}
        >
          Next <ChevronRight size={15} />
        </button>
      </div>
    </div>
  );
}
export function Distribution({
  counts,
  title = 'Finding severity',
}: {
  counts: Record<string, number>;
  title?: string;
}) {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  return (
    <section className="panel chart-panel">
      <div className="section-heading">
        <h2>{title}</h2>
        <span className="muted">{total} unique findings</span>
      </div>
      <div className="bar-list">
        {severities.map((severity) => (
          <div className="bar-row" key={severity}>
            <span className="chart-label">
              <span className={`dot fill-${severity}`} />
              {severity}
            </span>
            <div className="bar-track">
              <div
                className={`bar-fill fill-${severity}`}
                style={{
                  width: `${total ? ((counts[severity] ?? 0) / total) * 100 : 0}%`,
                }}
              />
            </div>
            <strong>{counts[severity] ?? 0}</strong>
          </div>
        ))}
      </div>
    </section>
  );
}
export function ResultMessage({
  message,
  error,
}: {
  message: string;
  error: string;
}) {
  return (
    <>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {message && (
        <p className="success-message" role="status">
          {message}
        </p>
      )}
    </>
  );
}
