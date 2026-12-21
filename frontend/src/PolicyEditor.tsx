import { useState, type FormEvent } from 'react';
import type { Policy, Decision, Scan } from './security';
import { date, readable } from './security';
import { useAction } from './remote';
import { Badge, ResultMessage } from './SecurityUI';
import { parsePolicyYaml, policyYaml } from './policyYaml';

type Preview = Pick<
  Decision,
  'decision' | 'risk_score' | 'reasons' | 'coverage' | 'policy_version'
> & { scan_id: string };
export default function PolicyEditor({
  policy,
  scan,
  path,
  onExpired,
  changed,
}: {
  policy: Policy;
  scan: Scan | null;
  path: string;
  onExpired: () => void;
  changed: () => void;
}) {
  const [source, setSource] = useState(policyYaml(policy.rules));
  const [error, setError] = useState('');
  const [preview, setPreview] = useState<Preview | null>(null);
  const action = useAction(onExpired);
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setPreview(null);
    setError('');
    try {
      const rules = parsePolicyYaml(source);
      const body = { ...rules, expected_version: policy.version };
      const submitter = (e.nativeEvent as SubmitEvent)
        .submitter as HTMLButtonElement | null;
      if (submitter?.value === 'preview') {
        if (!scan?.commit_sha || !scan.branch)
          throw new Error('Choose a scan with a recorded commit and branch.');
        void action.run<Preview>(
          path + '/preview',
          {
            method: 'POST',
            body: JSON.stringify({ ...body, scan_id: scan.id }),
          },
          'Dry-run completed. No decision was saved.',
          setPreview,
        );
      } else {
        void action.run<Policy>(
          path,
          { method: 'POST', body: JSON.stringify(body) },
          'New policy version created.',
          changed,
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid policy.');
    }
  }
  return (
    <form className="form-stack" onSubmit={submit}>
      <label>
        Policy YAML (flat scalar schema)
        <textarea
          value={source}
          disabled={action.busy}
          onChange={(e) => {
            setSource(e.target.value);
            setPreview(null);
            setError('');
          }}
          rows={7}
          maxLength={2000}
          required
        />
      </label>
      <p className="muted">
        Edit the five supported keys. Thresholds: 0–99 / 1–100; maximum age:
        1–168 hours. The proposed version has no active exceptions.
      </p>
      <p>
        Preview evidence:{' '}
        {scan
          ? `${scan.branch ?? 'Unknown branch'} · ${scan.id.slice(0, 8)} · ${date(scan.created_at)}`
          : 'No scan selected'}
        . Select another scan from Scan history.
      </p>
      <div className="action-row">
        <button
          type="button"
          disabled={action.busy}
          onClick={() => {
            setSource(policyYaml(policy.rules));
            setPreview(null);
            setError('');
          }}
        >
          Reset to active policy
        </button>
        <button
          value="preview"
          disabled={action.busy || !scan?.commit_sha || !scan.branch}
        >
          Dry-run policy
        </button>
        <button className="primary" value="activate" disabled={action.busy}>
          Create policy version
        </button>
      </div>
      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}
      <ResultMessage {...action} />
      {preview && (
        <div className="inline-notice">
          <div>
            <h3>
              Proposed v{preview.policy_version}:{' '}
              <Badge value={preview.decision} />
            </h3>
            <p>
              Risk: {preview.risk_score ?? 'Unknown'} · Simulation only; not
              release approval.
            </p>
            <ul>
              {preview.reasons.map((r) => (
                <li key={r.code}>
                  {r.action}: {readable(r.code)} ({r.count})
                </li>
              ))}
            </ul>
            <p>
              {Object.entries(preview.coverage)
                .map(([k, v]) => k + ': ' + v)
                .join(' · ')}
            </p>
          </div>
        </div>
      )}
    </form>
  );
}
