import { useState } from 'react';
import type { Project } from './api';
import { date, query, type Scan } from './security';
import { useRemote } from './remote';
import { Badge, Empty, Pager, RequestState } from './SecurityUI';

type Inventory = {
  id: string;
  scan_id: string;
  format: string;
  spec_version: string;
  sha256: string;
  component_count: number;
  matched_count: number;
  created_at: string;
};
type Component = {
  id: string;
  name: string;
  version: string | null;
  purl: string | null;
  licenses: string[];
  matched_findings: number;
};
const size = 15;
export default function InventoryView({
  project,
  scan,
  onExpired,
}: {
  project: Project;
  scan: Scan;
  onExpired: () => void;
}) {
  const path = `/projects/${project.id}/scans/${scan.id}/sboms`;
  const inventory = useRemote<Inventory[]>(path, onExpired);
  const [selected, setSelected] = useState('');
  const [search, setSearch] = useState('');
  const [matched, setMatched] = useState(false);
  const [offset, setOffset] = useState(0);
  const document =
    inventory.data?.find((item) => item.id === selected) ?? inventory.data?.[0];
  const rows = useRemote<Component[]>(
    document
      ? `${path}/${document.id}/components?${query({ q: search, matched: matched ? 'true' : '', limit: size, offset })}`
      : null,
    onExpired,
  );
  return (
    <>
      <section className="panel">
        <div className="section-heading">
          <div>
            <h2>Software inventory</h2>
            <p className="muted">
              {scan.archive_sha256 || scan.image_reference
                ? 'Container release inventory'
                : 'Source inventory'}{' '}
              · selected scan
            </p>
          </div>
          <button onClick={inventory.reload}>Refresh inventories</button>
        </div>
        <RequestState {...inventory} />
        {inventory.data?.length === 0 && (
          <Empty>
            No SBOM submitted for this scan. Generate and submit an inventory
            with Syft.
          </Empty>
        )}
        {document && (
          <>
            <label className="single-field">
              Document format
              <select
                value={document.id}
                onChange={(e) => {
                  setSelected(e.target.value);
                  setOffset(0);
                }}
              >
                {inventory.data?.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.format} · {item.spec_version}
                  </option>
                ))}
              </select>
            </label>
            <div className="policy-metrics">
              <div>
                <span>Components</span>
                <strong>{document.component_count}</strong>
              </div>
              <div>
                <span>Components with matches</span>
                <strong>{document.matched_count}</strong>
              </div>
              <div>
                <span>Specification</span>
                <strong>{document.spec_version}</strong>
              </div>
            </div>
            <p className="break-all">
              <strong>SHA-256:</strong> {document.sha256}
            </p>
            <p className="muted">
              Received {date(document.created_at)}. Matches use exact package
              name and version against this scan's relevant dependency or
              container findings; no match is not proof of safety.
            </p>
          </>
        )}
      </section>
      {document && (
        <section className="panel">
          <h2>Components</h2>
          <div className="filter-row">
            <label>
              Search packages
              <input
                value={search}
                maxLength={160}
                placeholder="Name or package URL"
                onChange={(e) => {
                  setSearch(e.target.value);
                  setOffset(0);
                }}
              />
            </label>
            <label className="check-label">
              <input
                type="checkbox"
                checked={matched}
                onChange={(e) => {
                  setMatched(e.target.checked);
                  setOffset(0);
                }}
              />
              Matched findings only
            </label>
          </div>
          <RequestState {...rows} />
          {rows.data && (
            <>
              {rows.data.length ? (
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Package / PURL</th>
                        <th>Version</th>
                        <th>Licenses</th>
                        <th>Finding matches</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.data.map((item) => (
                        <tr key={item.id}>
                          <td>
                            <strong className="break-all">{item.name}</strong>
                            <small className="table-sub break-all">
                              {item.purl ?? 'No PURL recorded'}
                            </small>
                          </td>
                          <td className="break-all">
                            {item.version ?? 'Unknown'}
                          </td>
                          <td className="break-all">
                            {item.licenses.join(', ') || 'Not declared'}
                          </td>
                          <td>
                            <Badge
                              value={item.matched_findings ? 'warn' : 'unknown'}
                            />{' '}
                            {item.matched_findings}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty>No components match these filters.</Empty>
              )}
              <Pager
                offset={offset}
                size={size}
                count={rows.data.length}
                setOffset={setOffset}
              />
            </>
          )}
        </section>
      )}
    </>
  );
}
