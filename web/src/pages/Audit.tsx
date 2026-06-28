import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import EmptyState from '../components/EmptyState';
import { Loading, ErrorBanner } from '../components/Loading';
import type { AuditEventDto } from '../types';

const LIMIT = 50;

export default function Audit() {
  const { project } = useParams<{ project?: string }>();
  const { token, clear } = useToken();

  const [events, setEvents] = useState<AuditEventDto[] | null>(null);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const client = new ApiClient(token!);
        const data = await client.listAudit({
          limit: LIMIT,
          offset,
          ...(project ? { project } : {}),
        });
        if (!cancelled) setEvents(data);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError) {
          if (err.status === 401 || err.status === 403) { clear(); return; }
          setError(err.message);
        } else {
          setError('Failed to load audit log');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [project, offset, token, clear]);

  const hasPrev = offset > 0;
  const hasNext = events !== null && events.length === LIMIT;

  return (
    <div>
      <nav className="breadcrumb" aria-label="breadcrumb">
        <Link to="/">Projects</Link>
        {project && (
          <>
            <span aria-hidden="true"> / </span>
            <Link to={`/p/${encodeURIComponent(project)}`}>{project}</Link>
          </>
        )}
        <span aria-hidden="true"> / </span>
        <span>Audit log</span>
      </nav>

      <h2 className="page-title">Audit log{project ? ` — ${project}` : ''}</h2>

      {loading && <Loading />}
      {error && <ErrorBanner message={error} />}

      {!loading && !error && events !== null && (
        <>
          {events.length === 0 && offset === 0 ? (
            <EmptyState message="No audit events recorded yet." />
          ) : (
            <div className="table-wrapper">
              <table className="audit-table">
                <thead>
                  <tr>
                    <th scope="col">Time</th>
                    <th scope="col">Actor</th>
                    <th scope="col">Action</th>
                    <th scope="col">Path</th>
                    <th scope="col">Project</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((ev) => (
                    <tr key={ev.id}>
                      <td className="audit-ts">{new Date(ev.ts).toLocaleString()}</td>
                      <td className="audit-actor font-mono">{ev.actor_id ?? <span className="text-muted">—</span>}</td>
                      <td className="audit-action font-mono">{ev.action}</td>
                      <td className="audit-path font-mono">{ev.resource_path ?? <span className="text-muted">—</span>}</td>
                      <td className="audit-project font-mono">{ev.project_id ?? <span className="text-muted">—</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="pagination" role="navigation" aria-label="Audit pagination">
            <button
              className="btn btn-secondary"
              onClick={() => setOffset(Math.max(0, offset - LIMIT))}
              disabled={!hasPrev}
              aria-label="Previous page"
            >
              ← Prev
            </button>
            <span className="pagination-info">
              {offset + 1}–{offset + (events?.length ?? 0)}
            </span>
            <button
              className="btn btn-secondary"
              onClick={() => setOffset(offset + LIMIT)}
              disabled={!hasNext}
              aria-label="Next page"
            >
              Next →
            </button>
          </div>
        </>
      )}
    </div>
  );
}
