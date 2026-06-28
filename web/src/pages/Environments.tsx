import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import EmptyState from '../components/EmptyState';
import type { EnvironmentDto } from '../types';

export default function Environments() {
  const { project = '' } = useParams<{ project: string }>();
  const { token, clear } = useToken();
  const [envs, setEnvs] = useState<EnvironmentDto[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const client = new ApiClient(token!);
        const data = await client.listEnvironments(project);
        if (!cancelled) setEnvs(data);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError) {
          if (err.status === 401) { clear(); return; }
          setError(err.message);
        } else {
          setError('Failed to load environments');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [project, token, clear]);

  if (loading) return <p className="status-msg">Loading environments…</p>;
  if (error) return <p className="status-msg error" role="alert">{error}</p>;
  if (!envs || envs.length === 0)
    return <EmptyState message="No environments in this project yet." />;

  return (
    <div>
      <nav className="breadcrumb" aria-label="breadcrumb">
        <Link to="/">Projects</Link>
        <span aria-hidden="true"> / </span>
        <span>{project}</span>
      </nav>
      <h2 className="page-title">Environments</h2>
      <ul className="item-list">
        {envs.map((e) => (
          <li key={e.id} className="item-row">
            <Link
              to={`/p/${encodeURIComponent(project)}/e/${encodeURIComponent(e.slug)}/`}
              className="item-link"
            >
              <span className="item-name">{e.name}</span>
              <span className="item-slug">{e.slug}</span>
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}
