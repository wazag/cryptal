import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import EmptyState from '../components/EmptyState';
import type { ProjectDto } from '../types';

export default function Projects() {
  const { token, clear } = useToken();
  const [projects, setProjects] = useState<ProjectDto[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const client = new ApiClient(token!);
        const data = await client.listProjects();
        if (!cancelled) setProjects(data);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError) {
          if (err.status === 401) {
            clear();
            return;
          }
          // 403 and other API errors: show inline, keep the session.
          setError(err.message);
        } else {
          setError('Failed to load projects');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [token, clear]);

  if (loading) return <p className="status-msg">Loading projects…</p>;
  if (error) return <p className="status-msg error" role="alert">{error}</p>;
  if (!projects || projects.length === 0)
    return <EmptyState message="No projects yet." />;

  return (
    <div>
      <h2 className="page-title">Projects</h2>
      <ul className="item-list">
        {projects.map((p) => (
          <li key={p.id} className="item-row">
            <Link to={`/p/${encodeURIComponent(p.slug)}`} className="item-link">
              <span className="item-name">{p.name}</span>
              <span className="item-slug">{p.slug}</span>
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}
