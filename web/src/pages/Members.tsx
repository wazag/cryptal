import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import { Loading, ErrorBanner } from '../components/Loading';
import type { RoleAssignmentDto, ProjectDto } from '../types';

export default function Members() {
  const { token, clear } = useToken();

  const [projects, setProjects] = useState<ProjectDto[] | null>(null);
  const [scope, setScope] = useState<string>('instance');
  const [members, setMembers] = useState<RoleAssignmentDto[] | null>(null);
  const [loadingProjects, setLoadingProjects] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Load projects for scope selector
  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const client = new ApiClient(token!);
        const data = await client.listProjects();
        if (!cancelled) setProjects(data);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          clear();
        }
        // non-fatal — scope selector will just show 'instance'
      } finally {
        if (!cancelled) setLoadingProjects(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [token, clear]);

  // Load members whenever scope changes
  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const client = new ApiClient(token!);
        const data = await client.listMembers(scope === 'instance' ? undefined : scope);
        if (!cancelled) setMembers(data);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError) {
          if (err.status === 401) { clear(); return; }
          if (err.status === 403) {
            setError('Insufficient permissions to view members.');
            return;
          }
          setError(err.message);
        } else {
          setError('Failed to load members');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [scope, token, clear]);

  return (
    <div>
      <nav className="breadcrumb" aria-label="breadcrumb">
        <Link to="/">Projects</Link>
        <span aria-hidden="true"> / </span>
        <Link to="/admin">Admin</Link>
        <span aria-hidden="true"> / </span>
        <span>Members</span>
      </nav>

      <h2 className="page-title">Members</h2>

      <div className="admin-scope-row">
        <label htmlFor="scope-select" className="form-label">Scope</label>
        <select
          id="scope-select"
          className="form-input admin-scope-select"
          value={scope}
          onChange={(e) => setScope(e.target.value)}
          disabled={loadingProjects}
        >
          <option value="instance">instance (global)</option>
          {(projects ?? []).map((p) => (
            <option key={p.slug} value={p.slug}>{p.slug}</option>
          ))}
        </select>
      </div>

      {loading && <Loading />}
      {error && <ErrorBanner message={error} />}

      {!loading && !error && members !== null && (
        members.length === 0 ? (
          <p className="status-msg">No members found for this scope.</p>
        ) : (
          <div className="table-wrapper">
            <table className="audit-table">
              <thead>
                <tr>
                  <th scope="col">Identity</th>
                  <th scope="col">Scope</th>
                  <th scope="col">Role</th>
                  <th scope="col">Created</th>
                </tr>
              </thead>
              <tbody>
                {members.map((m) => (
                  <tr key={m.id}>
                    <td className="font-mono">{m.identity_id}</td>
                    <td className="font-mono">{m.project ?? 'instance'}</td>
                    <td className="font-mono">{m.role}</td>
                    <td className="audit-ts">{new Date(m.created_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}
    </div>
  );
}
