import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import { Loading, ErrorBanner } from '../components/Loading';
import type { ProjectDto, ProviderConfigView, LeaseView } from '../types';

export default function DynamicSecrets() {
  const { token, clear } = useToken();

  const [projects, setProjects] = useState<ProjectDto[] | null>(null);
  const [selectedProject, setSelectedProject] = useState<string>('');
  const [providers, setProviders] = useState<ProviderConfigView[] | null>(null);
  const [leases, setLeases] = useState<LeaseView[] | null>(null);
  const [loadingProjects, setLoadingProjects] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Load projects for selector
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
      } finally {
        if (!cancelled) setLoadingProjects(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [token, clear]);

  // Load providers + leases whenever project selection changes
  useEffect(() => {
    if (!selectedProject) {
      setProviders(null);
      setLeases(null);
      return;
    }

    let cancelled = false;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const client = new ApiClient(token!);
        const [prov, leas] = await Promise.all([
          client.listProviders(selectedProject),
          client.listLeases(selectedProject),
        ]);
        if (!cancelled) {
          setProviders(prov);
          setLeases(leas);
        }
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError) {
          if (err.status === 401) { clear(); return; }
          if (err.status === 403) {
            setError('Insufficient permissions to view dynamic secrets.');
            return;
          }
          setError(err.message);
        } else {
          setError('Failed to load dynamic secrets');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [selectedProject, token, clear]);

  return (
    <div>
      <nav className="breadcrumb" aria-label="breadcrumb">
        <Link to="/">Projects</Link>
        <span aria-hidden="true"> / </span>
        <Link to="/admin">Admin</Link>
        <span aria-hidden="true"> / </span>
        <span>Dynamic Secrets</span>
      </nav>

      <h2 className="page-title">Dynamic Secrets</h2>

      <div className="admin-scope-row">
        <label htmlFor="project-select" className="form-label">Project</label>
        <select
          id="project-select"
          className="form-input admin-scope-select"
          value={selectedProject}
          onChange={(e) => setSelectedProject(e.target.value)}
          disabled={loadingProjects}
        >
          <option value="">— select a project —</option>
          {(projects ?? []).map((p) => (
            <option key={p.slug} value={p.slug}>{p.slug}</option>
          ))}
        </select>
      </div>

      {!selectedProject && !loadingProjects && (
        <p className="status-msg">Select a project to view its dynamic secrets.</p>
      )}

      {loading && <Loading />}
      {error && <ErrorBanner message={error} />}

      {!loading && !error && selectedProject && providers !== null && (
        <>
          <h3 className="section-title">Providers</h3>
          {providers.length === 0 ? (
            <p className="status-msg">No providers configured for this project.</p>
          ) : (
            <div className="table-wrapper">
              <table className="audit-table">
                <thead>
                  <tr>
                    <th scope="col">Name</th>
                    <th scope="col">Kind</th>
                    <th scope="col">Default TTL</th>
                    <th scope="col">Updated</th>
                  </tr>
                </thead>
                <tbody>
                  {providers.map((p) => (
                    <tr key={p.name}>
                      <td className="font-mono">{p.name}</td>
                      <td className="font-mono">{p.kind}</td>
                      <td className="font-mono">{p.default_ttl_secs}s</td>
                      <td className="audit-ts">{new Date(p.updated_at).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h3 className="section-title">Leases</h3>
          {leases !== null && leases.length === 0 ? (
            <p className="status-msg">No leases found for this project.</p>
          ) : leases !== null && (
            <div className="table-wrapper">
              <table className="audit-table">
                <thead>
                  <tr>
                    <th scope="col">ID</th>
                    <th scope="col">Username</th>
                    <th scope="col">Created</th>
                    <th scope="col">Expires</th>
                    <th scope="col">Revoked</th>
                  </tr>
                </thead>
                <tbody>
                  {leases.map((l) => (
                    <tr key={l.id}>
                      <td className="font-mono">{l.id}</td>
                      <td className="font-mono">{l.username}</td>
                      <td className="audit-ts">{new Date(l.created_at).toLocaleString()}</td>
                      <td className="audit-ts">{new Date(l.expires_at).toLocaleString()}</td>
                      <td className={`font-mono${l.revoked_at !== null ? ' text-muted' : ''}`}>
                        {l.revoked_at !== null ? new Date(l.revoked_at).toLocaleString() : 'active'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}
