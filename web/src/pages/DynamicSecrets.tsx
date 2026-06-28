import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import EmptyState from '../components/EmptyState';
import { Loading, ErrorBanner } from '../components/Loading';
import FormModal from '../components/FormModal';
import ConfirmDialog from '../components/ConfirmDialog';
import SecretOnceModal from '../components/SecretOnceModal';
import { useToast } from '../toast';
import type { ProjectDto, ProviderConfigView, LeaseView } from '../types';

interface OneTimeSecret {
  title: string;
  label: string;
  value: string;
  extra?: [string, string][];
}

export default function DynamicSecrets() {
  const { token, clear } = useToken();
  const { notify } = useToast();

  const [projects, setProjects] = useState<ProjectDto[] | null>(null);
  const [projectsNote, setProjectsNote] = useState<string | null>(null);
  const [selectedProject, setSelectedProject] = useState<string>('');
  const [providers, setProviders] = useState<ProviderConfigView[] | null>(null);
  const [leases, setLeases] = useState<LeaseView[] | null>(null);
  const [loadingProjects, setLoadingProjects] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // A ticking clock so lease statuses flip active → expired live (the status is
  // derived from `expires_at` vs now; without this the row would stay "active"
  // until the next refetch even after the lease has expired).
  const [now, setNow] = useState(() => Date.now());

  // Modal state
  const [showNewProvider, setShowNewProvider] = useState(false);
  const [deletingProvider, setDeletingProvider] = useState<ProviderConfigView | null>(null);
  const [issuingProvider, setIssuingProvider] = useState<ProviderConfigView | null>(null);
  const [revokingLease, setRevokingLease] = useState<LeaseView | null>(null);
  const [oneTimeSecret, setOneTimeSecret] = useState<OneTimeSecret | null>(null);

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
        if (err instanceof ApiError) {
          // 401 → session lock. 403 (can't list projects) is non-fatal: keep the
          // session and show an inline note instead of logging the user out.
          if (err.status === 401) {
            clear();
          } else if (err.status === 403) {
            setProjectsNote('You do not have permission to list projects.');
          }
        }
      } finally {
        if (!cancelled) setLoadingProjects(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [token, clear]);

  const loadProvisioningData = useCallback(() => {
    if (!selectedProject) {
      setProviders(null);
      setLeases(null);
      return () => { /* nothing to cancel */ };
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

  // Reload leases only (after issue/revoke)
  const loadLeases = useCallback(() => {
    if (!selectedProject) return;
    let cancelled = false;
    async function load() {
      try {
        const client = new ApiClient(token!);
        const leas = await client.listLeases(selectedProject);
        if (!cancelled) setLeases(leas);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 401) clear();
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [selectedProject, token, clear]);

  // Load providers + leases whenever project selection changes
  useEffect(() => {
    return loadProvisioningData();
  }, [loadProvisioningData]);

  // Tick once a second while there are leases, so an "active" lease visibly
  // flips to "expired" the moment it passes its expiry — no refetch needed.
  useEffect(() => {
    if (!leases || leases.length === 0) return;
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, [leases]);

  async function handleNewProvider(values: Record<string, string>): Promise<void> {
    const ttl = parseInt(values.default_ttl_secs, 10);
    if (!Number.isFinite(ttl) || ttl <= 0) {
      throw new Error('Default TTL must be a positive integer (seconds)');
    }
    const client = new ApiClient(token!);
    await client.putProvider(
      selectedProject,
      values.name,
      values.kind,
      ttl,
      values.dsn,
      values.creation_sql.trim() || undefined,
      values.revocation_sql.trim() || undefined,
    );
    notify(`Provider "${values.name}" created`);
    setShowNewProvider(false);
    loadProvisioningData();
  }

  async function handleDeleteProvider(): Promise<void> {
    if (!deletingProvider) return;
    const client = new ApiClient(token!);
    await client.deleteProvider(selectedProject, deletingProvider.name);
    notify(`Provider "${deletingProvider.name}" deleted`);
    setDeletingProvider(null);
    loadProvisioningData();
  }

  async function handleIssueCreds(values: Record<string, string>): Promise<void> {
    if (!issuingProvider) return;
    const rawTtl = values.ttl_secs.trim();
    let ttlSecs: number | null = null;
    if (rawTtl) {
      const v = parseInt(rawTtl, 10);
      if (!Number.isFinite(v) || v <= 0) {
        throw new Error('TTL must be a positive integer (seconds), or leave blank for the provider default');
      }
      ttlSecs = v;
    }
    const client = new ApiClient(token!);
    // issueCreds returns the one-time password; route ONLY to SecretOnceModal state.
    const resp = await client.issueCreds(selectedProject, issuingProvider.name, ttlSecs);
    setIssuingProvider(null);
    // Route the one-time password ONLY into the modal — never into a list/status/log.
    setOneTimeSecret({
      title: 'Dynamic credentials',
      label: 'password',
      value: resp.password,
      extra: [
        ['username', resp.username],
        ['expires', new Date(resp.expires_at).toLocaleString()],
      ],
    });
    loadLeases();
  }

  async function handleRevokeLease(): Promise<void> {
    if (!revokingLease) return;
    const client = new ApiClient(token!);
    await client.revokeLease(selectedProject, revokingLease.id);
    notify('Lease revoked');
    setRevokingLease(null);
    loadLeases();
  }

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

      {projectsNote && <p className="status-msg" role="status">{projectsNote}</p>}

      {!selectedProject && !loadingProjects && !projectsNote && (
        <p className="status-msg">Select a project to view its dynamic secrets.</p>
      )}

      {loading && <Loading />}
      {error && <ErrorBanner message={error} />}

      {!loading && !error && selectedProject && providers !== null && (
        <>
          <div className="section-title-row">
            <h3 className="section-title">Providers</h3>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => setShowNewProvider(true)}
            >
              + New provider
            </button>
          </div>

          {providers.length === 0 ? (
            <EmptyState icon="dynamic" message="No providers configured for this project." />
          ) : (
            <div className="table-wrapper">
              <table className="audit-table">
                <thead>
                  <tr>
                    <th scope="col">Name</th>
                    <th scope="col">Kind</th>
                    <th scope="col">Default TTL</th>
                    <th scope="col">Updated</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {providers.map((p) => (
                    <tr key={p.name}>
                      <td className="font-mono">{p.name}</td>
                      <td className="font-mono">{p.kind}</td>
                      <td className="font-mono">{p.default_ttl_secs}s</td>
                      <td className="audit-ts">{new Date(p.updated_at).toLocaleString()}</td>
                      <td className="table-actions">
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={() => setIssuingProvider(p)}
                        >
                          Issue creds
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          onClick={() => setDeletingProvider(p)}
                        >
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h3 className="section-title">Leases</h3>
          {leases !== null && leases.length === 0 ? (
            <EmptyState message="No active leases for this project." />
          ) : leases !== null && (
            <div className="table-wrapper">
              <table className="audit-table">
                <thead>
                  <tr>
                    <th scope="col">ID</th>
                    <th scope="col">Username</th>
                    <th scope="col">Created</th>
                    <th scope="col">Expires</th>
                    <th scope="col">Status</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {leases.map((l) => (
                    <tr key={l.id}>
                      <td className="font-mono">{l.id}</td>
                      <td className="font-mono">{l.username}</td>
                      <td className="audit-ts">{new Date(l.created_at).toLocaleString()}</td>
                      <td className="audit-ts">{new Date(l.expires_at).toLocaleString()}</td>
                      <td>
                        {l.revoked_at !== null ? (
                          <span className="lease-status lease-status--revoked">
                            revoked {new Date(l.revoked_at).toLocaleString()}
                          </span>
                        ) : l.expires_at < now ? (
                          <span className="lease-status lease-status--expired">expired</span>
                        ) : (
                          <span className="lease-status lease-status--active">active</span>
                        )}
                      </td>
                      <td>
                        {l.revoked_at === null && (
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            onClick={() => setRevokingLease(l)}
                          >
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {showNewProvider && (
        <FormModal
          title="New provider"
          fields={[
            { name: 'name', label: 'Name', required: true },
            { name: 'kind', label: 'Kind', kind: 'select', options: ['postgres'] },
            { name: 'default_ttl_secs', label: 'Default TTL (seconds)', initialValue: '3600', required: true },
            { name: 'dsn', label: 'DSN (admin connection string)', kind: 'password', required: true },
            { name: 'creation_sql', label: 'Creation SQL (optional)' },
            { name: 'revocation_sql', label: 'Revocation SQL (optional)' },
          ]}
          submitLabel="Create"
          onSubmit={handleNewProvider}
          onClose={() => setShowNewProvider(false)}
          onAuthError={clear}
        />
      )}

      {deletingProvider !== null && (
        <ConfirmDialog
          title="Delete provider"
          message={`Permanently delete provider "${deletingProvider.name}"? All associated leases will become invalid.`}
          confirmLabel="Delete"
          danger
          onConfirm={handleDeleteProvider}
          onClose={() => setDeletingProvider(null)}
          onAuthError={clear}
        />
      )}

      {issuingProvider !== null && (
        <FormModal
          title={`Issue credentials — ${issuingProvider.name}`}
          fields={[
            { name: 'ttl_secs', label: `TTL (seconds, blank = provider default of ${issuingProvider.default_ttl_secs}s)` },
          ]}
          submitLabel="Issue"
          onSubmit={handleIssueCreds}
          onClose={() => setIssuingProvider(null)}
          onAuthError={clear}
        />
      )}

      {revokingLease !== null && (
        <ConfirmDialog
          title="Revoke lease"
          message={`Revoke lease ${revokingLease.id} (user: ${revokingLease.username})? This will drop the database user if the provider is reachable.`}
          confirmLabel="Revoke"
          danger
          onConfirm={handleRevokeLease}
          onClose={() => setRevokingLease(null)}
          onAuthError={clear}
        />
      )}

      {/* One-time secret modal: issued password lives ONLY here, cleared on dismiss. */}
      {oneTimeSecret !== null && (
        <SecretOnceModal
          title={oneTimeSecret.title}
          label={oneTimeSecret.label}
          value={oneTimeSecret.value}
          extra={oneTimeSecret.extra}
          onClose={() => setOneTimeSecret(null)}
        />
      )}
    </div>
  );
}
