import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import EmptyState from '../components/EmptyState';
import { useToast } from '../toast';
import { Loading, ErrorBanner } from '../components/Loading';
import FormModal from '../components/FormModal';
import ConfirmDialog from '../components/ConfirmDialog';
import type { IdentityDto } from '../types';

export default function Identities() {
  const { token, clear } = useToken();
  const { notify } = useToast();

  const [identities, setIdentities] = useState<IdentityDto[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Modal state
  const [showCreate, setShowCreate] = useState(false);
  const [deleting, setDeleting] = useState<IdentityDto | null>(null);

  const loadIdentities = useCallback(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const client = new ApiClient(token!);
        const data = await client.listIdentities();
        if (!cancelled) setIdentities(data);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError) {
          if (err.status === 401) { clear(); return; }
          if (err.status === 403) {
            setError('Insufficient permissions to view identities.');
            return;
          }
          setError(err.message);
        } else {
          setError('Failed to load identities');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [token, clear]);

  useEffect(() => {
    return loadIdentities();
  }, [loadIdentities]);

  async function handleCreate(values: Record<string, string>): Promise<void> {
    const client = new ApiClient(token!);
    await client.createIdentity(values.name, values.kind || 'user');
    notify(`Identity "${values.name}" created`);
    setShowCreate(false);
    loadIdentities();
  }

  async function handleDelete(): Promise<void> {
    if (!deleting) return;
    const client = new ApiClient(token!);
    await client.deleteIdentity(deleting.id);
    notify(`Identity "${deleting.name}" deleted`);
    setDeleting(null);
    loadIdentities();
  }

  return (
    <div>
      <nav className="breadcrumb" aria-label="breadcrumb">
        <Link to="/">Projects</Link>
        <span aria-hidden="true"> / </span>
        <Link to="/admin">Admin</Link>
        <span aria-hidden="true"> / </span>
        <span>Identities</span>
      </nav>

      <div className="page-title-row">
        <h2 className="page-title">Identities</h2>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => setShowCreate(true)}
          disabled={loading}
        >
          + New identity
        </button>
      </div>

      {loading && <Loading />}
      {error && <ErrorBanner message={error} />}

      {!loading && !error && identities !== null && (
        identities.length === 0 ? (
          <EmptyState message="No identities yet." />
        ) : (
          <div className="table-wrapper">
            <table className="audit-table">
              <thead>
                <tr>
                  <th scope="col">ID</th>
                  <th scope="col">Name</th>
                  <th scope="col">Kind</th>
                  <th scope="col">Created</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {identities.map((id) => (
                  <tr key={id.id}>
                    <td className="font-mono">
                      <Link to={`/admin/identities/${encodeURIComponent(id.id)}/tokens`}>
                        {id.id}
                      </Link>
                    </td>
                    <td className="font-mono">{id.name}</td>
                    <td className="font-mono">{id.kind}</td>
                    <td className="audit-ts">{new Date(id.created_at).toLocaleString()}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => setDeleting(id)}
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}

      {showCreate && (
        <FormModal
          title="New identity"
          fields={[
            { name: 'name', label: 'Name', required: true },
            { name: 'kind', label: 'Kind', initialValue: 'user' },
          ]}
          submitLabel="Create"
          onSubmit={handleCreate}
          onClose={() => setShowCreate(false)}
          onAuthError={clear}
        />
      )}

      {deleting !== null && (
        <ConfirmDialog
          title="Delete identity"
          message={`Permanently delete identity "${deleting.name}" (${deleting.id})?`}
          confirmLabel="Delete"
          danger
          onConfirm={handleDelete}
          onClose={() => setDeleting(null)}
          onAuthError={clear}
        />
      )}
    </div>
  );
}
