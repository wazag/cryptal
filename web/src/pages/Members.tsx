import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import EmptyState from '../components/EmptyState';
import { useToast } from '../toast';
import { Loading, ErrorBanner } from '../components/Loading';
import FormModal from '../components/FormModal';
import ConfirmDialog from '../components/ConfirmDialog';
import type { RoleAssignmentDto, ProjectDto } from '../types';

const ROLES = ['viewer', 'member', 'admin', 'owner'];

export default function Members() {
  const { token, clear } = useToken();
  const { notify } = useToast();

  const [projects, setProjects] = useState<ProjectDto[] | null>(null);
  const [projectsNote, setProjectsNote] = useState<string | null>(null);
  const [scope, setScope] = useState<string>('instance');
  const [members, setMembers] = useState<RoleAssignmentDto[] | null>(null);
  const [loadingProjects, setLoadingProjects] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Modal state
  const [showAssign, setShowAssign] = useState(false);
  const [removing, setRemoving] = useState<RoleAssignmentDto | null>(null);
  const [mutating, setMutating] = useState(false);
  const [mutateError, setMutateError] = useState<string | null>(null);

  // Derived: the project slug used for mutations (undefined = instance scope)
  const scopeProject = scope === 'instance' ? undefined : scope;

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
        if (err instanceof ApiError) {
          // 401 → session lock. 403 (can't list projects) is non-fatal: keep the
          // session and just show an inline note; the instance scope still works.
          if (err.status === 401) {
            clear();
          } else if (err.status === 403) {
            setProjectsNote('You do not have permission to list projects; only the instance scope is available.');
          }
        }
        // other errors are non-fatal — scope selector will just show 'instance'
      } finally {
        if (!cancelled) setLoadingProjects(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [token, clear]);

  const loadMembers = useCallback(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const client = new ApiClient(token!);
        const data = await client.listMembers(scopeProject);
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
  }, [scope, token, clear]); // eslint-disable-line react-hooks/exhaustive-deps

  // Load members whenever scope changes
  useEffect(() => {
    return loadMembers();
  }, [loadMembers]);

  async function handleAssign(values: Record<string, string>): Promise<void> {
    const client = new ApiClient(token!);
    await client.assignMember(scopeProject, values.identity_id, values.role);
    notify(`Assigned ${values.role} to ${values.identity_id}`);
    setShowAssign(false);
    loadMembers();
  }

  async function handleRemove(): Promise<void> {
    if (!removing) return;
    const client = new ApiClient(token!);
    await client.removeMember(removing.project ?? undefined, removing.identity_id, removing.role);
    notify('Member removed');
    setRemoving(null);
    loadMembers();
  }

  return (
    <div>
      <nav className="breadcrumb" aria-label="breadcrumb">
        <Link to="/">Projects</Link>
        <span aria-hidden="true"> / </span>
        <Link to="/admin">Admin</Link>
        <span aria-hidden="true"> / </span>
        <span>Members</span>
      </nav>

      <div className="page-title-row">
        <h2 className="page-title">Members</h2>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => { setMutateError(null); setShowAssign(true); }}
          disabled={loading}
        >
          + Assign
        </button>
      </div>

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

      {projectsNote && <p className="status-msg" role="status">{projectsNote}</p>}
      {mutateError && <p className="modal-error" role="alert">{mutateError}</p>}
      {loading && <Loading />}
      {error && <ErrorBanner message={error} />}

      {!loading && !error && members !== null && (
        members.length === 0 ? (
          <EmptyState message="No members assigned to this scope yet." />
        ) : (
          <div className="table-wrapper">
            <table className="audit-table">
              <thead>
                <tr>
                  <th scope="col">Identity</th>
                  <th scope="col">Scope</th>
                  <th scope="col">Role</th>
                  <th scope="col">Created</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {members.map((m) => (
                  <tr key={m.id}>
                    <td className="font-mono">{m.identity_id}</td>
                    <td className="font-mono">{m.project ?? 'instance'}</td>
                    <td className="font-mono">{m.role}</td>
                    <td className="audit-ts">{new Date(m.created_at).toLocaleString()}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => { setMutateError(null); setRemoving(m); }}
                        disabled={mutating}
                      >
                        Remove
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}

      {showAssign && (
        <FormModal
          title="Assign member"
          fields={[
            { name: 'identity_id', label: 'Identity ID', required: true },
            { name: 'role', label: 'Role', kind: 'select', options: ROLES, initialValue: 'member' },
          ]}
          submitLabel="Assign"
          onSubmit={handleAssign}
          onClose={() => setShowAssign(false)}
          onAuthError={clear}
        />
      )}

      {removing !== null && (
        <ConfirmDialog
          title="Remove member"
          message={`Remove ${removing.role} role from identity ${removing.identity_id} in scope ${removing.project ?? 'instance'}?`}
          confirmLabel="Remove"
          danger
          onConfirm={async () => {
            setMutating(true);
            try {
              await handleRemove();
            } finally {
              setMutating(false);
            }
          }}
          onClose={() => setRemoving(null)}
          onAuthError={clear}
        />
      )}
    </div>
  );
}
