import { Fragment, useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import { Loading, ErrorBanner } from '../components/Loading';
import FormModal from '../components/FormModal';
import ConfirmDialog from '../components/ConfirmDialog';
import { useToast } from '../toast';
import type { SecretVersionMetaDto } from '../types';

interface SecretDetailProps {
  project: string;
  env: string;
}

type ModalState =
  | { kind: 'none' }
  | { kind: 'set-value' }
  | { kind: 'delete' }
  | { kind: 'restore'; version: number };

export default function SecretDetail({ project, env }: SecretDetailProps) {
  const { '*': splatPath = '' } = useParams();
  const { token, clear } = useToken();
  const { notify } = useToast();
  const navigate = useNavigate();

  // Parse name and folder path from splat
  const segments = splatPath.split('/').filter(Boolean);
  const name = decodeURIComponent(segments[segments.length - 1] ?? '');
  const pathPrefix = segments.length > 1
    ? '/' + segments.slice(0, -1).map(decodeURIComponent).join('/')
    : '/';

  const [versions, setVersions] = useState<SecretVersionMetaDto[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [refetchKey, setRefetchKey] = useState(0);

  const [revealedValue, setRevealedValue] = useState<string | null>(null);
  const [expanded, setExpanded] = useState(false);
  const [revealing, setRevealing] = useState(false);
  const [revealError, setRevealError] = useState<string | null>(null);

  const [modal, setModal] = useState<ModalState>({ kind: 'none' });

  const closeModal = useCallback(() => setModal({ kind: 'none' }), []);

  const basePath = `/p/${encodeURIComponent(project)}/e/${encodeURIComponent(env)}`;
  const folderSegments = segments.slice(0, -1);
  // Current folder path for back link
  const backPath = folderSegments.length > 0
    ? `${basePath}/${folderSegments.join('/')}/`
    : `${basePath}/`;

  // Clear revealed value when params change
  useEffect(() => {
    setRevealedValue(null);
    setRevealError(null);
    setExpanded(false);
  }, [project, env, pathPrefix, name]);

  // Clear revealed value on unmount
  useEffect(() => {
    return () => {
      setRevealedValue(null);
    };
  }, []);

  // Load version history on mount and after each mutation
  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setLoadError(null);
      try {
        const client = new ApiClient(token!);
        const data = await client.listVersions(project, env, pathPrefix, name);
        if (!cancelled) setVersions(data);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError) {
          if (err.status === 401) { clear(); return; }
          setLoadError(err.message);
        } else {
          setLoadError('Failed to load secret metadata');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [project, env, pathPrefix, name, token, clear, refetchKey]);

  // Refetch versions and invalidate any revealed value (a mutation makes it stale).
  function refetch() {
    setRevealedValue(null);
    setRevealError(null);
    setRefetchKey((k) => k + 1);
  }

  async function handleReveal() {
    setRevealing(true);
    setRevealError(null);
    try {
      const client = new ApiClient(token!);
      const secret = await client.getSecret(project, env, pathPrefix, name, expanded || undefined);
      setRevealedValue(secret.value);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 401) { clear(); return; }
        setRevealError(err.message);
      } else {
        setRevealError('Failed to reveal secret');
      }
    } finally {
      setRevealing(false);
    }
  }

  function handleHide() {
    setRevealedValue(null);
    setRevealError(null);
  }

  async function handleExpandToggle() {
    const newExpanded = !expanded;
    setExpanded(newExpanded);
    // If value is currently revealed, re-fetch with new expand setting
    if (revealedValue !== null) {
      setRevealing(true);
      setRevealError(null);
      try {
        const client = new ApiClient(token!);
        const secret = await client.getSecret(project, env, pathPrefix, name, newExpanded || undefined);
        setRevealedValue(secret.value);
      } catch (err) {
        if (err instanceof ApiError) {
          if (err.status === 401) { clear(); return; }
          setRevealError(err.message);
        } else {
          setRevealError('Failed to reveal secret');
        }
      } finally {
        setRevealing(false);
      }
    }
  }

  async function handleSetValue(values: Record<string, string>) {
    const client = new ApiClient(token!);
    await client.putSecret(project, env, pathPrefix, name, values.value ?? '');
    notify(`Secret "${name}" updated`);
    refetch();
  }

  async function handleDelete() {
    const client = new ApiClient(token!);
    await client.deleteSecret(project, env, pathPrefix, name);
    notify(`Secret "${name}" deleted`);
    setRevealedValue(null);
    // Navigate back to the browser at this secret's folder.
    navigate(backPath);
  }

  async function handleRestore(version: number) {
    const client = new ApiClient(token!);
    await client.restoreVersion(project, env, pathPrefix, name, version);
    notify(`Restored version ${version}`);
    refetch();
  }

  const currentVersion = versions && versions.length > 0
    ? Math.max(...versions.map(v => v.version))
    : null;

  return (
    <div>
      <nav className="breadcrumb" aria-label="breadcrumb">
        <Link to="/">Projects</Link>
        <span aria-hidden="true"> / </span>
        <Link to={`/p/${encodeURIComponent(project)}`}>{project}</Link>
        <span aria-hidden="true"> / </span>
        <Link to={`${basePath}/`}>{env}</Link>
        {folderSegments.map((seg, i) => {
          const to = `${basePath}/${folderSegments.slice(0, i + 1).join('/')}/`;
          return (
            <Fragment key={seg}>
              <span aria-hidden="true"> / </span>
              <Link to={to}>{decodeURIComponent(seg)}</Link>
            </Fragment>
          );
        })}
        <span aria-hidden="true"> / </span>
        <span>{name}</span>
      </nav>

      <h2 className="page-title">
        {name}
        {currentVersion !== null && (
          <span className="secret-version-badge">v{currentVersion}</span>
        )}
      </h2>

      <div className="secret-actions">
        <button
          className="btn btn-primary"
          onClick={() => setModal({ kind: 'set-value' })}
        >
          Set value
        </button>
        <button
          className="btn btn-danger"
          onClick={() => setModal({ kind: 'delete' })}
        >
          Delete
        </button>
      </div>

      {loading && <Loading />}
      {loadError && <ErrorBanner message={loadError} />}

      {!loading && !loadError && (
        <>
          <section className="reveal-section" aria-label="Secret value">
            <div className="reveal-controls">
              {revealedValue === null ? (
                <button
                  className="btn btn-primary"
                  onClick={() => void handleReveal()}
                  disabled={revealing}
                  aria-label="Reveal secret value"
                >
                  {revealing ? 'Revealing…' : 'Reveal'}
                </button>
              ) : (
                <button
                  className="btn btn-secondary"
                  onClick={handleHide}
                  aria-label="Hide secret value"
                >
                  Hide
                </button>
              )}
              <label className="expand-toggle">
                <input
                  type="checkbox"
                  checked={expanded}
                  onChange={() => void handleExpandToggle()}
                  disabled={revealing}
                  aria-label="Resolve references in value"
                />
                <span>Resolve references</span>
              </label>
            </div>
            {revealError && <ErrorBanner message={revealError} />}
            {revealedValue !== null && (
              <pre className="secret-value-block" aria-label="Secret value">
                <code>{revealedValue}</code>
              </pre>
            )}
            <p className="reveal-note">
              Copy is intentionally not provided. Reveal on demand; close when done.
            </p>
          </section>

          {versions && versions.length > 0 && (
            <section aria-label="Version history">
              <h3 className="section-title">Version history</h3>
              <table className="version-table">
                <thead>
                  <tr>
                    <th scope="col">Version</th>
                    <th scope="col">Created</th>
                    <th scope="col">Comment</th>
                    <th scope="col"><span className="sr-only">Actions</span></th>
                  </tr>
                </thead>
                <tbody>
                  {[...versions].sort((a, b) => b.version - a.version).map((v) => (
                    <tr key={v.id}>
                      <td className="version-num">v{v.version}</td>
                      <td className="version-date">{new Date(v.created_at).toLocaleString()}</td>
                      <td className="version-comment">{v.comment ?? <span className="text-muted">—</span>}</td>
                      <td>
                        {v.version !== currentVersion && (
                          <button
                            className="btn-row-action"
                            onClick={() => setModal({ kind: 'restore', version: Number(v.version) })}
                            aria-label={`Restore to version ${v.version}`}
                          >
                            Restore
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}
        </>
      )}

      <div className="detail-actions">
        <Link to={backPath} className="btn btn-secondary">
          ← Back to browser
        </Link>
      </div>

      {modal.kind === 'set-value' && (
        <FormModal
          title="Set value"
          fields={[{ name: 'value', label: 'New value', secret: true, required: true }]}
          submitLabel="Save"
          onSubmit={handleSetValue}
          onClose={closeModal}
          onAuthError={clear}
        />
      )}

      {modal.kind === 'delete' && (
        <ConfirmDialog
          title="Delete secret"
          message={`Delete secret "${name}"? This cannot be undone.`}
          confirmLabel="Delete"
          danger
          onConfirm={handleDelete}
          onClose={closeModal}
          onAuthError={clear}
        />
      )}

      {modal.kind === 'restore' && (
        <ConfirmDialog
          title={`Restore to version ${modal.version}`}
          message={`Restore "${name}" to version ${modal.version}? The current value will become version ${(currentVersion ?? 0) + 1}.`}
          confirmLabel={`Restore to v${modal.version}`}
          danger
          onConfirm={() => handleRestore(modal.version)}
          onClose={closeModal}
          onAuthError={clear}
        />
      )}
    </div>
  );
}
