import { Fragment, useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import EmptyState from '../components/EmptyState';
import FormModal from '../components/FormModal';
import ConfirmDialog from '../components/ConfirmDialog';
import Icon from '../components/Icon';
import { useToast } from '../toast';
import type { FolderDto, SecretListItem } from '../types';

interface BrowserProps {
  project: string;
  env: string;
}

type ModalState =
  | { kind: 'none' }
  | { kind: 'new-secret' }
  | { kind: 'new-folder' }
  | { kind: 'delete-secret'; secret: SecretListItem };

export default function Browser({ project, env }: BrowserProps) {
  const { '*': splatPath = '' } = useParams();
  const navigate = useNavigate();
  const { token, clear } = useToken();
  const { notify } = useToast();

  // Build the current folder path from the URL splat
  const currentPath = splatPath ? `/${splatPath.replace(/\/$/, '')}` : '/';

  const [folders, setFolders] = useState<FolderDto[] | null>(null);
  const [secrets, setSecrets] = useState<SecretListItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [refetchKey, setRefetchKey] = useState(0);

  const [modal, setModal] = useState<ModalState>({ kind: 'none' });

  const closeModal = useCallback(() => setModal({ kind: 'none' }), []);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const client = new ApiClient(token!);
        const [folderData, secretData] = await Promise.all([
          client.listFolders(project, env, currentPath),
          client.listSecrets(project, env, currentPath),
        ]);
        if (!cancelled) {
          setFolders(folderData);
          setSecrets(secretData);
        }
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError) {
          if (err.status === 401) { clear(); return; }
          setError(err.message);
        } else {
          setError('Failed to load contents');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [project, env, currentPath, token, clear, refetchKey]);

  function refetch() {
    setRefetchKey((k) => k + 1);
  }

  // Build breadcrumb segments
  const basePath = `/p/${encodeURIComponent(project)}/e/${encodeURIComponent(env)}`;
  const pathSegments = currentPath.split('/').filter(Boolean);

  function handleFolderClick(folder: FolderDto) {
    const folderName = folder.name;
    const newSplat = pathSegments.length > 0
      ? [...pathSegments, folderName].join('/')
      : folderName;
    navigate(`${basePath}/${newSplat}/`);
  }

  function handleSecretClick(secret: SecretListItem) {
    const secretPath = pathSegments.length > 0
      ? pathSegments.join('/')
      : '';
    const secretRoute = secretPath
      ? `${basePath}/s/${secretPath}/${encodeURIComponent(secret.name)}`
      : `${basePath}/s/${encodeURIComponent(secret.name)}`;
    navigate(secretRoute);
  }

  async function handleNewSecret(values: Record<string, string>) {
    const client = new ApiClient(token!);
    await client.putSecret(project, env, currentPath, values.name ?? '', values.value ?? '');
    notify(`Secret "${values.name ?? ''}" created`);
    refetch();
  }

  async function handleNewFolder(values: Record<string, string>) {
    const client = new ApiClient(token!);
    await client.createFolder(project, env, currentPath, values.name ?? '');
    notify(`Folder "${values.name ?? ''}" created`);
    refetch();
  }

  async function handleDeleteSecret(secret: SecretListItem) {
    const client = new ApiClient(token!);
    await client.deleteSecret(project, env, currentPath, secret.name);
    notify(`Secret "${secret.name}" deleted`);
    refetch();
  }

  if (loading) return <p className="status-msg">Loading…</p>;
  if (error) return <p className="status-msg error" role="alert">{error}</p>;

  return (
    <div>
      <nav className="breadcrumb" aria-label="breadcrumb">
        <Link to="/">Projects</Link>
        <span aria-hidden="true"> / </span>
        <Link to={`/p/${encodeURIComponent(project)}`}>{project}</Link>
        <span aria-hidden="true"> / </span>
        <Link to={`${basePath}/`}>{env}</Link>
        {pathSegments.map((seg, i) => {
          const to = `${basePath}/${pathSegments.slice(0, i + 1).join('/')}/`;
          return (
            <Fragment key={seg}>
              <span aria-hidden="true"> / </span>
              <Link to={to}>{seg}</Link>
            </Fragment>
          );
        })}
      </nav>

      <h2 className="page-title">
        {project} / {env}
        {currentPath !== '/' ? ` / ${currentPath}` : ''}
      </h2>

      <div className="browser-toolbar">
        <button
          className="btn btn-secondary"
          onClick={() => setModal({ kind: 'new-secret' })}
        >
          + New secret
        </button>
        <button
          className="btn btn-secondary"
          onClick={() => setModal({ kind: 'new-folder' })}
        >
          + New folder
        </button>
      </div>

      {folders && folders.length === 0 && secrets && secrets.length === 0 && (
        <EmptyState icon="folder" message="This folder is empty." />
      )}

      {folders && folders.length > 0 && (
        <section aria-label="Folders">
          <h3 className="section-title">Folders</h3>
          <ul className="item-list">
            {folders.map((f) => (
              <li key={f.id} className="item-row">
                <button
                  className="item-link item-button"
                  onClick={() => handleFolderClick(f)}
                  aria-label={`Open folder ${f.name}`}
                >
                  <Icon name="folder" className="item-icon" />
                  <span className="item-name">{f.name}</span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}

      {secrets && secrets.length > 0 && (
        <section aria-label="Secrets">
          <h3 className="section-title">Secrets</h3>
          <ul className="item-list">
            {secrets.map((s) => (
              <li key={s.id} className="item-row">
                <button
                  className="item-link item-button"
                  onClick={() => handleSecretClick(s)}
                  aria-label={`Open secret ${s.name}`}
                >
                  <Icon name="secret" className="item-icon" />
                  <span className="item-name">{s.name}</span>
                  <span className="item-meta">v{s.current_version}</span>
                </button>
                <div className="item-row-actions">
                  <button
                    className="btn-row-action"
                    onClick={() => setModal({ kind: 'delete-secret', secret: s })}
                    aria-label={`Delete secret ${s.name}`}
                  >
                    Delete
                  </button>
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}

      {modal.kind === 'new-secret' && (
        <FormModal
          title="New secret"
          fields={[
            { name: 'name', label: 'Name', required: true },
            { name: 'value', label: 'Value', secret: true, required: true },
          ]}
          submitLabel="Create"
          onSubmit={handleNewSecret}
          onClose={closeModal}
          onAuthError={clear}
        />
      )}

      {modal.kind === 'new-folder' && (
        <FormModal
          title="New folder"
          fields={[{ name: 'name', label: 'Folder name', required: true }]}
          submitLabel="Create"
          onSubmit={handleNewFolder}
          onClose={closeModal}
          onAuthError={clear}
        />
      )}

      {modal.kind === 'delete-secret' && (
        <ConfirmDialog
          title="Delete secret"
          message={`Delete secret "${modal.secret.name}"? This cannot be undone.`}
          confirmLabel="Delete"
          danger
          onConfirm={() => handleDeleteSecret(modal.secret)}
          onClose={closeModal}
          onAuthError={clear}
        />
      )}
    </div>
  );
}
