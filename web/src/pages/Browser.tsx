import { Fragment, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import type { FolderDto, SecretListItem } from '../types';

interface BrowserProps {
  project: string;
  env: string;
}

export default function Browser({ project, env }: BrowserProps) {
  const { '*': splatPath = '' } = useParams();
  const navigate = useNavigate();
  const { token, clear } = useToken();

  // Build the current folder path from the URL splat
  const currentPath = splatPath ? `/${splatPath.replace(/\/$/, '')}` : '/';

  const [folders, setFolders] = useState<FolderDto[] | null>(null);
  const [secrets, setSecrets] = useState<SecretListItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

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
          if (err.status === 401 || err.status === 403) { clear(); return; }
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
  }, [project, env, currentPath, token, clear]);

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

      {folders && folders.length === 0 && secrets && secrets.length === 0 && (
        <p className="status-msg">This folder is empty.</p>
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
                  <span className="item-icon" aria-hidden="true">&#128193;</span>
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
                  <span className="item-icon" aria-hidden="true">&#128274;</span>
                  <span className="item-name">{s.name}</span>
                  <span className="item-meta">v{s.current_version}</span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
