import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import { Loading, ErrorBanner } from '../components/Loading';
import type { AccessTokenMetaDto } from '../types';

function fmtDate(ms: number | null): string {
  if (ms === null) return '—';
  return new Date(ms).toLocaleString();
}

export default function Tokens() {
  const { id = '' } = useParams<{ id: string }>();
  const { token, clear } = useToken();

  const [tokens, setTokens] = useState<AccessTokenMetaDto[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const client = new ApiClient(token!);
        const data = await client.listTokens(id);
        if (!cancelled) setTokens(data);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError) {
          if (err.status === 401) { clear(); return; }
          if (err.status === 403) {
            setError('Insufficient permissions to view tokens.');
            return;
          }
          setError(err.message);
        } else {
          setError('Failed to load tokens');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [id, token, clear]);

  return (
    <div>
      <nav className="breadcrumb" aria-label="breadcrumb">
        <Link to="/">Projects</Link>
        <span aria-hidden="true"> / </span>
        <Link to="/admin">Admin</Link>
        <span aria-hidden="true"> / </span>
        <Link to="/admin/identities">Identities</Link>
        <span aria-hidden="true"> / </span>
        <span className="font-mono">{id}</span>
        <span aria-hidden="true"> / </span>
        <span>Tokens</span>
      </nav>

      <h2 className="page-title">
        Tokens — <span className="font-mono secret-version-badge">{id}</span>
      </h2>

      {loading && <Loading />}
      {error && <ErrorBanner message={error} />}

      {!loading && !error && tokens !== null && (
        tokens.length === 0 ? (
          <p className="status-msg">No tokens found for this identity.</p>
        ) : (
          <div className="table-wrapper">
            <table className="audit-table">
              <thead>
                <tr>
                  <th scope="col">ID</th>
                  <th scope="col">Scope</th>
                  <th scope="col">Expires</th>
                  <th scope="col">Created</th>
                  <th scope="col">Last Used</th>
                </tr>
              </thead>
              <tbody>
                {tokens.map((t) => (
                  <tr key={t.id}>
                    <td className="font-mono">{t.id}</td>
                    <td className="font-mono">{t.scope.join(', ')}</td>
                    <td className="audit-ts">{t.expires_at !== null ? new Date(t.expires_at).toLocaleString() : 'never'}</td>
                    <td className="audit-ts">{new Date(t.created_at).toLocaleString()}</td>
                    <td className="audit-ts">{fmtDate(t.last_used_at)}</td>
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
