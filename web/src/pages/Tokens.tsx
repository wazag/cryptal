import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import EmptyState from '../components/EmptyState';
import { useToast } from '../toast';
import { Loading, ErrorBanner } from '../components/Loading';
import FormModal from '../components/FormModal';
import ConfirmDialog from '../components/ConfirmDialog';
import SecretOnceModal from '../components/SecretOnceModal';
import type { AccessTokenMetaDto } from '../types';

function fmtDate(ms: number | null): string {
  if (ms === null) return '—';
  return new Date(ms).toLocaleString();
}

interface OneTimeSecret {
  title: string;
  label: string;
  value: string;
  extra?: [string, string][];
}

export default function Tokens() {
  const { id = '' } = useParams<{ id: string }>();
  const { token, clear } = useToken();
  const { notify } = useToast();

  const [tokens, setTokens] = useState<AccessTokenMetaDto[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Modal state
  const [showMint, setShowMint] = useState(false);
  const [revoking, setRevoking] = useState<AccessTokenMetaDto | null>(null);
  const [oneTimeSecret, setOneTimeSecret] = useState<OneTimeSecret | null>(null);

  const loadTokens = useCallback(() => {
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

  useEffect(() => {
    return loadTokens();
  }, [loadTokens]);

  async function handleMint(values: Record<string, string>): Promise<void> {
    const rawScope = values.scope.trim();
    if (!rawScope) {
      throw new Error('Scope is required (comma-separated list of scope strings)');
    }
    const scope = rawScope.split(',').map((s) => s.trim()).filter(Boolean);
    if (scope.length === 0) {
      throw new Error('Scope must contain at least one non-empty value');
    }

    const rawDays = values.expires_days.trim();
    let expiresAt: number | null = null;
    if (rawDays) {
      const days = Number(rawDays);
      if (!Number.isFinite(days) || days <= 0) {
        throw new Error('Expiry must be a positive number of days, or leave blank for no expiry');
      }
      expiresAt = Date.now() + days * 86_400_000;
    }

    const client = new ApiClient(token!);
    // mintToken returns the one-time secret; route ONLY to SecretOnceModal state.
    const resp = await client.mintToken(id, scope, expiresAt);

    setShowMint(false);
    // Route the one-time token ONLY into the modal — never into a list/status/log.
    setOneTimeSecret({
      title: 'Access token minted',
      label: 'token',
      value: resp.token,
      extra: [
        ['id', resp.meta.id],
        ['scope', resp.meta.scope.join(', ')],
        ['expires', resp.meta.expires_at !== null ? new Date(resp.meta.expires_at).toLocaleString() : 'never'],
      ],
    });
    // Refresh the metadata list (no token values in list DTOs).
    loadTokens();
  }

  async function handleRevoke(): Promise<void> {
    if (!revoking) return;
    const client = new ApiClient(token!);
    await client.revokeToken(revoking.id);
    notify('Token revoked');
    setRevoking(null);
    loadTokens();
  }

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

      <div className="page-title-row">
        <h2 className="page-title">
          Tokens — <span className="font-mono secret-version-badge">{id}</span>
        </h2>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => setShowMint(true)}
          disabled={loading}
        >
          + Mint token
        </button>
      </div>

      {loading && <Loading />}
      {error && <ErrorBanner message={error} />}

      {!loading && !error && tokens !== null && (
        tokens.length === 0 ? (
          <EmptyState message="No tokens for this identity yet." />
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
                  <th scope="col">Actions</th>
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
                    <td>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => setRevoking(t)}
                      >
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}

      {showMint && (
        <FormModal
          title="Mint access token"
          fields={[
            { name: 'scope', label: 'Scope (comma-separated)' },
            { name: 'expires_days', label: 'Expires in (days, blank = never)' },
          ]}
          submitLabel="Mint"
          onSubmit={handleMint}
          onClose={() => setShowMint(false)}
          onAuthError={clear}
        />
      )}

      {revoking !== null && (
        <ConfirmDialog
          title="Revoke token"
          message={`Revoke token ${revoking.id}? This cannot be undone.`}
          confirmLabel="Revoke"
          danger
          onConfirm={handleRevoke}
          onClose={() => setRevoking(null)}
          onAuthError={clear}
        />
      )}

      {/* One-time secret modal: token value lives ONLY here, cleared on dismiss. */}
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
