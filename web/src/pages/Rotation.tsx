import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import { Loading, ErrorBanner } from '../components/Loading';
import ConfirmDialog from '../components/ConfirmDialog';
import SecretOnceModal from '../components/SecretOnceModal';
import type { RotationStatusResponse, KeyRotationStatus } from '../types';

interface RowProps {
  kind: string;
  status: KeyRotationStatus;
}

function RotationRow({ kind, status }: RowProps) {
  return (
    <tr>
      <td className="font-mono">{kind}</td>
      <td className="audit-ts">{new Date(status.last_rotated_at).toLocaleString()}</td>
      <td className="font-mono">{status.age_days}d</td>
      <td className="font-mono">{status.policy_days !== null ? `${status.policy_days}d` : '—'}</td>
      <td className={`font-mono${status.due ? ' admin-due-yes' : ''}`}>
        {status.due ? 'YES' : 'no'}
      </td>
      <td className="font-mono">{status.rotation_count}</td>
    </tr>
  );
}

interface OneTimeSecret {
  title: string;
  label: string;
  value: string;
  extra?: [string, string][];
}

export default function Rotation() {
  const { token, clear } = useToken();

  const [status, setStatus] = useState<RotationStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Modal state
  const [confirmKms, setConfirmKms] = useState(false);
  const [confirmRoot, setConfirmRoot] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [oneTimeSecret, setOneTimeSecret] = useState<OneTimeSecret | null>(null);

  const loadStatus = useCallback(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const client = new ApiClient(token!);
        const data = await client.getRotationStatus();
        if (!cancelled) setStatus(data);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError) {
          if (err.status === 401) { clear(); return; }
          if (err.status === 403) {
            setError('Insufficient permissions to view rotation status.');
            return;
          }
          setError(err.message);
        } else {
          setError('Failed to load rotation status');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void load();
    return () => { cancelled = true; };
  }, [token, clear]);

  useEffect(() => {
    return loadStatus();
  }, [loadStatus]);

  async function handleRotateKms(): Promise<void> {
    const client = new ApiClient(token!);
    const resp = await client.rotateKms();
    setConfirmKms(false);
    setStatusMsg(`KMS key rotated — re-wrapped ${resp.rotated_projects} project DEK(s)`);
    loadStatus();
  }

  async function handleRotateRoot(): Promise<void> {
    const client = new ApiClient(token!);
    // rotateRoot returns the one-time new_root_key when !persisted; route ONLY to SecretOnceModal.
    const resp = await client.rotateRoot();
    setConfirmRoot(false);
    if (resp.persisted) {
      setStatusMsg('Root key rotated and persisted');
    } else {
      const key = resp.new_root_key;
      if (key === null) {
        // Defensive: a non-persisted response with no key (version skew/bug). Never render "null".
        setStatusMsg('Root key rotated, but the server did not return the new key — check the daemon configuration/logs.');
      } else {
        // new_root_key is one-time; route ONLY into the modal — never into a status/log/list.
        setOneTimeSecret({
          title: 'New root key — SAVE NOW',
          label: 'root key',
          value: key,
          extra: [
            ['persisted', 'false'],
            ['action', 'set CRYPTAL_ROOT_KEY and restart the daemon'],
          ],
        });
      }
    }
    loadStatus();
  }

  return (
    <div>
      <nav className="breadcrumb" aria-label="breadcrumb">
        <Link to="/">Projects</Link>
        <span aria-hidden="true"> / </span>
        <Link to="/admin">Admin</Link>
        <span aria-hidden="true"> / </span>
        <span>Key Rotation Status</span>
      </nav>

      <h2 className="page-title">Key Rotation Status</h2>

      {statusMsg && (
        <p className="status-msg status-msg--success" role="status">{statusMsg}</p>
      )}

      {loading && <Loading />}
      {error && <ErrorBanner message={error} />}

      {!loading && !error && status !== null && (
        <>
          <div className="table-wrapper">
            <table className="audit-table">
              <thead>
                <tr>
                  <th scope="col">Kind</th>
                  <th scope="col">Last Rotated</th>
                  <th scope="col">Age</th>
                  <th scope="col">Policy</th>
                  <th scope="col">Due</th>
                  <th scope="col">Count</th>
                </tr>
              </thead>
              <tbody>
                <RotationRow kind="kms" status={status.kms} />
                <RotationRow kind="root" status={status.root} />
              </tbody>
            </table>
          </div>

          <div className="admin-actions">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => { setStatusMsg(null); setConfirmKms(true); }}
            >
              Rotate KMS key
            </button>
            <button
              type="button"
              className="btn btn-danger"
              onClick={() => { setStatusMsg(null); setConfirmRoot(true); }}
            >
              Rotate root key
            </button>
          </div>
        </>
      )}

      {confirmKms && (
        <ConfirmDialog
          title="Rotate KMS key"
          message="Re-wraps all project DEKs under a new KMS key. Existing secrets remain accessible — this is a key-management operation, not a re-encryption of plaintext."
          confirmLabel="Rotate KMS"
          onConfirm={handleRotateKms}
          onClose={() => setConfirmKms(false)}
          onAuthError={clear}
        />
      )}

      {confirmRoot && (
        <ConfirmDialog
          title="Rotate root key"
          message="Rotates the root encryption key. For env-backed deployments the new key is returned ONCE and must be saved immediately — it cannot be recovered. For file-backed deployments it is persisted automatically."
          confirmLabel="Rotate root key"
          danger
          onConfirm={handleRotateRoot}
          onClose={() => setConfirmRoot(false)}
          onAuthError={clear}
        />
      )}

      {/* One-time secret modal: root key lives ONLY here, cleared on dismiss. */}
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
