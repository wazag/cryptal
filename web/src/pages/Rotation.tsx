import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';
import { Loading, ErrorBanner } from '../components/Loading';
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

export default function Rotation() {
  const { token, clear } = useToken();

  const [status, setStatus] = useState<RotationStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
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

      {loading && <Loading />}
      {error && <ErrorBanner message={error} />}

      {!loading && !error && status !== null && (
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
      )}
    </div>
  );
}
