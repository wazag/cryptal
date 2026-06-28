import { FormEvent, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { ApiClient, ApiError } from '../api';
import { useToken } from '../auth';

export default function Login() {
  const { setToken } = useToken();
  const location = useLocation();
  const [inputValue, setInputValue] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // The token lives only in memory, so a reload or a pasted deep link lands here.
  // The current route is preserved in the URL — re-entering the token returns the
  // user to exactly where they were (react-router matches the unchanged URL).
  const returnPath = location.pathname + location.search;
  const isDeepLink = returnPath !== '/';

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmed = inputValue.trim();
    if (!trimmed) return;
    setError(null);
    setLoading(true);
    try {
      const client = new ApiClient(trimmed);
      await client.listProjects();
      setToken(trimmed);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else if (err instanceof Error) {
        setError(err.message);
      } else {
        setError('Connection failed');
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="login-container">
      <div className="login-card">
        <h1 className="login-title">cryptal</h1>
        <p className="login-subtitle">Secrets Manager</p>
        {isDeepLink && (
          <p className="login-return" role="status">
            Session ended — paste your token to continue. You'll return to{' '}
            <code>{returnPath}</code>.
          </p>
        )}
        <form onSubmit={handleSubmit} className="login-form">
          <label htmlFor="token" className="sr-only">
            Access token
          </label>
          <input
            id="token"
            type="password"
            className="login-input"
            placeholder="Paste your access token (cryp_…)"
            value={inputValue}
            onChange={(e) => setInputValue(e.target.value)}
            autoComplete="off"
            autoFocus
            disabled={loading}
            aria-label="Access token"
          />
          {error && (
            <p role="alert" className="login-error">
              {error}
            </p>
          )}
          <button type="submit" className="btn btn-primary" disabled={loading || !inputValue.trim()}>
            {loading ? 'Connecting…' : 'Connect'}
          </button>
        </form>
        <p className="login-note">
          Your token is held in memory only — never stored — so reloading the page
          or opening a link asks for it again.
        </p>
      </div>
    </div>
  );
}
