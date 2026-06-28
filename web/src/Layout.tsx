import { Routes, Route, NavLink, useParams } from 'react-router-dom';
import { useEffect, useRef, useState, useCallback } from 'react';
import { useToken } from './auth';
import Projects from './pages/Projects';
import Environments from './pages/Environments';
import Browser from './pages/Browser';
import SecretDetail from './pages/SecretDetail';
import Audit from './pages/Audit';
import AdminHome from './pages/AdminHome';
import Members from './pages/Members';
import Identities from './pages/Identities';
import Tokens from './pages/Tokens';
import Rotation from './pages/Rotation';
import DynamicSecrets from './pages/DynamicSecrets';
import { openEventStream } from './sse';
import { addToRing } from './feedRing';
import type { ServerEvent } from './types';

interface FeedPaneProps {
  events: ServerEvent[];
  connected: boolean;
  open: boolean;
}

function FeedPane({ events, connected, open }: FeedPaneProps) {
  if (!open) return null;
  return (
    <aside className="feed-pane" aria-label="Live event feed">
      <div className="feed-header">
        <span className="feed-title">Live feed</span>
        <span
          className={`feed-indicator ${connected ? 'feed-indicator--connected' : 'feed-indicator--disconnected'}`}
          aria-label={connected ? 'Connected' : 'Reconnecting'}
          title={connected ? 'Connected' : 'Reconnecting…'}
        />
      </div>
      <ol className="feed-list" aria-live="polite" aria-atomic="false" reversed>
        {events.length === 0 && (
          <li className="feed-empty">No events yet.</li>
        )}
        {events.map((ev, i) => (
          <li key={`${ev.ts}-${i}`} className="feed-row">
            <span className="feed-kind">{ev.kind}</span>
            {(ev.project || ev.env) && (
              <span className="feed-ctx">
                {[ev.project, ev.env].filter(Boolean).join('/')}
              </span>
            )}
            {(ev.path || ev.name) && (
              <span className="feed-path font-mono">
                {[ev.path, ev.name].filter(Boolean).join('/')}
              </span>
            )}
            <span className="feed-ts">{new Date(ev.ts).toLocaleTimeString()}</span>
          </li>
        ))}
      </ol>
    </aside>
  );
}

function HeaderWithLock({
  onToggleFeed,
  feedOpen,
  onLock,
}: {
  onToggleFeed: () => void;
  feedOpen: boolean;
  onLock: () => void;
}) {
  return (
    <header className="header">
      <span className="header-logo">cryptal</span>
      <nav className="header-nav" aria-label="Main navigation">
        <NavLink to="/audit" className="header-nav-link">Audit</NavLink>
        <NavLink to="/admin" className="header-nav-link">Admin</NavLink>
      </nav>
      <div className="header-actions">
        <button
          className="btn btn-secondary btn-feed-toggle"
          onClick={onToggleFeed}
          aria-label={feedOpen ? 'Collapse live feed' : 'Expand live feed'}
          aria-expanded={feedOpen}
        >
          Feed {feedOpen ? '▲' : '▼'}
        </button>
        <button
          className="btn btn-lock"
          onClick={onLock}
          aria-label="Lock — clear token and return to login"
        >
          Lock
        </button>
      </div>
    </header>
  );
}

export default function Layout() {
  const { token, clear } = useToken();
  const [feedOpen, setFeedOpen] = useState(true);
  const [feedEvents, setFeedEvents] = useState<ServerEvent[]>([]);
  const [feedConnected, setFeedConnected] = useState(false);
  const abortRef = useRef<AbortController | null>(null);

  const startFeed = useCallback(() => {
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    // Start not-connected; the stream becoming established (onOpen) flips it to
    // "connected". We rely on stream establishment, NOT on the first business
    // event — the server's keep-alive heartbeats produce no events, so an
    // idle-but-healthy stream is still genuinely connected.
    setFeedConnected(false);
    openEventStream(
      token!,
      (ev) => {
        setFeedEvents((prev) => addToRing(prev, ev));
      },
      {
        signal: ctrl.signal,
        onOpen: () => {
          // The stream is established (HTTP 200 + body) — show connected.
          setFeedConnected(true);
        },
        onError: () => {
          // Stream errored; openEventStream handles its own backoff reconnect.
          setFeedConnected(false);
        },
      },
    );
  }, [token]);

  useEffect(() => {
    startFeed();
    return () => {
      abortRef.current?.abort();
      abortRef.current = null;
      setFeedConnected(false);
      setFeedEvents([]);
    };
  }, [startFeed]);

  const handleLock = useCallback(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    setFeedConnected(false);
    setFeedEvents([]);
    clear();
  }, [clear]);

  return (
    <div className="app">
      <HeaderWithLock
        onToggleFeed={() => setFeedOpen((v) => !v)}
        feedOpen={feedOpen}
        onLock={handleLock}
      />
      <div className="layout-body">
        <main className="main">
          <Routes>
            <Route path="/" element={<Projects />} />
            <Route path="/p/:project" element={<Environments />} />
            <Route path="/p/:project/e/:env/*" element={<BrowserOrDetail />} />
            <Route path="/audit" element={<Audit />} />
            <Route path="/admin" element={<AdminHome />} />
            <Route path="/admin/members" element={<Members />} />
            <Route path="/admin/identities" element={<Identities />} />
            <Route path="/admin/identities/:id/tokens" element={<Tokens />} />
            <Route path="/admin/rotation" element={<Rotation />} />
            <Route path="/admin/dynamic" element={<DynamicSecrets />} />
          </Routes>
        </main>
        <FeedPane events={feedEvents} connected={feedConnected} open={feedOpen} />
      </div>
    </div>
  );
}

function BrowserOrDetail() {
  const { project = '', env = '' } = useParams<{ project: string; env: string }>();
  return (
    <Routes>
      <Route path="s/*" element={<SecretDetail project={project} env={env} />} />
      <Route path="*" element={<Browser project={project} env={env} />} />
    </Routes>
  );
}
