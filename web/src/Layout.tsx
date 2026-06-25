import { Routes, Route, useParams } from 'react-router-dom';
import { useToken } from './auth';
import Projects from './pages/Projects';
import Environments from './pages/Environments';
import Browser from './pages/Browser';
import SecretPlaceholder from './pages/SecretPlaceholder';

function Header() {
  const { clear } = useToken();
  return (
    <header className="header">
      <span className="header-logo">cryptal</span>
      <button
        className="btn btn-lock"
        onClick={clear}
        aria-label="Lock — clear token and return to login"
      >
        Lock
      </button>
    </header>
  );
}

export default function Layout() {
  return (
    <div className="app">
      <Header />
      <main className="main">
        <Routes>
          <Route path="/" element={<Projects />} />
          <Route path="/p/:project" element={<Environments />} />
          <Route path="/p/:project/e/:env/*" element={<BrowserOrDetail />} />
        </Routes>
      </main>
    </div>
  );
}

function BrowserOrDetail() {
  const { project = '', env = '' } = useParams<{ project: string; env: string }>();
  return (
    <Routes>
      <Route path="s/*" element={<SecretPlaceholder project={project} env={env} />} />
      <Route path="*" element={<Browser project={project} env={env} />} />
    </Routes>
  );
}
