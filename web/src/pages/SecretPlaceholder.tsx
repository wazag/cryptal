import { Link, useParams } from 'react-router-dom';

interface SecretPlaceholderProps {
  project: string;
  env: string;
}

export default function SecretPlaceholder({ project, env }: SecretPlaceholderProps) {
  const { '*': secretPath = '' } = useParams();
  const basePath = `/p/${encodeURIComponent(project)}/e/${encodeURIComponent(env)}`;

  return (
    <div>
      <nav className="breadcrumb" aria-label="breadcrumb">
        <Link to="/">Projects</Link>
        <span aria-hidden="true"> / </span>
        <Link to={`/p/${encodeURIComponent(project)}`}>{project}</Link>
        <span aria-hidden="true"> / </span>
        <Link to={`${basePath}/`}>{env}</Link>
      </nav>
      <h2 className="page-title">Secret detail</h2>
      <p className="status-msg">
        Secret detail, reveal, and version history are coming in task 3.A.2.
      </p>
      <p className="status-msg">{secretPath}</p>
      <Link to={`${basePath}/`} className="btn btn-secondary">
        Back to browser
      </Link>
    </div>
  );
}
