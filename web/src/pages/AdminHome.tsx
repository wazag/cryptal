import { Link } from 'react-router-dom';
import Icon from '../components/Icon';

export default function AdminHome() {
  return (
    <div>
      <nav className="breadcrumb" aria-label="breadcrumb">
        <Link to="/">Projects</Link>
        <span aria-hidden="true"> / </span>
        <span>Admin</span>
      </nav>

      <h2 className="page-title">Admin</h2>

      <ul className="item-list" aria-label="Admin sections">
        <li className="item-row">
          <Link to="/admin/members" className="item-link">
            <Icon name="members" className="item-icon" />
            <span className="item-name">Members</span>
            <span className="item-meta">Role assignments by project or instance</span>
          </Link>
        </li>
        <li className="item-row">
          <Link to="/admin/identities" className="item-link">
            <Icon name="identity" className="item-icon" />
            <span className="item-name">Identities</span>
            <span className="item-meta">Service accounts and user identities</span>
          </Link>
        </li>
        <li className="item-row">
          <Link to="/admin/rotation" className="item-link">
            <Icon name="rotation" className="item-icon" />
            <span className="item-name">Key Rotation Status</span>
            <span className="item-meta">KMS and root key rotation health</span>
          </Link>
        </li>
        <li className="item-row">
          <Link to="/admin/dynamic" className="item-link">
            <Icon name="dynamic" className="item-icon" />
            <span className="item-name">Dynamic Secrets</span>
            <span className="item-meta">Providers and active leases</span>
          </Link>
        </li>
      </ul>
    </div>
  );
}
