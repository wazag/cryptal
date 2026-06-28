import { JSX, ReactNode } from 'react';
import Icon, { IconName } from './Icon';

/**
 * A consistent empty-state block: a muted icon, a one-line message, and an
 * optional call-to-action (passed as children). Replaces bare "No X found"
 * paragraphs across the dashboard.
 */
export default function EmptyState({
  icon = 'inbox',
  message,
  children,
}: {
  icon?: IconName;
  message: string;
  children?: ReactNode;
}): JSX.Element {
  return (
    <div className="empty-state">
      <Icon name={icon} className="empty-state-icon" size="2.25rem" />
      <p className="empty-state-msg">{message}</p>
      {children}
    </div>
  );
}
