import Modal from './Modal';

interface SecretOnceModalProps {
  title: string;
  /** Human-readable label for the secret value (e.g. "token", "password", "root key"). */
  label: string;
  /** The one-time secret value. Lives only in the parent's state; cleared on onClose. */
  value: string;
  /** Additional non-secret context rows: [key, displayValue] pairs. */
  extra?: [string, string][];
  onClose(): void;
}

/**
 * SecretOnceModal — displays a one-time secret value exactly once.
 *
 * Security invariants:
 * - The value is passed in as a prop from the parent's ephemeral state.
 * - The parent MUST clear that state (set null) inside onClose.
 * - The value is rendered as selectable plaintext so the user can copy it manually.
 * - No clipboard API. No logging. No dangerouslySetInnerHTML.
 * - Any dismiss (Done button, Esc, backdrop click) calls onClose.
 * - After onClose the parent's state no longer holds the value; it cannot be re-opened.
 */
export default function SecretOnceModal({
  title,
  label,
  value,
  extra,
  onClose,
}: SecretOnceModalProps) {
  return (
    <Modal onClose={onClose} aria-label={title}>
      <h2 className="modal-title">{title}</h2>

      <div className="secret-once-banner" role="alert">
        ⚠ Copy now — this will not be shown again
      </div>

      <div className="secret-once-body">
        <p className="form-label">{label}</p>
        <pre className="secret-once-value">
          <code>{value}</code>
        </pre>

        {extra && extra.length > 0 && (
          <dl className="secret-once-extra">
            {extra.map(([k, v]) => (
              <div key={k} className="secret-once-extra-row">
                <dt className="font-mono">{k}</dt>
                <dd className="font-mono">{v}</dd>
              </div>
            ))}
          </dl>
        )}
      </div>

      <div className="modal-actions">
        <button type="button" className="btn btn-primary" onClick={onClose}>
          Done
        </button>
      </div>
    </Modal>
  );
}
