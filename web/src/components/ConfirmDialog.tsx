import { useState } from 'react';
import Modal from './Modal';
import { ApiError } from '../api';

interface ConfirmDialogProps {
  title: string;
  message: string;
  confirmLabel: string;
  danger?: boolean;
  onConfirm(): Promise<void>;
  onClose(): void;
  /** Called when the API returns 401/403 so the parent can lock the session. */
  onAuthError?(): void;
}

export default function ConfirmDialog({
  title,
  message,
  confirmLabel,
  danger = false,
  onConfirm,
  onClose,
  onAuthError,
}: ConfirmDialogProps) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleConfirm() {
    if (pending) return; // re-entrancy guard
    setPending(true);
    setError(null);
    try {
      await onConfirm();
      onClose();
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 401) {
          // Token expired/invalid — lock the session immediately.
          onAuthError?.();
          return;
        }
        if (err.status === 403) {
          setError('Insufficient permissions: a member role or higher is required');
        } else {
          setError(err.message);
        }
      } else {
        setError('An unexpected error occurred');
      }
    } finally {
      setPending(false);
    }
  }

  return (
    <Modal onClose={onClose} locked={pending} aria-label={title}>
      <h2 className="modal-title">{title}</h2>
      <p className="modal-body">{message}</p>
      {error && <p className="modal-error" role="alert">{error}</p>}
      <div className="modal-actions">
        <button type="button" className="btn btn-secondary" onClick={onClose} disabled={pending}>
          Cancel
        </button>
        <button
          type="button"
          className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`}
          onClick={() => void handleConfirm()}
          disabled={pending}
        >
          {pending ? 'Working…' : confirmLabel}
        </button>
      </div>
    </Modal>
  );
}
