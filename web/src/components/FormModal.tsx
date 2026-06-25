import { useCallback, useState } from 'react';
import Modal from './Modal';
import { ApiError } from '../api';

export interface FieldDef {
  name: string;
  label: string;
  secret?: boolean;
  required?: boolean;
  initialValue?: string;
}

interface FormModalProps {
  title: string;
  fields: FieldDef[];
  submitLabel: string;
  onSubmit(values: Record<string, string>): Promise<void>;
  onClose(): void;
  /** Called when the API returns 401/403 so the parent can lock the session. */
  onAuthError?(): void;
}

const emptyValues = (fields: FieldDef[]) =>
  Object.fromEntries(fields.map((f) => [f.name, '']));

export default function FormModal({
  title,
  fields,
  submitLabel,
  onSubmit,
  onClose,
  onAuthError,
}: FormModalProps) {
  const [values, setValues] = useState<Record<string, string>>(
    () => Object.fromEntries(fields.map((f) => [f.name, f.initialValue ?? ''])),
  );
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Stable close handler: clears all field values (especially secrets) before closing.
  const handleClose = useCallback(() => {
    setValues(emptyValues(fields));
    onClose();
  }, [fields, onClose]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (pending) return; // re-entrancy guard
    setPending(true);
    setError(null);
    try {
      await onSubmit(values);
      // Clear values on success before the modal unmounts.
      setValues(emptyValues(fields));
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
    <Modal onClose={handleClose} locked={pending} aria-label={title}>
      <h2 className="modal-title">{title}</h2>
      <form onSubmit={(e) => void handleSubmit(e)}>
        <div className="form-rows">
          {fields.map((f) => (
            <div key={f.name} className="form-row">
              <label className="form-label" htmlFor={`form-field-${f.name}`}>
                {f.label}
                {f.required && <span aria-hidden="true"> *</span>}
              </label>
              <input
                id={`form-field-${f.name}`}
                type={f.secret ? 'password' : 'text'}
                className="form-input"
                value={values[f.name] ?? ''}
                onChange={(e) => setValues((prev) => ({ ...prev, [f.name]: e.target.value }))}
                required={f.required}
                disabled={pending}
                autoComplete={f.secret ? 'new-password' : 'off'}
              />
            </div>
          ))}
        </div>
        {error && <p className="modal-error" role="alert">{error}</p>}
        <div className="modal-actions modal-actions--form">
          <button type="button" className="btn btn-secondary" onClick={handleClose} disabled={pending}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={pending}>
            {pending ? 'Saving…' : submitLabel}
          </button>
        </div>
      </form>
    </Modal>
  );
}
