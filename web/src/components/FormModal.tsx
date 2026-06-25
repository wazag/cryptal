import { useCallback, useState } from 'react';
import Modal from './Modal';
import { ApiError } from '../api';

export interface FieldDef {
  name: string;
  label: string;
  /** Render as a password input. Mutually exclusive with kind:'select'. */
  secret?: boolean;
  required?: boolean;
  initialValue?: string;
  /**
   * Field kind. Defaults to 'text'.
   * - 'text'     — plain text input
   * - 'password' — masked input (equivalent to secret:true)
   * - 'select'   — native <select>; requires `options`
   */
  kind?: 'text' | 'password' | 'select';
  /** Required when kind === 'select'. */
  options?: string[];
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

function defaultForField(f: FieldDef): string {
  if (f.initialValue !== undefined) return f.initialValue;
  if ((f.kind === 'select' || (!f.kind && !f.secret)) && f.options && f.options.length > 0) {
    return f.options[0];
  }
  return '';
}

// Reset semantics must match init exactly: secrets reset to '' (their defaultForField),
// selects reset to their initialValue or first option, text to '' or initialValue.
const resetValues = (fields: FieldDef[]) =>
  Object.fromEntries(fields.map((f) => [f.name, defaultForField(f)]));

function resolveKind(f: FieldDef): 'text' | 'password' | 'select' {
  if (f.kind) return f.kind;
  if (f.secret) return 'password';
  return 'text';
}

export default function FormModal({
  title,
  fields,
  submitLabel,
  onSubmit,
  onClose,
  onAuthError,
}: FormModalProps) {
  const [values, setValues] = useState<Record<string, string>>(
    () => resetValues(fields),
  );
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Stable close handler: resets all field values (especially clearing secrets) before closing.
  const handleClose = useCallback(() => {
    setValues(resetValues(fields));
    onClose();
  }, [fields, onClose]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (pending) return; // re-entrancy guard
    setPending(true);
    setError(null);
    try {
      await onSubmit(values);
      // Reset values on success before the modal unmounts (clears secrets).
      setValues(resetValues(fields));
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
      } else if (err instanceof Error) {
        // Inline validation errors from the submit handler (e.g. bad scope/ttl)
        setError(err.message);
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
          {fields.map((f) => {
            const kind = resolveKind(f);
            return (
              <div key={f.name} className="form-row">
                <label className="form-label" htmlFor={`form-field-${f.name}`}>
                  {f.label}
                  {f.required && <span aria-hidden="true"> *</span>}
                </label>
                {kind === 'select' ? (
                  <select
                    id={`form-field-${f.name}`}
                    className="form-input"
                    value={values[f.name] ?? (f.options?.[0] ?? '')}
                    onChange={(e) => setValues((prev) => ({ ...prev, [f.name]: e.target.value }))}
                    required={f.required}
                    disabled={pending}
                  >
                    {(f.options ?? []).map((opt) => (
                      <option key={opt} value={opt}>{opt}</option>
                    ))}
                  </select>
                ) : (
                  <input
                    id={`form-field-${f.name}`}
                    type={kind === 'password' ? 'password' : 'text'}
                    className="form-input"
                    value={values[f.name] ?? ''}
                    onChange={(e) => setValues((prev) => ({ ...prev, [f.name]: e.target.value }))}
                    required={f.required}
                    disabled={pending}
                    autoComplete={kind === 'password' ? 'new-password' : 'off'}
                  />
                )}
              </div>
            );
          })}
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
