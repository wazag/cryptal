import { describe, it, expect, vi } from 'vitest';
import { useState } from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import FormModal from './FormModal';
import ConfirmDialog from './ConfirmDialog';
import Modal from './Modal';

// jsdom supports createPortal to document.body, so no portal mock is needed.

describe('FormModal', () => {
  it('renders a secret field as type="password"', () => {
    render(
      <FormModal
        title="New secret"
        fields={[{ name: 'value', label: 'Value', secret: true, required: true }]}
        submitLabel="Save"
        onSubmit={vi.fn()}
        onClose={vi.fn()}
      />,
    );
    const input = screen.getByLabelText(/value/i);
    expect(input).toHaveAttribute('type', 'password');
  });

  it('renders a non-secret field as type="text"', () => {
    render(
      <FormModal
        title="New folder"
        fields={[{ name: 'name', label: 'Folder name', required: true }]}
        submitLabel="Create"
        onSubmit={vi.fn()}
        onClose={vi.fn()}
      />,
    );
    const input = screen.getByLabelText(/folder name/i);
    expect(input).toHaveAttribute('type', 'text');
  });

  it('role="dialog" is on the panel element, not the backdrop', () => {
    render(
      <FormModal
        title="New secret"
        fields={[{ name: 'name', label: 'Name', required: true }]}
        submitLabel="Save"
        onSubmit={vi.fn()}
        onClose={vi.fn()}
      />,
    );
    const dialog = screen.getByRole('dialog');
    expect(dialog.className).toContain('modal-panel');
    expect(dialog.className).not.toContain('modal-backdrop');
  });

  it('calls onSubmit with typed field values', async () => {
    const mockSubmit = vi.fn().mockResolvedValue(undefined);
    const mockClose = vi.fn();

    render(
      <FormModal
        title="Test form"
        fields={[
          { name: 'name', label: 'Name', required: true },
          { name: 'value', label: 'Value', secret: true, required: true },
        ]}
        submitLabel="Save"
        onSubmit={mockSubmit}
        onClose={mockClose}
      />,
    );

    fireEvent.change(screen.getByLabelText(/^name/i), { target: { value: 'mysecret' } });
    fireEvent.change(screen.getByLabelText(/^value/i), { target: { value: 'mypassword' } });
    fireEvent.click(screen.getByRole('button', { name: /save/i }));

    await waitFor(() => {
      expect(mockSubmit).toHaveBeenCalledWith({ name: 'mysecret', value: 'mypassword' });
    });
    expect(mockClose).toHaveBeenCalled();
  });

  it('shows inline error and does not close on onSubmit rejection', async () => {
    const { ApiError } = await import('../api');
    const mockSubmit = vi.fn().mockRejectedValue(new ApiError(500, 'server blew up'));
    const mockClose = vi.fn();

    render(
      <FormModal
        title="Test form"
        fields={[{ name: 'name', label: 'Name', required: true }]}
        submitLabel="Save"
        onSubmit={mockSubmit}
        onClose={mockClose}
      />,
    );

    fireEvent.change(screen.getByLabelText(/name/i), { target: { value: 'x' } });
    fireEvent.click(screen.getByRole('button', { name: /save/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('server blew up');
    });
    expect(mockClose).not.toHaveBeenCalled();
  });

  it('shows permission error message on 403', async () => {
    const { ApiError } = await import('../api');
    const mockSubmit = vi.fn().mockRejectedValue(new ApiError(403, 'forbidden'));
    render(
      <FormModal
        title="Test"
        fields={[{ name: 'name', label: 'Name', required: true }]}
        submitLabel="Save"
        onSubmit={mockSubmit}
        onClose={vi.fn()}
      />,
    );
    fireEvent.change(screen.getByLabelText(/name/i), { target: { value: 'x' } });
    fireEvent.click(screen.getByRole('button', { name: /save/i }));
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/member role/i);
    });
  });

  it('calls onAuthError on 401 instead of showing inline error', async () => {
    const { ApiError } = await import('../api');
    const mockSubmit = vi.fn().mockRejectedValue(new ApiError(401, 'token expired'));
    const mockClose = vi.fn();
    const mockAuthError = vi.fn();

    render(
      <FormModal
        title="Test"
        fields={[{ name: 'name', label: 'Name', required: true }]}
        submitLabel="Save"
        onSubmit={mockSubmit}
        onClose={mockClose}
        onAuthError={mockAuthError}
      />,
    );
    fireEvent.change(screen.getByLabelText(/name/i), { target: { value: 'x' } });
    fireEvent.click(screen.getByRole('button', { name: /save/i }));

    await waitFor(() => expect(mockAuthError).toHaveBeenCalled());
    expect(mockClose).not.toHaveBeenCalled();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('clears the secret field value from state when cancel is clicked', () => {
    const mockClose = vi.fn();
    render(
      <FormModal
        title="New secret"
        fields={[{ name: 'value', label: 'Value', secret: true, required: true }]}
        submitLabel="Save"
        onSubmit={vi.fn()}
        onClose={mockClose}
      />,
    );

    const input = screen.getByLabelText(/value/i) as HTMLInputElement;
    fireEvent.change(input, { target: { value: 'mysecretvalue' } });
    expect(input.value).toBe('mysecretvalue');

    fireEvent.click(screen.getByRole('button', { name: /cancel/i }));

    // The input value is cleared before onClose is called.
    expect(input.value).toBe('');
    expect(mockClose).toHaveBeenCalled();
  });

  it('clears the secret field value from state after a successful submit', async () => {
    const mockSubmit = vi.fn().mockResolvedValue(undefined);
    render(
      <FormModal
        title="New secret"
        fields={[{ name: 'value', label: 'Value', secret: true, required: true }]}
        submitLabel="Save"
        onSubmit={mockSubmit}
        onClose={vi.fn()}
      />,
    );

    const input = screen.getByLabelText(/value/i) as HTMLInputElement;
    fireEvent.change(input, { target: { value: 'mysecretvalue' } });
    fireEvent.click(screen.getByRole('button', { name: /save/i }));

    await waitFor(() => expect(mockSubmit).toHaveBeenCalled());
    expect(input.value).toBe('');
  });

  it('Escape does not close the modal while pending (locked)', async () => {
    // onSubmit never resolves so pending stays true the whole time.
    const mockClose = vi.fn();
    const mockSubmit = vi.fn(() => new Promise<void>(() => { /* never resolves */ }));

    render(
      <FormModal
        title="Test"
        fields={[{ name: 'name', label: 'Name', required: true }]}
        submitLabel="Save"
        onSubmit={mockSubmit}
        onClose={mockClose}
      />,
    );

    fireEvent.change(screen.getByLabelText(/name/i), { target: { value: 'x' } });
    fireEvent.click(screen.getByRole('button', { name: /save/i }));

    // Wait for pending state to be set (submit button text changes)
    await waitFor(() => screen.getByRole('button', { name: /saving/i }));

    // Escape should be ignored while locked
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(mockClose).not.toHaveBeenCalled();
  });
});

// ── FormModal select field tests (3.C.2) ────────────────────────────────────

describe('FormModal — select field', () => {
  it('renders a select element when kind="select"', () => {
    render(
      <FormModal
        title="Assign member"
        fields={[{ name: 'role', label: 'Role', kind: 'select', options: ['viewer', 'member', 'admin'] }]}
        submitLabel="Assign"
        onSubmit={vi.fn()}
        onClose={vi.fn()}
      />,
    );
    const sel = screen.getByRole('combobox', { name: /role/i });
    expect(sel.tagName).toBe('SELECT');
  });

  it('select renders all provided options', () => {
    const opts = ['viewer', 'member', 'admin', 'owner'];
    render(
      <FormModal
        title="Role"
        fields={[{ name: 'role', label: 'Role', kind: 'select', options: opts }]}
        submitLabel="Save"
        onSubmit={vi.fn()}
        onClose={vi.fn()}
      />,
    );
    opts.forEach((o) => {
      expect(screen.getByRole('option', { name: o })).toBeInTheDocument();
    });
  });

  it('select submits the selected value', async () => {
    const mockSubmit = vi.fn().mockResolvedValue(undefined);
    render(
      <FormModal
        title="Role"
        fields={[{ name: 'role', label: 'Role', kind: 'select', options: ['viewer', 'member', 'admin'] }]}
        submitLabel="Save"
        onSubmit={mockSubmit}
        onClose={vi.fn()}
      />,
    );
    const sel = screen.getByRole('combobox', { name: /role/i });
    fireEvent.change(sel, { target: { value: 'admin' } });
    fireEvent.click(screen.getByRole('button', { name: /save/i }));
    await waitFor(() => {
      expect(mockSubmit).toHaveBeenCalledWith(expect.objectContaining({ role: 'admin' }));
    });
  });

  it('select resets to first option on cancel (clear on close)', () => {
    const mockClose = vi.fn();
    render(
      <FormModal
        title="Role"
        fields={[{ name: 'role', label: 'Role', kind: 'select', options: ['viewer', 'member', 'admin'] }]}
        submitLabel="Save"
        onSubmit={vi.fn()}
        onClose={mockClose}
      />,
    );
    const sel = screen.getByRole('combobox', { name: /role/i }) as HTMLSelectElement;
    fireEvent.change(sel, { target: { value: 'admin' } });
    expect(sel.value).toBe('admin');
    fireEvent.click(screen.getByRole('button', { name: /cancel/i }));
    expect(sel.value).toBe('viewer');
    expect(mockClose).toHaveBeenCalled();
  });

  it('kind="password" renders type="password" (alias)', () => {
    render(
      <FormModal
        title="Provider form"
        fields={[{ name: 'dsn', label: 'Connection string', kind: 'password' }]}
        submitLabel="Save"
        onSubmit={vi.fn()}
        onClose={vi.fn()}
      />,
    );
    const input = screen.getByLabelText(/connection string/i);
    expect(input).toHaveAttribute('type', 'password');
  });

  it('inline Error from onSubmit is displayed (for validation errors)', async () => {
    const mockSubmit = vi.fn().mockRejectedValue(new Error('Scope is required'));
    render(
      <FormModal
        title="Mint"
        fields={[{ name: 'scope', label: 'Scope', required: true }]}
        submitLabel="Mint"
        onSubmit={mockSubmit}
        onClose={vi.fn()}
      />,
    );
    fireEvent.change(screen.getByLabelText(/scope/i), { target: { value: 'x' } });
    fireEvent.click(screen.getByRole('button', { name: /mint/i }));
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Scope is required');
    });
  });
});

describe('ConfirmDialog', () => {
  it('role="dialog" is on the panel element, not the backdrop', () => {
    render(
      <ConfirmDialog
        title="Delete secret"
        message="Are you sure?"
        confirmLabel="Delete"
        danger
        onConfirm={vi.fn().mockResolvedValue(undefined)}
        onClose={vi.fn()}
      />,
    );
    const dialog = screen.getByRole('dialog');
    expect(dialog.className).toContain('modal-panel');
    expect(dialog.className).not.toContain('modal-backdrop');
  });

  it('calls onConfirm when confirm button is clicked', async () => {
    const mockConfirm = vi.fn().mockResolvedValue(undefined);
    const mockClose = vi.fn();

    render(
      <ConfirmDialog
        title="Delete secret"
        message="Are you sure?"
        confirmLabel="Delete"
        danger
        onConfirm={mockConfirm}
        onClose={mockClose}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: /delete/i }));

    await waitFor(() => {
      expect(mockConfirm).toHaveBeenCalled();
    });
    expect(mockClose).toHaveBeenCalled();
  });

  it('does NOT call onConfirm when cancel is clicked', () => {
    const mockConfirm = vi.fn();
    const mockClose = vi.fn();

    render(
      <ConfirmDialog
        title="Delete secret"
        message="Are you sure?"
        confirmLabel="Delete"
        danger
        onConfirm={mockConfirm}
        onClose={mockClose}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: /cancel/i }));

    expect(mockConfirm).not.toHaveBeenCalled();
    expect(mockClose).toHaveBeenCalled();
  });

  it('the confirm button has danger styling when danger=true', () => {
    render(
      <ConfirmDialog
        title="Delete"
        message="Sure?"
        confirmLabel="Confirm"
        danger
        onConfirm={vi.fn().mockResolvedValue(undefined)}
        onClose={vi.fn()}
      />,
    );
    const confirmBtn = screen.getByRole('button', { name: /confirm/i });
    expect(confirmBtn.className).toContain('btn-danger');
  });

  it('shows inline error on onConfirm rejection and does not close', async () => {
    const { ApiError } = await import('../api');
    const mockConfirm = vi.fn().mockRejectedValue(new ApiError(500, 'boom'));
    const mockClose = vi.fn();

    render(
      <ConfirmDialog
        title="Delete"
        message="Sure?"
        confirmLabel="Delete"
        danger
        onConfirm={mockConfirm}
        onClose={mockClose}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: /delete/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('boom');
    });
    expect(mockClose).not.toHaveBeenCalled();
  });

  it('calls onAuthError on 401 and does not show inline error', async () => {
    const { ApiError } = await import('../api');
    const mockConfirm = vi.fn().mockRejectedValue(new ApiError(401, 'expired'));
    const mockClose = vi.fn();
    const mockAuthError = vi.fn();

    render(
      <ConfirmDialog
        title="Delete"
        message="Sure?"
        confirmLabel="Delete"
        danger
        onConfirm={mockConfirm}
        onClose={mockClose}
        onAuthError={mockAuthError}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: /delete/i }));

    await waitFor(() => expect(mockAuthError).toHaveBeenCalled());
    expect(mockClose).not.toHaveBeenCalled();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('Escape does not close the dialog while pending (locked)', async () => {
    const mockClose = vi.fn();
    const mockConfirm = vi.fn(() => new Promise<void>(() => { /* never resolves */ }));

    render(
      <ConfirmDialog
        title="Delete"
        message="Sure?"
        confirmLabel="Delete"
        danger
        onConfirm={mockConfirm}
        onClose={mockClose}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: /delete/i }));
    await waitFor(() => screen.getByRole('button', { name: /working/i }));

    // Escape while pending — must be suppressed
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(mockClose).not.toHaveBeenCalled();
  });
});

describe('Modal focus restore', () => {
  it('restores focus to the triggering element when the modal closes', () => {
    function Harness() {
      const [open, setOpen] = useState(false);
      return (
        <div>
          <button type="button" onClick={() => setOpen(true)}>
            open
          </button>
          {open && (
            <Modal onClose={() => setOpen(false)} aria-label="test">
              <button type="button" onClick={() => setOpen(false)}>
                close
              </button>
            </Modal>
          )}
        </div>
      );
    }
    render(<Harness />);
    const opener = screen.getByText('open');
    opener.focus();
    expect(document.activeElement).toBe(opener);
    fireEvent.click(opener);
    // Focus moved into the modal.
    expect(document.activeElement).toBe(screen.getByText('close'));
    fireEvent.click(screen.getByText('close'));
    // Focus restored to the opener after close.
    expect(document.activeElement).toBe(opener);
  });
});
