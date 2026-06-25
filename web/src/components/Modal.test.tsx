import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import FormModal from './FormModal';
import ConfirmDialog from './ConfirmDialog';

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
});

describe('ConfirmDialog', () => {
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
});
