import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import SecretOnceModal from './SecretOnceModal';

describe('SecretOnceModal', () => {
  it('renders the secret value in the DOM (selectable plaintext)', () => {
    render(
      <SecretOnceModal
        title="Access token minted"
        label="token"
        value="cryp_super_secret_token_abc123"
        onClose={vi.fn()}
      />,
    );
    expect(screen.getByText('cryp_super_secret_token_abc123')).toBeInTheDocument();
  });

  it('renders the "copy now" warning banner', () => {
    render(
      <SecretOnceModal
        title="Test"
        label="value"
        value="s3cr3t"
        onClose={vi.fn()}
      />,
    );
    expect(screen.getByRole('alert')).toHaveTextContent(/copy now/i);
    expect(screen.getByRole('alert')).toHaveTextContent(/not be shown again/i);
  });

  it('renders the label', () => {
    render(
      <SecretOnceModal
        title="Dynamic credentials"
        label="password"
        value="hunter2"
        onClose={vi.fn()}
      />,
    );
    expect(screen.getByText('password')).toBeInTheDocument();
  });

  it('renders extra key-value pairs', () => {
    render(
      <SecretOnceModal
        title="Test"
        label="token"
        value="abc"
        extra={[['username', 'db_user_x'], ['expires', '2026-12-31']]}
        onClose={vi.fn()}
      />,
    );
    expect(screen.getByText('username')).toBeInTheDocument();
    expect(screen.getByText('db_user_x')).toBeInTheDocument();
    expect(screen.getByText('expires')).toBeInTheDocument();
    expect(screen.getByText('2026-12-31')).toBeInTheDocument();
  });

  it('clicking Done calls onClose', () => {
    const mockClose = vi.fn();
    render(
      <SecretOnceModal
        title="Test"
        label="key"
        value="secret"
        onClose={mockClose}
      />,
    );
    fireEvent.click(screen.getByRole('button', { name: /done/i }));
    expect(mockClose).toHaveBeenCalledOnce();
  });

  it('Escape key calls onClose', () => {
    const mockClose = vi.fn();
    render(
      <SecretOnceModal
        title="Test"
        label="key"
        value="secret"
        onClose={mockClose}
      />,
    );
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(mockClose).toHaveBeenCalled();
  });

  it('after parent clears the state (re-render without modal) value is not in DOM', () => {
    const { rerender } = render(
      <div>
        <SecretOnceModal
          title="Test"
          label="token"
          value="ONE_TIME_SECRET_VALUE"
          onClose={vi.fn()}
        />
      </div>,
    );

    // Value is visible while modal is rendered
    expect(screen.getByText('ONE_TIME_SECRET_VALUE')).toBeInTheDocument();

    // Parent clears state — re-render without the modal (simulates onClose → setState(null))
    rerender(<div></div>);

    // Value must no longer be in the DOM
    expect(screen.queryByText('ONE_TIME_SECRET_VALUE')).not.toBeInTheDocument();
  });

  it('value is rendered in a <code> element (selectable, not masked)', () => {
    render(
      <SecretOnceModal
        title="Root key"
        label="root key"
        value="rootkey_abc"
        onClose={vi.fn()}
      />,
    );
    const code = screen.getByText('rootkey_abc');
    expect(code.tagName).toBe('CODE');
  });

  it('does NOT contain any input[type=password] — value must be visible', () => {
    const { container } = render(
      <SecretOnceModal
        title="Test"
        label="token"
        value="visible_secret"
        onClose={vi.fn()}
      />,
    );
    const passwordInputs = container.querySelectorAll('input[type="password"]');
    expect(passwordInputs).toHaveLength(0);
  });
});
