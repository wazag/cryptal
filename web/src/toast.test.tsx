import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, act } from '@testing-library/react';
import { ToastProvider, useToast } from './toast';

function Emitter() {
  const { notify } = useToast();
  return (
    <button type="button" onClick={() => notify('Saved!')}>
      go
    </button>
  );
}

afterEach(() => vi.useRealTimers());

describe('toast', () => {
  it('shows a toast on notify and auto-dismisses', () => {
    vi.useFakeTimers();
    render(
      <ToastProvider>
        <Emitter />
      </ToastProvider>,
    );
    expect(screen.queryByText('Saved!')).not.toBeInTheDocument();
    act(() => {
      screen.getByText('go').click();
    });
    expect(screen.getByText('Saved!')).toBeInTheDocument();
    act(() => {
      vi.advanceTimersByTime(4000);
    });
    expect(screen.queryByText('Saved!')).not.toBeInTheDocument();
  });

  it('useToast without a provider is a no-op (does not throw)', () => {
    expect(() => render(<Emitter />)).not.toThrow();
  });
});
