import { useCallback, useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';

interface ModalProps {
  onClose(): void;
  /** When true, Escape and backdrop-click are ignored (e.g. while a request is in flight). */
  locked?: boolean;
  children: React.ReactNode;
  'aria-label'?: string;
}

const FOCUSABLE = 'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export default function Modal({ onClose, locked = false, children, 'aria-label': ariaLabel }: ModalProps) {
  const panelRef = useRef<HTMLDivElement>(null);

  // Move focus into the panel on open, and restore it to the triggering element
  // when the modal closes (so keyboard focus isn't dumped onto <body>).
  useEffect(() => {
    const previouslyFocused = document.activeElement as HTMLElement | null;
    const first = panelRef.current?.querySelector<HTMLElement>(FOCUSABLE);
    first?.focus();
    return () => {
      previouslyFocused?.focus?.();
    };
  }, []);

  // Close on Escape (suppressed while locked)
  useEffect(() => {
    function handleKey(e: KeyboardEvent) {
      if (e.key === 'Escape' && !locked) onClose();
    }
    document.addEventListener('keydown', handleKey);
    return () => document.removeEventListener('keydown', handleKey);
  }, [onClose, locked]);

  // Focus trap: keep Tab / Shift+Tab inside the panel
  const handleKeyDown = useCallback((e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== 'Tab') return;
    const panel = panelRef.current;
    if (!panel) return;
    const focusable = Array.from(panel.querySelectorAll<HTMLElement>(FOCUSABLE));
    if (focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (e.shiftKey) {
      if (document.activeElement === first) {
        e.preventDefault();
        last.focus();
      }
    } else {
      if (document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  }, []);

  function handleBackdropClick(e: React.MouseEvent<HTMLDivElement>) {
    if (e.target === e.currentTarget && !locked) onClose();
  }

  return createPortal(
    <div
      className="modal-backdrop"
      onClick={handleBackdropClick}
      onKeyDown={handleKeyDown}
    >
      <div
        className="modal-panel"
        role="dialog"
        aria-modal="true"
        aria-label={ariaLabel}
        ref={panelRef}
      >
        {children}
      </div>
    </div>,
    document.body,
  );
}
