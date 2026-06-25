import { useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';

interface ModalProps {
  onClose(): void;
  children: React.ReactNode;
  'aria-label'?: string;
}

export default function Modal({ onClose, children, 'aria-label': ariaLabel }: ModalProps) {
  const panelRef = useRef<HTMLDivElement>(null);

  // Move focus into the panel on open
  useEffect(() => {
    const first = panelRef.current?.querySelector<HTMLElement>(
      'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])',
    );
    first?.focus();
  }, []);

  // Close on Escape
  useEffect(() => {
    function handleKey(e: KeyboardEvent) {
      if (e.key === 'Escape') onClose();
    }
    document.addEventListener('keydown', handleKey);
    return () => document.removeEventListener('keydown', handleKey);
  }, [onClose]);

  function handleBackdropClick(e: React.MouseEvent<HTMLDivElement>) {
    if (e.target === e.currentTarget) onClose();
  }

  return createPortal(
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={ariaLabel}
      onClick={handleBackdropClick}
    >
      <div className="modal-panel" ref={panelRef}>
        {children}
      </div>
    </div>,
    document.body,
  );
}
