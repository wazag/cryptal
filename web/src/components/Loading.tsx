export function Loading({ label = 'Loading…' }: { label?: string }) {
  return <p className="status-msg" aria-live="polite">{label}</p>;
}

export function ErrorBanner({ message }: { message: string }) {
  return <p className="status-msg error" role="alert">{message}</p>;
}
