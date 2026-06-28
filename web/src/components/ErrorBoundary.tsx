import { Component, ErrorInfo, ReactNode } from 'react';

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
}

/**
 * App-level error boundary. A render-time throw anywhere below would otherwise
 * blank the entire dashboard; this catches it and shows a recoverable fallback.
 *
 * The fallback shows a generic message (no error text) so a render error can
 * never surface data into the UI; the full error goes to the console for
 * debugging. No secret values flow through React render errors.
 */
export default class ErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false };

  static getDerivedStateFromError(): State {
    return { hasError: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // eslint-disable-next-line no-console
    console.error('Dashboard render error:', error, info.componentStack);
  }

  render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="error-boundary" role="alert">
          <h1 className="error-boundary-title">Something went wrong</h1>
          <p className="error-boundary-msg">
            The dashboard hit an unexpected error and can&apos;t continue. Reload to recover.
          </p>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => window.location.reload()}
          >
            Reload
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
