import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import App from './App';
import { TokenProvider } from './auth';
import { ToastProvider } from './toast';
import ErrorBoundary from './components/ErrorBoundary';
import './styles.css';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ErrorBoundary>
      <BrowserRouter>
        <TokenProvider>
          <ToastProvider>
            <App />
          </ToastProvider>
        </TokenProvider>
      </BrowserRouter>
    </ErrorBoundary>
  </StrictMode>,
);
