import { createContext, useCallback, useContext, useState } from 'react';
import type { ReactNode } from 'react';

interface TokenContextValue {
  token: string | null;
  setToken: (token: string) => void;
  clear: () => void;
}

const TokenContext = createContext<TokenContextValue | null>(null);

export function TokenProvider({ children }: { children: ReactNode }) {
  const [token, setTokenState] = useState<string | null>(null);

  const setToken = useCallback((t: string) => {
    setTokenState(t);
  }, []);

  const clear = useCallback(() => {
    setTokenState(null);
  }, []);

  return (
    <TokenContext.Provider value={{ token, setToken, clear }}>
      {children}
    </TokenContext.Provider>
  );
}

export function useToken(): TokenContextValue {
  const ctx = useContext(TokenContext);
  if (!ctx) throw new Error('useToken must be used within a TokenProvider');
  return ctx;
}
