import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import Tokens from './Tokens';
import { TokenProvider } from '../auth';
import * as apiModule from '../api';
import type { AccessTokenMetaDto } from '../types';

vi.mock('../api', async (importOriginal) => {
  const actual = await importOriginal<typeof apiModule>();
  return { ...actual, ApiClient: vi.fn() };
});

const IDENTITY_ID = 'id-abc';

const EXISTING_TOKEN: AccessTokenMetaDto = {
  id: 'tok-001',
  identity_id: IDENTITY_ID,
  scope: ['secrets:read'],
  expires_at: null,
  created_at: 1700000000000,
  last_used_at: null,
};

const MINT_RESPONSE = {
  token: 'cryp_ONE_TIME_TOKEN_VALUE',
  meta: {
    id: 'tok-002',
    identity_id: IDENTITY_ID,
    scope: ['audit:read'],
    expires_at: null,
    created_at: 1700000001000,
    last_used_at: null,
  },
};

function makeClient(overrides: Partial<apiModule.ApiClient> = {}): apiModule.ApiClient {
  return {
    listTokens: vi.fn().mockResolvedValue([EXISTING_TOKEN]),
    mintToken: vi.fn().mockResolvedValue(MINT_RESPONSE),
    revokeToken: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  } as unknown as apiModule.ApiClient;
}

function renderTokens() {
  return render(
    <TokenProvider>
      <MemoryRouter initialEntries={[`/admin/identities/${IDENTITY_ID}/tokens`]}>
        <Routes>
          <Route path="/admin/identities/:id/tokens" element={<Tokens />} />
        </Routes>
      </MemoryRouter>
    </TokenProvider>,
  );
}

describe('Tokens page', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders existing tokens in the table', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient());
    renderTokens();
    await waitFor(() => {
      expect(screen.getByText('tok-001')).toBeInTheDocument();
    });
  });

  it('opens mint modal on "Mint token" click', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient());
    renderTokens();
    await waitFor(() => screen.getByRole('button', { name: /mint token/i }));
    fireEvent.click(screen.getByRole('button', { name: /mint token/i }));
    expect(screen.getByText(/mint access token/i)).toBeInTheDocument();
  });

  it('mint flow: submitting calls mintToken with parsed scope and expiresAt', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);
    renderTokens();

    await waitFor(() => screen.getByRole('button', { name: /mint token/i }));
    fireEvent.click(screen.getByRole('button', { name: /mint token/i }));

    fireEvent.change(screen.getByLabelText(/scope/i), { target: { value: 'audit:read, secrets:read' } });
    // no expiry (blank = null)
    fireEvent.click(screen.getByRole('button', { name: /^mint$/i }));

    await waitFor(() => {
      expect(client.mintToken).toHaveBeenCalledWith(
        IDENTITY_ID,
        ['audit:read', 'secrets:read'],
        null,
      );
    });
  });

  it('mint flow: mintToken result flows ONLY into SecretOnceModal, not into the token list', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);
    renderTokens();

    await waitFor(() => screen.getByRole('button', { name: /mint token/i }));
    fireEvent.click(screen.getByRole('button', { name: /mint token/i }));

    fireEvent.change(screen.getByLabelText(/scope/i), { target: { value: 'audit:read' } });
    fireEvent.click(screen.getByRole('button', { name: /^mint$/i }));

    await waitFor(() => {
      // The SecretOnceModal must appear with the token value
      expect(screen.getByText('cryp_ONE_TIME_TOKEN_VALUE')).toBeInTheDocument();
    });

    // The warning banner must be present
    expect(screen.getByRole('alert')).toHaveTextContent(/copy now/i);

    // The token value MUST NOT appear anywhere else (e.g. the token list tbody)
    // Identify the modal panel vs the table
    const table = screen.queryByRole('table');
    if (table) {
      expect(table.textContent).not.toContain('cryp_ONE_TIME_TOKEN_VALUE');
    }
  });

  it('mint flow: closing SecretOnceModal removes the token from DOM', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);
    renderTokens();

    await waitFor(() => screen.getByRole('button', { name: /mint token/i }));
    fireEvent.click(screen.getByRole('button', { name: /mint token/i }));

    fireEvent.change(screen.getByLabelText(/scope/i), { target: { value: 'secrets:read' } });
    fireEvent.click(screen.getByRole('button', { name: /^mint$/i }));

    await waitFor(() => {
      expect(screen.getByText('cryp_ONE_TIME_TOKEN_VALUE')).toBeInTheDocument();
    });

    // Click Done to dismiss
    fireEvent.click(screen.getByRole('button', { name: /done/i }));

    // Token value must no longer be anywhere in the DOM
    await waitFor(() => {
      expect(screen.queryByText('cryp_ONE_TIME_TOKEN_VALUE')).not.toBeInTheDocument();
    });
  });

  it('mint flow: invalid (empty) scope shows an error', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);
    renderTokens();

    await waitFor(() => screen.getByRole('button', { name: /mint token/i }));
    fireEvent.click(screen.getByRole('button', { name: /mint token/i }));

    // Leave scope blank
    fireEvent.click(screen.getByRole('button', { name: /^mint$/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/scope is required/i);
    });
    // mintToken must not be called
    expect(client.mintToken).not.toHaveBeenCalled();
  });

  it('revoke flow: confirm dialog appears and revokeToken is called', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);
    renderTokens();

    // Wait for table; click the Revoke row button
    await waitFor(() => screen.getByText('tok-001'));
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }));

    // Confirm dialog appears (title or body text)
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    // Click the confirm button (labeled "Revoke" inside the dialog, which is a btn-danger)
    const dialogRevoke = screen.getAllByRole('button', { name: 'Revoke' }).at(-1)!;
    fireEvent.click(dialogRevoke);

    await waitFor(() => {
      expect(client.revokeToken).toHaveBeenCalledWith('tok-001');
    });
  });

  it('shows insufficient permissions on 403', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient({
      listTokens: vi.fn().mockRejectedValue(new apiModule.ApiError(403, 'forbidden')),
    }));
    renderTokens();
    await waitFor(() => {
      expect(screen.getByText(/insufficient permissions/i)).toBeInTheDocument();
    });
  });
});
