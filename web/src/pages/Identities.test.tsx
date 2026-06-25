import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import Identities from './Identities';
import { TokenProvider } from '../auth';
import * as apiModule from '../api';
import type { IdentityDto } from '../types';

vi.mock('../api', async (importOriginal) => {
  const actual = await importOriginal<typeof apiModule>();
  return { ...actual, ApiClient: vi.fn() };
});

function makeClient(overrides: Partial<apiModule.ApiClient> = {}): apiModule.ApiClient {
  return {
    listIdentities: vi.fn().mockResolvedValue([]),
    ...overrides,
  } as unknown as apiModule.ApiClient;
}

function renderIdentities() {
  return render(
    <TokenProvider>
      <MemoryRouter initialEntries={['/admin/identities']}>
        <Routes>
          <Route path="/admin/identities" element={<Identities />} />
          <Route path="/admin/identities/:id/tokens" element={<div data-testid="tokens-page" />} />
        </Routes>
      </MemoryRouter>
    </TokenProvider>,
  );
}

describe('Identities page', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders a table row for each identity returned', async () => {
    const identities: IdentityDto[] = [
      { id: 'id-001', name: 'svc-deploy', kind: 'service', created_at: 1700000000000 },
      { id: 'id-002', name: 'alice', kind: 'user', created_at: 1700000001000 },
    ];
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient({
      listIdentities: vi.fn().mockResolvedValue(identities),
    }));

    renderIdentities();

    await waitFor(() => {
      expect(screen.getByText('svc-deploy')).toBeInTheDocument();
      expect(screen.getByText('alice')).toBeInTheDocument();
    });
    expect(screen.getByText('service')).toBeInTheDocument();
    expect(screen.getByText('user')).toBeInTheDocument();
  });

  it('each identity ID links to the tokens route', async () => {
    const identities: IdentityDto[] = [
      { id: 'id-001', name: 'svc-deploy', kind: 'service', created_at: 1700000000000 },
    ];
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient({
      listIdentities: vi.fn().mockResolvedValue(identities),
    }));

    renderIdentities();

    const link = await waitFor(() => screen.getByRole('link', { name: /id-001/ }));
    expect(link).toHaveAttribute('href', '/admin/identities/id-001/tokens');
  });

  it('shows empty message when no identities returned', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient({
      listIdentities: vi.fn().mockResolvedValue([]),
    }));

    renderIdentities();

    await waitFor(() => {
      expect(screen.getByText(/no identities found/i)).toBeInTheDocument();
    });
  });

  it('shows insufficient permissions message on 403', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient({
      listIdentities: vi.fn().mockRejectedValue(
        new apiModule.ApiError(403, 'forbidden'),
      ),
    }));

    renderIdentities();

    await waitFor(() => {
      expect(screen.getByText(/insufficient permissions/i)).toBeInTheDocument();
    });
  });
});
