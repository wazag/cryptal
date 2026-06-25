import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import DynamicSecrets from './DynamicSecrets';
import { TokenProvider } from '../auth';
import * as apiModule from '../api';
import type { ProjectDto, ProviderConfigView, LeaseView } from '../types';

vi.mock('../api', async (importOriginal) => {
  const actual = await importOriginal<typeof apiModule>();
  return { ...actual, ApiClient: vi.fn() };
});

const PROJECTS: ProjectDto[] = [
  { id: 'p1', slug: 'alpha', name: 'Alpha', created_at: 0, updated_at: 0 },
];

const PROVIDERS: ProviderConfigView[] = [
  { name: 'mypg', kind: 'postgres', default_ttl_secs: 3600, creation_sql: '', revocation_sql: '', created_at: 0, updated_at: 1700000000000 },
];

const LEASES: LeaseView[] = [
  { id: 'lease-1', config_id: 'cfg-1', username: 'db_user_existing', created_at: 1700000000000, expires_at: 1800000000000, revoked_at: null },
];

const ISSUE_RESPONSE = {
  username: 'db_user_issued',
  password: 'ONE_TIME_DB_PASSWORD_xyz',
  expires_at: 1900000000000,
};

function makeClient(overrides: Partial<apiModule.ApiClient> = {}): apiModule.ApiClient {
  return {
    listProjects: vi.fn().mockResolvedValue(PROJECTS),
    listProviders: vi.fn().mockResolvedValue(PROVIDERS),
    listLeases: vi.fn().mockResolvedValue(LEASES),
    issueCreds: vi.fn().mockResolvedValue(ISSUE_RESPONSE),
    revokeLease: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  } as unknown as apiModule.ApiClient;
}

function renderDynamicSecrets() {
  return render(
    <TokenProvider>
      <MemoryRouter>
        <DynamicSecrets />
      </MemoryRouter>
    </TokenProvider>,
  );
}

// Select the project so providers + leases load.
async function selectProject() {
  await waitFor(() => screen.getByRole('option', { name: 'alpha' }));
  fireEvent.change(screen.getByRole('combobox', { name: /project/i }), {
    target: { value: 'alpha' },
  });
  await waitFor(() => screen.getByText('mypg'));
}

describe('DynamicSecrets page — issue creds one-time flow', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('issuing creds routes resp.password ONLY into SecretOnceModal (not the leases list)', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);
    renderDynamicSecrets();
    await selectProject();

    fireEvent.click(screen.getByRole('button', { name: /issue creds/i }));

    // Issue form modal appears; submit with blank TTL (provider default)
    await waitFor(() => screen.getByRole('button', { name: /^issue$/i }));
    fireEvent.click(screen.getByRole('button', { name: /^issue$/i }));

    await waitFor(() => {
      expect(client.issueCreds).toHaveBeenCalledWith('alpha', 'mypg', null);
    });

    // SecretOnceModal must display the one-time password
    await waitFor(() => {
      expect(screen.getByText('ONE_TIME_DB_PASSWORD_xyz')).toBeInTheDocument();
    });
    // Warning banner present
    expect(screen.getByRole('alert')).toHaveTextContent(/copy now/i);

    // The password MUST NOT appear in the leases table
    const tables = screen.getAllByRole('table');
    for (const t of tables) {
      expect(t.textContent).not.toContain('ONE_TIME_DB_PASSWORD_xyz');
    }
  });

  it('dismissing the SecretOnceModal clears the password from the DOM', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);
    renderDynamicSecrets();
    await selectProject();

    fireEvent.click(screen.getByRole('button', { name: /issue creds/i }));
    await waitFor(() => screen.getByRole('button', { name: /^issue$/i }));
    fireEvent.click(screen.getByRole('button', { name: /^issue$/i }));

    await waitFor(() => {
      expect(screen.getByText('ONE_TIME_DB_PASSWORD_xyz')).toBeInTheDocument();
    });

    // Dismiss the modal
    fireEvent.click(screen.getByRole('button', { name: /done/i }));

    await waitFor(() => {
      expect(screen.queryByText('ONE_TIME_DB_PASSWORD_xyz')).not.toBeInTheDocument();
    });
  });

  it('an invalid TTL shows an inline error and does NOT call issueCreds', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);
    renderDynamicSecrets();
    await selectProject();

    fireEvent.click(screen.getByRole('button', { name: /issue creds/i }));
    await waitFor(() => screen.getByRole('button', { name: /^issue$/i }));

    // Enter an invalid TTL
    fireEvent.change(screen.getByLabelText(/ttl/i), { target: { value: '-5' } });
    fireEvent.click(screen.getByRole('button', { name: /^issue$/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/positive integer/i);
    });
    expect(client.issueCreds).not.toHaveBeenCalled();
    // No SecretOnceModal appeared
    expect(screen.queryByText('ONE_TIME_DB_PASSWORD_xyz')).not.toBeInTheDocument();
  });

  it('revoke lease flow: confirm dialog appears and revokeLease is called', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);
    renderDynamicSecrets();
    await selectProject();

    await waitFor(() => screen.getByText('db_user_existing'));
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }));

    // Confirm dialog appears; click the confirm button
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    const confirmBtn = screen.getAllByRole('button', { name: 'Revoke' }).at(-1)!;
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(client.revokeLease).toHaveBeenCalledWith('alpha', 'lease-1');
    });
  });

  it('shows insufficient permissions on 403 from providers fetch', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient({
      listProviders: vi.fn().mockRejectedValue(new apiModule.ApiError(403, 'forbidden')),
      listLeases: vi.fn().mockRejectedValue(new apiModule.ApiError(403, 'forbidden')),
    }));
    renderDynamicSecrets();

    await waitFor(() => screen.getByRole('option', { name: 'alpha' }));
    fireEvent.change(screen.getByRole('combobox', { name: /project/i }), {
      target: { value: 'alpha' },
    });

    await waitFor(() => {
      expect(screen.getByText(/insufficient permissions/i)).toBeInTheDocument();
    });
  });
});
