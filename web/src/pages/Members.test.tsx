import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import Members from './Members';
import { TokenProvider } from '../auth';
import * as apiModule from '../api';
import type { ProjectDto, RoleAssignmentDto } from '../types';

vi.mock('../api', async (importOriginal) => {
  const actual = await importOriginal<typeof apiModule>();
  return { ...actual, ApiClient: vi.fn() };
});

const PROJECTS: ProjectDto[] = [
  { id: 'p1', slug: 'alpha', name: 'Alpha', created_at: 0, updated_at: 0 },
  { id: 'p2', slug: 'beta', name: 'Beta', created_at: 0, updated_at: 0 },
];

const INSTANCE_MEMBERS: RoleAssignmentDto[] = [
  { id: 'm1', identity_id: 'id-admin', project: null, role: 'admin', created_at: 1700000000000 },
];

const ALPHA_MEMBERS: RoleAssignmentDto[] = [
  { id: 'm2', identity_id: 'id-dev', project: 'alpha', role: 'developer', created_at: 1700000001000 },
];

function makeClient(overrides: Partial<apiModule.ApiClient> = {}): apiModule.ApiClient {
  return {
    listProjects: vi.fn().mockResolvedValue(PROJECTS),
    listMembers: vi.fn().mockImplementation((project?: string) => {
      return Promise.resolve(project === 'alpha' ? ALPHA_MEMBERS : INSTANCE_MEMBERS);
    }),
    ...overrides,
  } as unknown as apiModule.ApiClient;
}

function renderMembers() {
  return render(
    <TokenProvider>
      <MemoryRouter>
        <Members />
      </MemoryRouter>
    </TokenProvider>,
  );
}

describe('Members page', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('initially queries /v1/members (instance scope) and shows results', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);

    renderMembers();

    await waitFor(() => {
      expect(screen.getByText('id-admin')).toBeInTheDocument();
    });
    expect(client.listMembers).toHaveBeenCalledWith(undefined);
  });

  it('scope selector shows instance + project options once projects load', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient());

    renderMembers();

    // Wait for projects to load into the select
    await waitFor(() => {
      expect(screen.getByRole('option', { name: /alpha/ })).toBeInTheDocument();
    });
    expect(screen.getByRole('option', { name: /instance/i })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: /beta/ })).toBeInTheDocument();
  });

  it('switching scope to a project calls listMembers with project slug', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);

    renderMembers();

    // Wait for projects to populate the selector
    await waitFor(() => screen.getByRole('option', { name: /alpha/ }));

    // Change scope to 'alpha'
    fireEvent.change(screen.getByRole('combobox', { name: /scope/i }), {
      target: { value: 'alpha' },
    });

    await waitFor(() => {
      expect(screen.getByText('id-dev')).toBeInTheDocument();
    });
    expect(client.listMembers).toHaveBeenCalledWith('alpha');
  });

  it('shows insufficient permissions message on 403', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient({
      listMembers: vi.fn().mockRejectedValue(
        new apiModule.ApiError(403, 'forbidden'),
      ),
    }));

    renderMembers();

    await waitFor(() => {
      expect(screen.getByText(/insufficient permissions/i)).toBeInTheDocument();
    });
  });
});
