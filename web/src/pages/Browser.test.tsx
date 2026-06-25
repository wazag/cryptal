import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import Browser from './Browser';
import { TokenProvider } from '../auth';
import * as apiModule from '../api';

vi.mock('../api', async (importOriginal) => {
  const actual = await importOriginal<typeof apiModule>();
  return { ...actual, ApiClient: vi.fn() };
});

function renderBrowser(project = 'myproj', env = 'prod', splatPath = '') {
  const MockedApiClient = vi.mocked(apiModule.ApiClient);
  return {
    MockedApiClient,
    ...render(
      <TokenProvider>
        <MemoryRouter initialEntries={[`/p/${project}/e/${env}/${splatPath}`]}>
          <Routes>
            <Route
              path="/p/:project/e/:env/*"
              element={<Browser project={project} env={env} />}
            />
          </Routes>
        </MemoryRouter>
      </TokenProvider>,
    ),
  };
}

function makeClient(overrides: Partial<apiModule.ApiClient> = {}): apiModule.ApiClient {
  return {
    listFolders: vi.fn().mockResolvedValue([]),
    listSecrets: vi.fn().mockResolvedValue([]),
    putSecret: vi.fn().mockResolvedValue(undefined),
    createFolder: vi.fn().mockResolvedValue(undefined),
    deleteSecret: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  } as unknown as apiModule.ApiClient;
}

describe('Browser', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders New secret and New folder buttons', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient());
    renderBrowser();
    await waitFor(() => screen.getByRole('button', { name: /new secret/i }));
    expect(screen.getByRole('button', { name: /new folder/i })).toBeInTheDocument();
  });

  it('New secret → submit calls putSecret and refetches', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);

    renderBrowser();
    await waitFor(() => screen.getByRole('button', { name: /new secret/i }));
    fireEvent.click(screen.getByRole('button', { name: /new secret/i }));

    await waitFor(() => screen.getByRole('dialog'));
    fireEvent.change(screen.getByLabelText(/^name/i), { target: { value: 'testsecret' } });
    fireEvent.change(screen.getByLabelText(/^value/i), { target: { value: 'testval' } });
    fireEvent.click(screen.getByRole('button', { name: /create/i }));

    await waitFor(() => {
      expect(client.putSecret).toHaveBeenCalledWith('myproj', 'prod', '/', 'testsecret', 'testval');
    });
    // listSecrets should be called again (refetch).
    await waitFor(() => {
      expect(client.listSecrets).toHaveBeenCalledTimes(2);
    });
  });

  it('New folder → submit calls createFolder and refetches', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);

    renderBrowser();
    await waitFor(() => screen.getByRole('button', { name: /new folder/i }));
    fireEvent.click(screen.getByRole('button', { name: /new folder/i }));

    await waitFor(() => screen.getByRole('dialog'));
    fireEvent.change(screen.getByLabelText(/folder name/i), { target: { value: 'myfolder' } });
    fireEvent.click(screen.getByRole('button', { name: /create/i }));

    await waitFor(() => {
      expect(client.createFolder).toHaveBeenCalledWith('myproj', 'prod', '/', 'myfolder');
    });
    // Listing should be refetched after folder creation.
    await waitFor(() => {
      expect(client.listFolders).toHaveBeenCalledTimes(2);
    });
  });

  it('Delete secret → confirm → calls deleteSecret and refetches', async () => {
    const secret = {
      id: 's1', name: 'todelete', path: '/', folder_id: 'f1',
      current_version: 1, created_at: 0, updated_at: 0, value: '',
    };
    const client = makeClient({
      listSecrets: vi.fn().mockResolvedValue([secret]),
    });
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);

    renderBrowser();
    await waitFor(() => screen.getByRole('button', { name: /delete secret todelete/i }));
    fireEvent.click(screen.getByRole('button', { name: /delete secret todelete/i }));

    await waitFor(() => screen.getByRole('dialog'));
    // Click the danger "Delete" confirm button.
    const deleteBtn = screen.getAllByRole('button', { name: /delete/i }).find(
      (b) => b.className.includes('btn-danger'),
    );
    expect(deleteBtn).toBeTruthy();
    fireEvent.click(deleteBtn!);

    await waitFor(() => {
      expect(client.deleteSecret).toHaveBeenCalledWith('myproj', 'prod', '/', 'todelete');
    });
    // listSecrets called again for refetch.
    await waitFor(() => expect(client.listSecrets).toHaveBeenCalledTimes(2));
  });

  it('Delete secret → cancel → does NOT call deleteSecret', async () => {
    const secret = {
      id: 's1', name: 'keep', path: '/', folder_id: 'f1',
      current_version: 1, created_at: 0, updated_at: 0, value: '',
    };
    const client = makeClient({ listSecrets: vi.fn().mockResolvedValue([secret]) });
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);

    renderBrowser();
    await waitFor(() => screen.getByRole('button', { name: /delete secret keep/i }));
    fireEvent.click(screen.getByRole('button', { name: /delete secret keep/i }));

    await waitFor(() => screen.getByRole('dialog'));
    fireEvent.click(screen.getByRole('button', { name: /cancel/i }));

    expect(client.deleteSecret).not.toHaveBeenCalled();
  });
});
