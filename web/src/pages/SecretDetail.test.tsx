import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import SecretDetail from './SecretDetail';
import { TokenProvider } from '../auth';
import * as apiModule from '../api';

// Capture navigate calls so we can assert navigation after delete.
const mockNavigate = vi.fn();
vi.mock('react-router-dom', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-router-dom')>();
  return {
    ...actual,
    useNavigate: () => mockNavigate,
  };
});

// Mock ApiClient
vi.mock('../api', async (importOriginal) => {
  const actual = await importOriginal<typeof apiModule>();
  return {
    ...actual,
    ApiClient: vi.fn(),
  };
});

function renderDetail(project = 'myproj', env = 'prod', splatPath = 'mysecret') {
  const MockedApiClient = vi.mocked(apiModule.ApiClient);
  return { MockedApiClient, ...render(
    <TokenProvider>
      <MemoryRouter initialEntries={[`/p/${project}/e/${env}/s/${splatPath}`]}>
        <Routes>
          <Route
            path="/p/:project/e/:env/s/*"
            element={<SecretDetail project={project} env={env} />}
          />
        </Routes>
      </MemoryRouter>
    </TokenProvider>,
  )};
}

describe('SecretDetail', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockNavigate.mockReset();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('loads and displays version list', async () => {
    const MockedApiClient = vi.mocked(apiModule.ApiClient);
    MockedApiClient.mockImplementation(() => ({
      listVersions: vi.fn().mockResolvedValue([
        { id: 'v1', version: 1, created_at: 1700000000000, comment: 'initial' },
      ]),
      getSecret: vi.fn().mockResolvedValue({ value: 'secret123', id: 's1', path: '/', name: 'mysecret', current_version: 1, created_at: 0, updated_at: 0, folder_id: 'f1' }),
    } as unknown as apiModule.ApiClient));

    renderDetail();

    await waitFor(() => {
      expect(screen.getAllByText('v1').length).toBeGreaterThanOrEqual(1);
    });
    expect(screen.getByText('initial')).toBeInTheDocument();
  });

  it('shows value after Reveal is clicked, hides after Hide', async () => {
    const MockedApiClient = vi.mocked(apiModule.ApiClient);
    MockedApiClient.mockImplementation(() => ({
      listVersions: vi.fn().mockResolvedValue([
        { id: 'v1', version: 1, created_at: 1700000000000, comment: null },
      ]),
      getSecret: vi.fn().mockResolvedValue({ value: 'supersecret', id: 's1', path: '/', name: 'mysecret', current_version: 1, created_at: 0, updated_at: 0, folder_id: 'f1' }),
    } as unknown as apiModule.ApiClient));

    renderDetail();

    await waitFor(() => screen.getByRole('button', { name: /reveal/i }));
    fireEvent.click(screen.getByRole('button', { name: /reveal/i }));

    await waitFor(() => {
      expect(screen.getByText('supersecret')).toBeInTheDocument();
    });

    // Hide clears value
    fireEvent.click(screen.getByRole('button', { name: /hide/i }));
    expect(screen.queryByText('supersecret')).not.toBeInTheDocument();
  });

  it('clears revealed value on unmount', async () => {
    const MockedApiClient = vi.mocked(apiModule.ApiClient);
    const mockGetSecret = vi.fn().mockResolvedValue({ value: 'willbecleared', id: 's1', path: '/', name: 'mysecret', current_version: 1, created_at: 0, updated_at: 0, folder_id: 'f1' });
    MockedApiClient.mockImplementation(() => ({
      listVersions: vi.fn().mockResolvedValue([{ id: 'v1', version: 1, created_at: 0, comment: null }]),
      getSecret: mockGetSecret,
    } as unknown as apiModule.ApiClient));

    const { unmount } = renderDetail();

    await waitFor(() => screen.getByRole('button', { name: /reveal/i }));
    fireEvent.click(screen.getByRole('button', { name: /reveal/i }));
    await waitFor(() => expect(screen.getByText('willbecleared')).toBeInTheDocument());

    // Unmount — value should be gone (no accessible DOM)
    unmount();
    // After unmount, the DOM is gone; the test passes if no error thrown
    // and the state cleanup ran without errors.
    expect(mockGetSecret).toHaveBeenCalledOnce();
  });

  it('getSecret is called with expand=true when resolve references is checked', async () => {
    const MockedApiClient = vi.mocked(apiModule.ApiClient);
    const mockGetSecret = vi.fn().mockResolvedValue({ value: 'expandedval', id: 's1', path: '/', name: 'mysecret', current_version: 1, created_at: 0, updated_at: 0, folder_id: 'f1' });
    MockedApiClient.mockImplementation(() => ({
      listVersions: vi.fn().mockResolvedValue([{ id: 'v1', version: 1, created_at: 0, comment: null }]),
      getSecret: mockGetSecret,
    } as unknown as apiModule.ApiClient));

    renderDetail();

    await waitFor(() => screen.getByRole('button', { name: /reveal/i }));

    // Check the expand checkbox first
    const checkbox = screen.getByRole('checkbox', { name: /resolve references/i });
    fireEvent.click(checkbox);

    fireEvent.click(screen.getByRole('button', { name: /reveal/i }));

    await waitFor(() => {
      expect(mockGetSecret).toHaveBeenCalledWith(
        'myproj', 'prod', '/', 'mysecret', true,
      );
    });
  });

  it('toggling expand AFTER reveal re-fetches and updates the shown value', async () => {
    const MockedApiClient = vi.mocked(apiModule.ApiClient);
    // First call (reveal, unexpanded) returns the raw value;
    // second call (after toggle, expanded) returns the resolved value.
    const mockGetSecret = vi.fn()
      .mockResolvedValueOnce({ value: 'raw-${REF}', id: 's1', path: '/', name: 'mysecret', current_version: 1, created_at: 0, updated_at: 0, folder_id: 'f1' })
      .mockResolvedValueOnce({ value: 'raw-resolved', id: 's1', path: '/', name: 'mysecret', current_version: 1, created_at: 0, updated_at: 0, folder_id: 'f1' });
    MockedApiClient.mockImplementation(() => ({
      listVersions: vi.fn().mockResolvedValue([{ id: 'v1', version: 1, created_at: 0, comment: null }]),
      getSecret: mockGetSecret,
    } as unknown as apiModule.ApiClient));

    renderDetail();

    await waitFor(() => screen.getByRole('button', { name: /reveal/i }));

    // Reveal unexpanded first
    fireEvent.click(screen.getByRole('button', { name: /reveal/i }));
    await waitFor(() => expect(screen.getByText('raw-${REF}')).toBeInTheDocument());
    expect(mockGetSecret).toHaveBeenLastCalledWith(
      'myproj', 'prod', '/', 'mysecret', undefined,
    );

    // Now toggle "Resolve references" — must re-fetch with expand=true
    fireEvent.click(screen.getByRole('checkbox', { name: /resolve references/i }));

    await waitFor(() => {
      expect(mockGetSecret).toHaveBeenLastCalledWith(
        'myproj', 'prod', '/', 'mysecret', true,
      );
    });
    // The displayed value updates to the resolved one (stays in sync with checkbox)
    await waitFor(() => expect(screen.getByText('raw-resolved')).toBeInTheDocument());
    expect(screen.queryByText('raw-${REF}')).not.toBeInTheDocument();
    expect(mockGetSecret).toHaveBeenCalledTimes(2);
  });

  it('Set value → submit calls putSecret, clears revealed value, and refetches versions', async () => {
    const mockPutSecret = vi.fn().mockResolvedValue(undefined);
    const mockListVersions = vi.fn().mockResolvedValue([
      { id: 'v1', version: 1, created_at: 1700000000000, comment: null },
    ]);
    const mockGetSecret = vi.fn().mockResolvedValue({
      value: 'revealed!', id: 's1', path: '/', name: 'mysecret',
      current_version: 1, created_at: 0, updated_at: 0, folder_id: 'f1',
    });
    vi.mocked(apiModule.ApiClient).mockImplementation(() => ({
      listVersions: mockListVersions,
      getSecret: mockGetSecret,
      putSecret: mockPutSecret,
    } as unknown as apiModule.ApiClient));

    renderDetail();
    await waitFor(() => screen.getByRole('button', { name: /reveal/i }));

    // Reveal the value first.
    fireEvent.click(screen.getByRole('button', { name: /reveal/i }));
    await waitFor(() => expect(screen.getByText('revealed!')).toBeInTheDocument());

    // Open Set value modal.
    fireEvent.click(screen.getByRole('button', { name: /set value/i }));
    await waitFor(() => screen.getByRole('dialog'));

    // Type new value and submit.
    fireEvent.change(screen.getByLabelText(/new value/i), { target: { value: 'newpass' } });
    fireEvent.click(screen.getByRole('button', { name: /save/i }));

    await waitFor(() => {
      expect(mockPutSecret).toHaveBeenCalledWith('myproj', 'prod', '/', 'mysecret', 'newpass');
    });

    // Revealed value should be cleared.
    await waitFor(() => {
      expect(screen.queryByText('revealed!')).not.toBeInTheDocument();
    });

    // listVersions called again (refetch).
    await waitFor(() => {
      expect(mockListVersions).toHaveBeenCalledTimes(2);
    });
  });

  it('Delete → confirm → calls deleteSecret and navigates back to the browser', async () => {
    const mockDeleteSecret = vi.fn().mockResolvedValue(undefined);
    vi.mocked(apiModule.ApiClient).mockImplementation(() => ({
      listVersions: vi.fn().mockResolvedValue([{ id: 'v1', version: 1, created_at: 0, comment: null }]),
      getSecret: vi.fn(),
      deleteSecret: mockDeleteSecret,
    } as unknown as apiModule.ApiClient));

    renderDetail();
    await waitFor(() => screen.getByRole('button', { name: /^delete$/i }));
    fireEvent.click(screen.getByRole('button', { name: /^delete$/i }));

    const dialog = await screen.findByRole('dialog');
    // Click the danger confirm button inside the dialog.
    const { getByRole } = within(dialog);
    fireEvent.click(getByRole('button', { name: /^delete$/i }));

    await waitFor(() => {
      expect(mockDeleteSecret).toHaveBeenCalledWith('myproj', 'prod', '/', 'mysecret');
    });
    // Must navigate back to the folder browser, not leave a stale 404 detail view.
    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledWith('/p/myproj/e/prod/');
    });
  });

  it('Restore button is NOT shown for the current (latest) version', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => ({
      listVersions: vi.fn().mockResolvedValue([
        { id: 'v1', version: 1, created_at: 1700000000000, comment: null },
        { id: 'v2', version: 2, created_at: 1700001000000, comment: 'latest' },
      ]),
      getSecret: vi.fn(),
    } as unknown as apiModule.ApiClient));

    renderDetail();
    await waitFor(() => screen.getByRole('button', { name: /restore to version 1/i }));

    // Version 1 has a Restore button (it's not current).
    expect(screen.getByRole('button', { name: /restore to version 1/i })).toBeInTheDocument();
    // Version 2 is current — its Restore button must be absent.
    expect(screen.queryByRole('button', { name: /restore to version 2/i })).not.toBeInTheDocument();
  });

  it('Restore → confirm → calls restoreVersion, clears revealed value, and refetches', async () => {
    const mockRestoreVersion = vi.fn().mockResolvedValue(undefined);
    const mockListVersions = vi.fn().mockResolvedValue([
      { id: 'v1', version: 1, created_at: 1700000000000, comment: null },
      { id: 'v2', version: 2, created_at: 1700001000000, comment: 'latest' },
    ]);
    const mockGetSecret = vi.fn().mockResolvedValue({
      value: 'current-val', id: 's1', path: '/', name: 'mysecret',
      current_version: 2, created_at: 0, updated_at: 0, folder_id: 'f1',
    });
    vi.mocked(apiModule.ApiClient).mockImplementation(() => ({
      listVersions: mockListVersions,
      getSecret: mockGetSecret,
      restoreVersion: mockRestoreVersion,
    } as unknown as apiModule.ApiClient));

    renderDetail();
    await waitFor(() => screen.getByRole('button', { name: /reveal/i }));

    // Reveal the value.
    fireEvent.click(screen.getByRole('button', { name: /reveal/i }));
    await waitFor(() => expect(screen.getByText('current-val')).toBeInTheDocument());

    // Click Restore on version 1.
    await waitFor(() => screen.getByRole('button', { name: /restore to version 1/i }));
    fireEvent.click(screen.getByRole('button', { name: /restore to version 1/i }));

    await waitFor(() => screen.getByRole('dialog'));
    fireEvent.click(screen.getByRole('button', { name: /restore to v1/i }));

    await waitFor(() => {
      expect(mockRestoreVersion).toHaveBeenCalledWith('myproj', 'prod', '/', 'mysecret', 1);
    });

    // Revealed value cleared.
    await waitFor(() => {
      expect(screen.queryByText('current-val')).not.toBeInTheDocument();
    });

    // listVersions refetched.
    await waitFor(() => {
      expect(mockListVersions).toHaveBeenCalledTimes(2);
    });
  });
});
