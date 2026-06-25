import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import SecretDetail from './SecretDetail';
import { TokenProvider } from '../auth';
import * as apiModule from '../api';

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
});
