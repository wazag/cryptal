import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import Rotation from './Rotation';
import { TokenProvider } from '../auth';
import * as apiModule from '../api';

vi.mock('../api', async (importOriginal) => {
  const actual = await importOriginal<typeof apiModule>();
  return { ...actual, ApiClient: vi.fn() };
});

const ROTATION_STATUS = {
  kms: { last_rotated_at: 1700000000000, age_days: 5, policy_days: 30, auto: true, due: false, rotation_count: 2 },
  root: { last_rotated_at: 1700000000000, age_days: 90, policy_days: null, auto: false, due: false, rotation_count: 1 },
};

function makeClient(overrides: Partial<apiModule.ApiClient> = {}): apiModule.ApiClient {
  return {
    getRotationStatus: vi.fn().mockResolvedValue(ROTATION_STATUS),
    rotateKms: vi.fn().mockResolvedValue({ rotated_projects: 3 }),
    rotateRoot: vi.fn().mockResolvedValue({ persisted: true, new_root_key: null }),
    ...overrides,
  } as unknown as apiModule.ApiClient;
}

function renderRotation() {
  return render(
    <TokenProvider>
      <MemoryRouter>
        <Rotation />
      </MemoryRouter>
    </TokenProvider>,
  );
}

describe('Rotation page', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders rotation status table with kms and root rows', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient());
    renderRotation();
    await waitFor(() => {
      expect(screen.getByText('kms')).toBeInTheDocument();
      expect(screen.getByText('root')).toBeInTheDocument();
    });
  });

  it('Rotate KMS: clicking button opens confirm dialog', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);
    renderRotation();

    // Wait for the page to load, then click the page-level KMS button
    await waitFor(() => screen.getByText('kms'));
    const kmsBtn = screen.getByRole('button', { name: 'Rotate KMS key' });
    fireEvent.click(kmsBtn);

    // A dialog should appear
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    // The confirm button in the dialog should be present
    expect(screen.getByRole('button', { name: 'Rotate KMS' })).toBeInTheDocument();
  });

  it('Rotate KMS: confirms and calls rotateKms', async () => {
    const client = makeClient();
    vi.mocked(apiModule.ApiClient).mockImplementation(() => client);
    renderRotation();

    await waitFor(() => screen.getByText('kms'));
    fireEvent.click(screen.getByRole('button', { name: 'Rotate KMS key' }));
    fireEvent.click(screen.getByRole('button', { name: 'Rotate KMS' }));

    await waitFor(() => {
      expect(client.rotateKms).toHaveBeenCalled();
    });
  });

  it('Rotate KMS: shows status message after success (no secret modal)', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient());
    renderRotation();

    await waitFor(() => screen.getByText('kms'));
    fireEvent.click(screen.getByRole('button', { name: 'Rotate KMS key' }));
    fireEvent.click(screen.getByRole('button', { name: 'Rotate KMS' }));

    await waitFor(() => {
      expect(screen.getByText(/re-wrapped 3 project/i)).toBeInTheDocument();
    });
    // No SecretOnceModal should appear for KMS rotation
    expect(screen.queryByText(/copy now/i)).not.toBeInTheDocument();
  });

  it('Rotate root (persisted:true): shows status message, no SecretOnceModal', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient({
      rotateRoot: vi.fn().mockResolvedValue({ persisted: true, new_root_key: null }),
    }));
    renderRotation();

    await waitFor(() => screen.getByText('root'));
    fireEvent.click(screen.getByRole('button', { name: 'Rotate root key' }));
    // Confirm dialog: click the confirm button (also labeled "Rotate root key")
    const dialogConfirmBtn = screen.getAllByRole('button', { name: 'Rotate root key' }).at(-1)!;
    fireEvent.click(dialogConfirmBtn);

    await waitFor(() => {
      expect(screen.getByText(/root key rotated and persisted/i)).toBeInTheDocument();
    });
    // No one-time-secret modal
    expect(screen.queryByText(/copy now/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/save now/i)).not.toBeInTheDocument();
  });

  it('Rotate root (persisted:false): shows SecretOnceModal with new_root_key', async () => {
    const NEW_KEY = 'base64_ROOT_KEY_VALUE_ONE_TIME';
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient({
      rotateRoot: vi.fn().mockResolvedValue({ persisted: false, new_root_key: NEW_KEY }),
    }));
    renderRotation();

    await waitFor(() => screen.getByText('root'));
    fireEvent.click(screen.getByRole('button', { name: 'Rotate root key' }));
    const dialogConfirmBtn = screen.getAllByRole('button', { name: 'Rotate root key' }).at(-1)!;
    fireEvent.click(dialogConfirmBtn);

    await waitFor(() => {
      // SecretOnceModal must appear with the key value
      expect(screen.getByText(NEW_KEY)).toBeInTheDocument();
    });
    expect(screen.getByRole('alert')).toHaveTextContent(/copy now/i);
    // Modal title indicates urgency
    expect(screen.getByText(/save now/i)).toBeInTheDocument();
    // Extra context shown
    expect(screen.getByText(/CRYPTAL_ROOT_KEY/i)).toBeInTheDocument();
  });

  it('Rotate root (persisted:false): closing SecretOnceModal removes key from DOM', async () => {
    const NEW_KEY = 'base64_ROOT_KEY_VALUE_ONE_TIME';
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient({
      rotateRoot: vi.fn().mockResolvedValue({ persisted: false, new_root_key: NEW_KEY }),
    }));
    renderRotation();

    await waitFor(() => screen.getByText('root'));
    fireEvent.click(screen.getByRole('button', { name: 'Rotate root key' }));
    const dialogConfirmBtn = screen.getAllByRole('button', { name: 'Rotate root key' }).at(-1)!;
    fireEvent.click(dialogConfirmBtn);

    await waitFor(() => {
      expect(screen.getByText(NEW_KEY)).toBeInTheDocument();
    });

    // Dismiss the modal
    fireEvent.click(screen.getByRole('button', { name: /done/i }));

    // Key must no longer appear anywhere in the DOM
    await waitFor(() => {
      expect(screen.queryByText(NEW_KEY)).not.toBeInTheDocument();
    });
  });

  it('shows insufficient permissions on 403', async () => {
    vi.mocked(apiModule.ApiClient).mockImplementation(() => makeClient({
      getRotationStatus: vi.fn().mockRejectedValue(new apiModule.ApiError(403, 'forbidden')),
    }));
    renderRotation();
    await waitFor(() => {
      expect(screen.getByText(/insufficient permissions/i)).toBeInTheDocument();
    });
  });
});
