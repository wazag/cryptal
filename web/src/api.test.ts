import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { ApiClient, ApiError } from './api';

// Helper to build a minimal Response
function mockResponse(
  body: unknown,
  status = 200,
  contentType = 'application/json',
): Response {
  const json = JSON.stringify(body);
  return new Response(json, {
    status,
    headers: { 'Content-Type': contentType },
  });
}

describe('ApiClient', () => {
  const TOKEN = 'cryp_test_token_abc123';

  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn());
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('attaches Authorization Bearer header on every request', async () => {
    const mockFetch = vi.mocked(fetch);
    mockFetch.mockResolvedValueOnce(
      mockResponse({ projects: [] }),
    );

    const client = new ApiClient(TOKEN);
    await client.listProjects();

    expect(mockFetch).toHaveBeenCalledOnce();
    const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect((init.headers as Record<string, string>)['Authorization']).toBe(
      `Bearer ${TOKEN}`,
    );
  });

  it('returns parsed data on 200', async () => {
    const mockFetch = vi.mocked(fetch);
    const project = {
      id: 'p1',
      slug: 'my-project',
      name: 'My Project',
      created_at: 0,
      updated_at: 0,
    };
    mockFetch.mockResolvedValueOnce(mockResponse({ projects: [project] }));

    const client = new ApiClient(TOKEN);
    const result = await client.listProjects();

    expect(result).toHaveLength(1);
    expect(result[0].slug).toBe('my-project');
  });

  it('throws ApiError with status 401 on unauthorized', async () => {
    const mockFetch = vi.mocked(fetch);
    mockFetch.mockResolvedValueOnce(
      new Response('', { status: 401 }),
    );

    const client = new ApiClient(TOKEN);
    await expect(client.listProjects()).rejects.toMatchObject({
      status: 401,
    });
  });

  it('unauthorized ApiError message does not contain the token', async () => {
    const mockFetch = vi.mocked(fetch);
    mockFetch.mockResolvedValueOnce(new Response('', { status: 401 }));

    const client = new ApiClient(TOKEN);
    try {
      await client.listProjects();
      expect.fail('should have thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      const apiErr = err as ApiError;
      expect(apiErr.message).not.toContain(TOKEN);
    }
  });

  it('401 error message says "unauthorized"', async () => {
    const mockFetch = vi.mocked(fetch);
    mockFetch.mockResolvedValueOnce(new Response('', { status: 401 }));

    const client = new ApiClient(TOKEN);
    await expect(client.listProjects()).rejects.toMatchObject({
      status: 401,
      message: expect.stringMatching(/unauthorized|invalid|expired/i),
    });
  });

  it('listSecrets URL contains mask=true', async () => {
    const mockFetch = vi.mocked(fetch);
    mockFetch.mockResolvedValueOnce(mockResponse({ secrets: [] }));

    const client = new ApiClient(TOKEN);
    await client.listSecrets('proj', 'prod', '/');

    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('mask=true');
  });

  it('listSecrets URL does NOT contain mask=false', async () => {
    const mockFetch = vi.mocked(fetch);
    mockFetch.mockResolvedValueOnce(mockResponse({ secrets: [] }));

    const client = new ApiClient(TOKEN);
    await client.listSecrets('proj', 'prod', '/');

    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).not.toContain('mask=false');
  });

  it('non-401 error includes HTTP status in message', async () => {
    const mockFetch = vi.mocked(fetch);
    mockFetch.mockResolvedValueOnce(new Response('server error', { status: 500 }));

    const client = new ApiClient(TOKEN);
    await expect(client.listProjects()).rejects.toSatisfy((err: unknown) => {
      return err instanceof ApiError && err.status === 500;
    });
  });

  it('listFolders includes path query param', async () => {
    const mockFetch = vi.mocked(fetch);
    mockFetch.mockResolvedValueOnce(mockResponse({ folders: [] }));

    const client = new ApiClient(TOKEN);
    await client.listFolders('myproject', 'staging', '/secrets/db');

    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    // URLSearchParams percent-encodes slashes; decode before asserting.
    const decoded = decodeURIComponent(url as string);
    expect(decoded).toContain('path=');
    expect(decoded).toContain('/secrets/db');
  });
});
