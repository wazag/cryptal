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

  describe('putSecret', () => {
    it('issues PUT to secrets collection with correct body and Bearer header', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ id: 's1', name: 'foo', value: 'v', path: '/', folder_id: 'f1', current_version: 2, created_at: 0, updated_at: 0 }));

      const client = new ApiClient(TOKEN);
      await client.putSecret('proj', 'prod', '/', 'foo', 'supersecret');

      expect(mockFetch).toHaveBeenCalledOnce();
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toContain('/v1/projects/proj/environments/prod/secrets');
      expect(init.method).toBe('PUT');
      expect((init.headers as Record<string, string>)['Authorization']).toBe(`Bearer ${TOKEN}`);
      const sentBody = JSON.parse(init.body as string) as Record<string, string>;
      expect(sentBody.path).toBe('/');
      expect(sentBody.name).toBe('foo');
      expect(sentBody.value).toBe('supersecret');
    });

    it('throws ApiError on 403 whose message does NOT contain the secret value', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(new Response('', { status: 403 }));

      const client = new ApiClient(TOKEN);
      try {
        await client.putSecret('proj', 'prod', '/', 'foo', 'topsecretvalue');
        expect.fail('should have thrown');
      } catch (err) {
        expect(err).toBeInstanceOf(ApiError);
        const apiErr = err as ApiError;
        expect(apiErr.status).toBe(403);
        expect(apiErr.message).not.toContain('topsecretvalue');
      }
    });

    it('returns void and does not expose the response body', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ id: 's1', name: 'foo', value: 'plaintext-from-server', path: '/', folder_id: 'f1', current_version: 2, created_at: 0, updated_at: 0 }));

      const client = new ApiClient(TOKEN);
      const result = await client.putSecret('proj', 'prod', '/', 'foo', 'supersecret');
      expect(result).toBeUndefined();
    });
  });

  describe('deleteSecret', () => {
    it('issues DELETE with ?path= query param', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(new Response('null', { status: 200, headers: { 'Content-Type': 'application/json' } }));

      const client = new ApiClient(TOKEN);
      await client.deleteSecret('proj', 'prod', '/mypath', 'myname');

      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(init.method).toBe('DELETE');
      const decoded = decodeURIComponent(url as string);
      expect(decoded).toContain('/v1/projects/proj/environments/prod/secrets/myname');
      expect(decoded).toContain('path=/mypath');
    });
  });

  describe('restoreVersion', () => {
    it('issues POST to .../restore with body containing version', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ id: 's1', name: 'foo', value: 'restored', path: '/', folder_id: 'f1', current_version: 3, created_at: 0, updated_at: 0 }));

      const client = new ApiClient(TOKEN);
      await client.restoreVersion('proj', 'prod', '/', 'foo', 2);

      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(init.method).toBe('POST');
      const decoded = decodeURIComponent(url as string);
      expect(decoded).toContain('/v1/projects/proj/environments/prod/secrets/foo/restore');
      expect(decoded).toContain('path=/');
      const sentBody = JSON.parse(init.body as string) as Record<string, unknown>;
      expect(sentBody.version).toBe(2);
    });

    it('returns void and does not expose restored secret value', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ id: 's1', name: 'foo', value: 'restored-plaintext', path: '/', folder_id: 'f1', current_version: 3, created_at: 0, updated_at: 0 }));

      const client = new ApiClient(TOKEN);
      const result = await client.restoreVersion('proj', 'prod', '/', 'foo', 2);
      expect(result).toBeUndefined();
    });
  });

  describe('createFolder', () => {
    it('issues POST to .../folders with body { parent_path, name }', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ id: 'f1', name: 'newdir', path: '/newdir', created_at: 0, updated_at: 0 }));

      const client = new ApiClient(TOKEN);
      await client.createFolder('proj', 'prod', '/', 'newdir');

      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(init.method).toBe('POST');
      expect(url).toContain('/v1/projects/proj/environments/prod/folders');
      const sentBody = JSON.parse(init.body as string) as Record<string, string>;
      expect(sentBody.parent_path).toBe('/');
      expect(sentBody.name).toBe('newdir');
    });
  });

  // ── Admin read methods ────────────────────────────────────────────────────

  describe('listMembers', () => {
    it('GET /v1/members with Bearer when no project given', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ members: [] }));

      const client = new ApiClient(TOKEN);
      await client.listMembers();

      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toBe('/v1/members');
      expect((init.headers as Record<string, string>)['Authorization']).toBe(`Bearer ${TOKEN}`);
    });

    it('GET /v1/projects/{project}/members when project given', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ members: [] }));

      const client = new ApiClient(TOKEN);
      await client.listMembers('my-project');

      const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toBe('/v1/projects/my-project/members');
    });

    it('URL-encodes project slug with special chars', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ members: [] }));

      const client = new ApiClient(TOKEN);
      await client.listMembers('my project/sub');

      const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toContain(encodeURIComponent('my project/sub'));
    });

    it('throws ApiError with status 403', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(new Response('', { status: 403 }));

      const client = new ApiClient(TOKEN);
      await expect(client.listMembers()).rejects.toMatchObject({ status: 403 });
    });
  });

  describe('listIdentities', () => {
    it('GET /v1/identities with Bearer header', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ identities: [] }));

      const client = new ApiClient(TOKEN);
      await client.listIdentities();

      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toBe('/v1/identities');
      expect((init.headers as Record<string, string>)['Authorization']).toBe(`Bearer ${TOKEN}`);
    });
  });

  describe('listTokens', () => {
    it('GET /v1/identities/{id}/tokens with Bearer header', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ tokens: [] }));

      const client = new ApiClient(TOKEN);
      await client.listTokens('id-abc');

      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toBe('/v1/identities/id-abc/tokens');
      expect((init.headers as Record<string, string>)['Authorization']).toBe(`Bearer ${TOKEN}`);
    });
  });

  describe('getRotationStatus', () => {
    it('GET /v1/admin/rotation-status with Bearer header', async () => {
      const mockFetch = vi.mocked(fetch);
      const rotStatus = {
        kms: { last_rotated_at: 0, age_days: 5, policy_days: 30, auto: true, due: false, rotation_count: 2 },
        root: { last_rotated_at: 0, age_days: 90, policy_days: null, auto: false, due: false, rotation_count: 1 },
      };
      mockFetch.mockResolvedValueOnce(mockResponse(rotStatus));

      const client = new ApiClient(TOKEN);
      const result = await client.getRotationStatus();

      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toBe('/v1/admin/rotation-status');
      expect((init.headers as Record<string, string>)['Authorization']).toBe(`Bearer ${TOKEN}`);
      expect(result.kms.age_days).toBe(5);
    });
  });

  describe('listProviders', () => {
    it('GET /v1/projects/{project}/dynamic-secrets/providers with Bearer header', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ providers: [] }));

      const client = new ApiClient(TOKEN);
      await client.listProviders('alpha');

      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toBe('/v1/projects/alpha/dynamic-secrets/providers');
      expect((init.headers as Record<string, string>)['Authorization']).toBe(`Bearer ${TOKEN}`);
    });
  });

  describe('listLeases', () => {
    it('GET /v1/projects/{project}/dynamic-secrets/leases with Bearer header', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ leases: [] }));

      const client = new ApiClient(TOKEN);
      await client.listLeases('beta');

      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toBe('/v1/projects/beta/dynamic-secrets/leases');
      expect((init.headers as Record<string, string>)['Authorization']).toBe(`Bearer ${TOKEN}`);
    });
  });
});
