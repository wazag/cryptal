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

  it('resolves (does not throw) on a 204 No Content empty body — revoke/delete', async () => {
    const mockFetch = vi.mocked(fetch);
    // The daemon returns 204 with an empty body for revoke lease / delete provider /
    // delete secret etc. The client must NOT try to JSON-parse the empty body.
    mockFetch.mockResolvedValueOnce(new Response(null, { status: 204 }));

    const client = new ApiClient(TOKEN);
    await expect(
      client.revokeLease('demo', '01TESTLEASEID'),
    ).resolves.toBeUndefined();

    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(init.method).toBe('POST');
    expect(url).toContain('/dynamic-secrets/leases/01TESTLEASEID/revoke');
  });

  it('resolves on an empty 200 body without throwing', async () => {
    const mockFetch = vi.mocked(fetch);
    mockFetch.mockResolvedValueOnce(new Response('', { status: 200 }));

    const client = new ApiClient(TOKEN);
    await expect(
      client.deleteSecret('demo', 'prod', '/', 'API_KEY'),
    ).resolves.toBeUndefined();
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

  // ── Admin mutation methods (3.C.2) ────────────────────────────────────────

  describe('assignMember', () => {
    it('POST /v1/members (instance scope) with identity_id and role', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({}));
      const client = new ApiClient(TOKEN);
      await client.assignMember(undefined, 'id-abc', 'admin');
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toBe('/v1/members');
      expect(init.method).toBe('POST');
      const body = JSON.parse(init.body as string) as Record<string, string>;
      expect(body.identity_id).toBe('id-abc');
      expect(body.role).toBe('admin');
    });

    it('POST /v1/projects/{project}/members when project given', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({}));
      const client = new ApiClient(TOKEN);
      await client.assignMember('myproject', 'id-xyz', 'member');
      const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toBe('/v1/projects/myproject/members');
    });
  });

  describe('removeMember', () => {
    it('DELETE /v1/members/{id}?role= (instance scope)', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(new Response('null', { status: 200, headers: { 'Content-Type': 'application/json' } }));
      const client = new ApiClient(TOKEN);
      await client.removeMember(undefined, 'id-abc', 'admin');
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(init.method).toBe('DELETE');
      const decoded = decodeURIComponent(url as string);
      expect(decoded).toContain('/v1/members/id-abc');
      expect(decoded).toContain('role=admin');
    });

    it('DELETE /v1/projects/{project}/members/{id}?role= when project given', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(new Response('null', { status: 200, headers: { 'Content-Type': 'application/json' } }));
      const client = new ApiClient(TOKEN);
      await client.removeMember('myproject', 'id-xyz', 'viewer');
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(init.method).toBe('DELETE');
      const decoded = decodeURIComponent(url as string);
      expect(decoded).toContain('/v1/projects/myproject/members/id-xyz');
      expect(decoded).toContain('role=viewer');
    });
  });

  describe('createIdentity', () => {
    it('POST /v1/identities with name and kind', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({}));
      const client = new ApiClient(TOKEN);
      await client.createIdentity('alice', 'user');
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toBe('/v1/identities');
      expect(init.method).toBe('POST');
      const body = JSON.parse(init.body as string) as Record<string, string>;
      expect(body.name).toBe('alice');
      expect(body.kind).toBe('user');
    });
  });

  describe('deleteIdentity', () => {
    it('DELETE /v1/identities/{id}', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(new Response('null', { status: 200, headers: { 'Content-Type': 'application/json' } }));
      const client = new ApiClient(TOKEN);
      await client.deleteIdentity('id-abc');
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(init.method).toBe('DELETE');
      expect(url).toContain('/v1/identities/id-abc');
    });
  });

  describe('revokeToken', () => {
    it('DELETE /v1/tokens/{id}', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(new Response('null', { status: 200, headers: { 'Content-Type': 'application/json' } }));
      const client = new ApiClient(TOKEN);
      await client.revokeToken('tok-xyz');
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(init.method).toBe('DELETE');
      expect(url).toContain('/v1/tokens/tok-xyz');
    });
  });

  describe('rotateKms', () => {
    it('POST /v1/admin/rotate-kms-key and returns { rotated_projects }', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ rotated_projects: 3 }));
      const client = new ApiClient(TOKEN);
      const result = await client.rotateKms();
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toBe('/v1/admin/rotate-kms-key');
      expect(init.method).toBe('POST');
      expect(result.rotated_projects).toBe(3);
    });
  });

  describe('putProvider', () => {
    it('PUT to the provider path with correct body (no secret in ApiError)', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({}));
      const client = new ApiClient(TOKEN);
      await client.putProvider('proj', 'mypg', 'postgres', 3600, 'postgres://admin:secret@db/mydb');
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(init.method).toBe('PUT');
      expect(url).toContain('/v1/projects/proj/dynamic-secrets/providers/mypg');
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      expect(body.kind).toBe('postgres');
      expect(body.default_ttl_secs).toBe(3600);
      expect(body.dsn).toBe('postgres://admin:secret@db/mydb');
    });

    it('ApiError on 403 does NOT contain the DSN', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(new Response('', { status: 403 }));
      const client = new ApiClient(TOKEN);
      try {
        await client.putProvider('proj', 'pg', 'postgres', 3600, 'postgres://admin:TOP_SECRET_DSN@db/mydb');
        expect.fail('should have thrown');
      } catch (err) {
        expect(err).toBeInstanceOf(ApiError);
        const apiErr = err as ApiError;
        expect(apiErr.message).not.toContain('TOP_SECRET_DSN');
        expect(apiErr.status).toBe(403);
      }
    });
  });

  describe('deleteProvider', () => {
    it('DELETE /v1/projects/{project}/dynamic-secrets/providers/{name}', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(new Response('null', { status: 200, headers: { 'Content-Type': 'application/json' } }));
      const client = new ApiClient(TOKEN);
      await client.deleteProvider('proj', 'mypg');
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(init.method).toBe('DELETE');
      expect(url).toContain('/v1/projects/proj/dynamic-secrets/providers/mypg');
    });
  });

  describe('revokeLease', () => {
    it('POST /v1/projects/{project}/dynamic-secrets/leases/{id}/revoke', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({}));
      const client = new ApiClient(TOKEN);
      await client.revokeLease('proj', 'lease-123');
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(init.method).toBe('POST');
      expect(url).toContain('/v1/projects/proj/dynamic-secrets/leases/lease-123/revoke');
    });
  });

  // ── One-time-secret-returning mutations ───────────────────────────────────

  describe('mintToken', () => {
    it('POST /v1/identities/{id}/tokens with scope and expires_at', async () => {
      const mockFetch = vi.mocked(fetch);
      const mintResp = {
        token: 'cryp_ONE_TIME_TOKEN',
        meta: { id: 'tok-001', identity_id: 'id-abc', scope: ['secrets:read'], expires_at: null, created_at: 0, last_used_at: null },
      };
      mockFetch.mockResolvedValueOnce(mockResponse(mintResp));
      const client = new ApiClient(TOKEN);
      const result = await client.mintToken('id-abc', ['secrets:read'], null);
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toContain('/v1/identities/id-abc/tokens');
      expect(init.method).toBe('POST');
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      expect(body.scope).toEqual(['secrets:read']);
      // expires_at omitted when null
      expect(body.expires_at).toBeUndefined();
      // Returns the full response including the one-time token
      expect(result.token).toBe('cryp_ONE_TIME_TOKEN');
      expect(result.meta.id).toBe('tok-001');
    });

    it('includes expires_at when provided', async () => {
      const mockFetch = vi.mocked(fetch);
      const mintResp = {
        token: 'cryp_token_x',
        meta: { id: 'tok-002', identity_id: 'id-abc', scope: ['audit:read'], expires_at: 9999, created_at: 0, last_used_at: null },
      };
      mockFetch.mockResolvedValueOnce(mockResponse(mintResp));
      const client = new ApiClient(TOKEN);
      await client.mintToken('id-abc', ['audit:read'], 9999);
      const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      expect(body.expires_at).toBe(9999);
    });

    it('ApiError on non-2xx does NOT contain the minted token', async () => {
      const mockFetch = vi.mocked(fetch);
      // Server returns 500 — error message should not contain secret material
      mockFetch.mockResolvedValueOnce(new Response(JSON.stringify({ detail: 'internal error' }), {
        status: 500,
        headers: { 'Content-Type': 'application/json' },
      }));
      const client = new ApiClient(TOKEN);
      try {
        await client.mintToken('id-abc', ['secrets:read'], null);
        expect.fail('should have thrown');
      } catch (err) {
        expect(err).toBeInstanceOf(ApiError);
        const apiErr = err as ApiError;
        // The error message is from the server's 'detail' field — no token included
        expect(apiErr.message).toBe('internal error');
        expect(apiErr.message).not.toContain('cryp_');
      }
    });
  });

  describe('rotateRoot', () => {
    it('POST /v1/admin/rotate-root-key and returns { persisted, new_root_key }', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ persisted: false, new_root_key: 'base64_root_key_value' }));
      const client = new ApiClient(TOKEN);
      const result = await client.rotateRoot();
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toBe('/v1/admin/rotate-root-key');
      expect(init.method).toBe('POST');
      expect(result.persisted).toBe(false);
      expect(result.new_root_key).toBe('base64_root_key_value');
    });

    it('returns persisted:true and null new_root_key when file-backed', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ persisted: true, new_root_key: null }));
      const client = new ApiClient(TOKEN);
      const result = await client.rotateRoot();
      expect(result.persisted).toBe(true);
      expect(result.new_root_key).toBeNull();
    });
  });

  describe('issueCreds', () => {
    it('POST .../providers/{name}/creds and returns { username, password, expires_at }', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ username: 'db_user_abc', password: 'ONE_TIME_PASSWORD', expires_at: 9999999 }));
      const client = new ApiClient(TOKEN);
      const result = await client.issueCreds('myproject', 'mypg', null);
      const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(url).toContain('/v1/projects/myproject/dynamic-secrets/providers/mypg/creds');
      expect(init.method).toBe('POST');
      expect(result.username).toBe('db_user_abc');
      expect(result.password).toBe('ONE_TIME_PASSWORD');
      expect(result.expires_at).toBe(9999999);
    });

    it('omits ttl_secs from body when null', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ username: 'u', password: 'p', expires_at: 0 }));
      const client = new ApiClient(TOKEN);
      await client.issueCreds('proj', 'pg', null);
      const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      expect(body.ttl_secs).toBeUndefined();
    });

    it('includes ttl_secs when provided', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(mockResponse({ username: 'u', password: 'p', expires_at: 0 }));
      const client = new ApiClient(TOKEN);
      await client.issueCreds('proj', 'pg', 1800);
      const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      expect(body.ttl_secs).toBe(1800);
    });

    it('ApiError on non-2xx does NOT contain the issued password', async () => {
      const mockFetch = vi.mocked(fetch);
      mockFetch.mockResolvedValueOnce(new Response('', { status: 503 }));
      const client = new ApiClient(TOKEN);
      try {
        await client.issueCreds('proj', 'pg', null);
        expect.fail('should have thrown');
      } catch (err) {
        expect(err).toBeInstanceOf(ApiError);
        const apiErr = err as ApiError;
        // Error message never contains secret material (server didn't send a password)
        expect(apiErr.message).not.toContain('ONE_TIME_PASSWORD');
      }
    });
  });
});
