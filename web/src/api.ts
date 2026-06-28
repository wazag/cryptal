import type {
  ProjectDto,
  EnvironmentDto,
  FolderDto,
  SecretListItem,
  SecretVersionMetaDto,
  AuditEventDto,
  RoleAssignmentDto,
  IdentityDto,
  AccessTokenMetaDto,
  RotationStatusResponse,
  ProviderConfigView,
  LeaseView,
  AccessTokenMintResponse,
  RotateKmsResponse,
  RotateRootResponse,
  IssuedCredsResponse,
} from './types';

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export class ApiClient {
  private readonly token: string;

  constructor(token: string) {
    this.token = token;
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.token}`,
      Accept: 'application/json',
    };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });

    if (!res.ok) {
      let message: string;
      if (res.status === 401) {
        message = 'Unauthorized: token invalid or expired';
      } else if (res.status === 403) {
        message = 'Insufficient permissions for this resource';
      } else {
        let bodyText = '';
        try {
          const json = await res.json() as { detail?: string; title?: string };
          bodyText = json.detail ?? json.title ?? '';
        } catch {
          try {
            bodyText = await res.text();
          } catch {
            // ignore
          }
        }
        message = bodyText || `HTTP ${res.status}`;
      }
      throw new ApiError(res.status, message);
    }

    // 204 No Content (and any other empty body) carries nothing to parse.
    // The void-returning mutations — delete/revoke — hit this path; calling
    // res.json() on an empty body throws a SyntaxError, so read text first and
    // only parse when non-empty.
    if (res.status === 204) {
      return undefined as T;
    }
    const text = await res.text();
    return (text ? (JSON.parse(text) as T) : (undefined as T));
  }

  async listProjects(): Promise<ProjectDto[]> {
    const data = await this.request<{ projects: ProjectDto[] }>('GET', '/v1/projects');
    return data.projects;
  }

  async listEnvironments(project: string): Promise<EnvironmentDto[]> {
    const data = await this.request<{ environments: EnvironmentDto[] }>(
      'GET',
      `/v1/projects/${encodeURIComponent(project)}/environments`,
    );
    return data.environments;
  }

  async listFolders(project: string, env: string, path: string): Promise<FolderDto[]> {
    const params = new URLSearchParams({ path });
    const data = await this.request<{ folders: FolderDto[] }>(
      'GET',
      `/v1/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(env)}/folders?${params}`,
    );
    return data.folders;
  }

  async listSecrets(project: string, env: string, path: string): Promise<SecretListItem[]> {
    const params = new URLSearchParams({ path, mask: 'true' });
    const data = await this.request<{ secrets: SecretListItem[] }>(
      'GET',
      `/v1/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(env)}/secrets?${params}`,
    );
    return data.secrets;
  }

  async getSecret(
    project: string,
    env: string,
    path: string,
    name: string,
    expand?: boolean,
  ): Promise<SecretListItem> {
    const params = new URLSearchParams({ path });
    if (expand) params.set('expand', 'true');
    return this.request<SecretListItem>(
      'GET',
      `/v1/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(env)}/secrets/${encodeURIComponent(name)}?${params}`,
    );
  }

  async listVersions(
    project: string,
    env: string,
    path: string,
    name: string,
  ): Promise<SecretVersionMetaDto[]> {
    const params = new URLSearchParams({ path });
    const data = await this.request<{ versions: SecretVersionMetaDto[] }>(
      'GET',
      `/v1/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(env)}/secrets/${encodeURIComponent(name)}/versions?${params}`,
    );
    return data.versions;
  }

  async listAudit(params: { limit?: number; offset?: number; project?: string }): Promise<AuditEventDto[]> {
    const qs = new URLSearchParams();
    if (params.limit !== undefined) qs.set('limit', String(params.limit));
    if (params.offset !== undefined) qs.set('offset', String(params.offset));
    if (params.project !== undefined) qs.set('project', params.project);
    const data = await this.request<{ events: AuditEventDto[] }>(
      'GET',
      `/v1/audit?${qs}`,
    );
    return data.events;
  }

  async listMembers(project?: string): Promise<RoleAssignmentDto[]> {
    const path = project !== undefined
      ? `/v1/projects/${encodeURIComponent(project)}/members`
      : '/v1/members';
    const data = await this.request<{ members: RoleAssignmentDto[] }>('GET', path);
    return data.members;
  }

  async listIdentities(): Promise<IdentityDto[]> {
    const data = await this.request<{ identities: IdentityDto[] }>('GET', '/v1/identities');
    return data.identities;
  }

  async listTokens(identityId: string): Promise<AccessTokenMetaDto[]> {
    const data = await this.request<{ tokens: AccessTokenMetaDto[] }>(
      'GET',
      `/v1/identities/${encodeURIComponent(identityId)}/tokens`,
    );
    return data.tokens;
  }

  async getRotationStatus(): Promise<RotationStatusResponse> {
    return this.request<RotationStatusResponse>('GET', '/v1/admin/rotation-status');
  }

  async listProviders(project: string): Promise<ProviderConfigView[]> {
    const data = await this.request<{ providers: ProviderConfigView[] }>(
      'GET',
      `/v1/projects/${encodeURIComponent(project)}/dynamic-secrets/providers`,
    );
    return data.providers;
  }

  async listLeases(project: string): Promise<LeaseView[]> {
    const data = await this.request<{ leases: LeaseView[] }>(
      'GET',
      `/v1/projects/${encodeURIComponent(project)}/dynamic-secrets/leases`,
    );
    return data.leases;
  }

  async putSecret(
    project: string,
    env: string,
    path: string,
    name: string,
    value: string,
    comment?: string,
  ): Promise<void> {
    const body: Record<string, string> = { path, name, value };
    if (comment !== undefined) body.comment = comment;
    await this.request<unknown>(
      'PUT',
      `/v1/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(env)}/secrets`,
      body,
    );
  }

  async createFolder(
    project: string,
    env: string,
    parentPath: string,
    name: string,
  ): Promise<void> {
    await this.request<unknown>(
      'POST',
      `/v1/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(env)}/folders`,
      { parent_path: parentPath, name },
    );
  }

  async deleteSecret(
    project: string,
    env: string,
    path: string,
    name: string,
  ): Promise<void> {
    const params = new URLSearchParams({ path });
    await this.request<unknown>(
      'DELETE',
      `/v1/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(env)}/secrets/${encodeURIComponent(name)}?${params}`,
    );
  }

  async restoreVersion(
    project: string,
    env: string,
    path: string,
    name: string,
    version: number,
    comment?: string,
  ): Promise<void> {
    const params = new URLSearchParams({ path });
    const body: Record<string, unknown> = { version };
    if (comment !== undefined) body.comment = comment;
    await this.request<unknown>(
      'POST',
      `/v1/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(env)}/secrets/${encodeURIComponent(name)}/restore?${params}`,
      body,
    );
  }

  // ── Admin mutations (3.C.2) ───────────────────────────────────────────────

  async assignMember(project: string | undefined, identityId: string, role: string): Promise<void> {
    const base = project !== undefined
      ? `/v1/projects/${encodeURIComponent(project)}`
      : '/v1';
    await this.request<unknown>('POST', `${base}/members`, { identity_id: identityId, role });
  }

  async removeMember(project: string | undefined, identityId: string, role: string): Promise<void> {
    const base = project !== undefined
      ? `/v1/projects/${encodeURIComponent(project)}`
      : '/v1';
    const params = new URLSearchParams({ role });
    await this.request<unknown>('DELETE', `${base}/members/${encodeURIComponent(identityId)}?${params}`);
  }

  async createIdentity(name: string, kind: string): Promise<void> {
    await this.request<unknown>('POST', '/v1/identities', { name, kind });
  }

  async deleteIdentity(id: string): Promise<void> {
    await this.request<unknown>('DELETE', `/v1/identities/${encodeURIComponent(id)}`);
  }

  async revokeToken(tokenId: string): Promise<void> {
    await this.request<unknown>('DELETE', `/v1/tokens/${encodeURIComponent(tokenId)}`);
  }

  async rotateKms(): Promise<RotateKmsResponse> {
    return this.request<RotateKmsResponse>('POST', '/v1/admin/rotate-kms-key');
  }

  async putProvider(
    project: string,
    name: string,
    kind: string,
    ttl: number,
    dsn: string,
    creationSql?: string,
    revocationSql?: string,
  ): Promise<void> {
    const body: Record<string, unknown> = { kind, default_ttl_secs: ttl, dsn };
    if (creationSql !== undefined) body.creation_sql = creationSql;
    if (revocationSql !== undefined) body.revocation_sql = revocationSql;
    await this.request<unknown>(
      'PUT',
      `/v1/projects/${encodeURIComponent(project)}/dynamic-secrets/providers/${encodeURIComponent(name)}`,
      body,
    );
  }

  async deleteProvider(project: string, name: string): Promise<void> {
    await this.request<unknown>(
      'DELETE',
      `/v1/projects/${encodeURIComponent(project)}/dynamic-secrets/providers/${encodeURIComponent(name)}`,
    );
  }

  async revokeLease(project: string, leaseId: string): Promise<void> {
    await this.request<unknown>(
      'POST',
      `/v1/projects/${encodeURIComponent(project)}/dynamic-secrets/leases/${encodeURIComponent(leaseId)}/revoke`,
    );
  }

  // ── One-time-secret-returning mutations (3.C.2) ───────────────────────────

  async mintToken(identityId: string, scope: string[], expiresAt: number | null): Promise<AccessTokenMintResponse> {
    const body: Record<string, unknown> = { scope };
    if (expiresAt !== null) body.expires_at = expiresAt;
    // Result is returned directly to the caller, which must route it only into SecretOnceModal.
    return this.request<AccessTokenMintResponse>(
      'POST',
      `/v1/identities/${encodeURIComponent(identityId)}/tokens`,
      body,
    );
  }

  async rotateRoot(): Promise<RotateRootResponse> {
    // Result is returned directly to the caller, which must route it only into SecretOnceModal.
    return this.request<RotateRootResponse>('POST', '/v1/admin/rotate-root-key');
  }

  async issueCreds(project: string, providerName: string, ttlSecs: number | null): Promise<IssuedCredsResponse> {
    const body: Record<string, unknown> = {};
    if (ttlSecs !== null) body.ttl_secs = ttlSecs;
    // Result is returned directly to the caller, which must route it only into SecretOnceModal.
    return this.request<IssuedCredsResponse>(
      'POST',
      `/v1/projects/${encodeURIComponent(project)}/dynamic-secrets/providers/${encodeURIComponent(providerName)}/creds`,
      body,
    );
  }
}
