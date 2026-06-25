import type {
  ProjectDto,
  EnvironmentDto,
  FolderDto,
  SecretListItem,
  SecretVersionMetaDto,
  AuditEventDto,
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

  private async request<T>(method: string, path: string): Promise<T> {
    const res = await fetch(path, {
      method,
      headers: {
        Authorization: `Bearer ${this.token}`,
        Accept: 'application/json',
      },
    });

    if (!res.ok) {
      let message: string;
      if (res.status === 401 || res.status === 403) {
        message = 'Unauthorized: token invalid or expired';
      } else {
        let body = '';
        try {
          const json = await res.json() as { detail?: string; title?: string };
          body = json.detail ?? json.title ?? '';
        } catch {
          try {
            body = await res.text();
          } catch {
            // ignore
          }
        }
        message = body || `HTTP ${res.status}`;
      }
      throw new ApiError(res.status, message);
    }

    return res.json() as Promise<T>;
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
}
