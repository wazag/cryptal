// Mirror of cryptal-proto DTOs. Epoch fields are milliseconds (i64 on the wire).

export interface ProjectDto {
  id: string;
  slug: string;
  name: string;
  created_at: number;
  updated_at: number;
}

export interface EnvironmentDto {
  id: string;
  project_id: string;
  slug: string;
  name: string;
  position: number;
  created_at: number;
  updated_at: number;
}

export interface FolderDto {
  id: string;
  environment_id: string;
  parent_id: string | null;
  name: string;
  path: string;
  created_at: number;
  updated_at: number;
}

export interface SecretDto {
  id: string;
  folder_id: string;
  path: string;
  name: string;
  current_version: number;
  created_at: number;
  updated_at: number;
}

// list returns SecretWithValueDto but with mask=true `value` is "" — metadata only
export interface SecretListItem extends SecretDto {
  value: string;
  tags?: TagDto[];
  is_personal?: boolean;
}

export interface TagDto {
  id: string;
  name: string;
  color?: string | null;
}

export interface SecretVersionMetaDto {
  id: string;
  version: number;
  created_at: number;
  comment: string | null;
}

export interface AuditEventDto {
  id: string;
  [k: string]: unknown;
}

export interface ServerEvent {
  kind: string;
  project: string | null;
  env: string | null;
  path: string | null;
  name: string | null;
  ts: number;
}
