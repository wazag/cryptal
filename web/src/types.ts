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
  ts: number;        // epoch ms (i64 on wire)
  actor_id: string | null;
  action: string;
  project_id: string | null;
  environment_id: string | null;
  resource_path: string | null;
  metadata_json: string | null;
}

export interface ServerEvent {
  kind: string;
  project: string | null;
  env: string | null;
  path: string | null;
  name: string | null;
  ts: number;
}

// ── Admin DTOs (metadata only — no secret material) ──────────────────────────

export interface RoleAssignmentDto {
  id: string;
  identity_id: string;
  project: string | null;
  role: string;
  created_at: number;
}

export interface IdentityDto {
  id: string;
  name: string;
  kind: string;
  created_at: number;
}

export interface AccessTokenMetaDto {
  id: string;
  identity_id: string;
  scope: string[];
  expires_at: number | null;
  created_at: number;
  last_used_at: number | null;
}

export interface KeyRotationStatus {
  last_rotated_at: number;
  age_days: number;
  policy_days: number | null;
  auto: boolean;
  due: boolean;
  rotation_count: number;
}

export interface RotationStatusResponse {
  kms: KeyRotationStatus;
  root: KeyRotationStatus;
}

export interface ProviderConfigView {
  name: string;
  kind: string;
  default_ttl_secs: number;
  creation_sql: string;
  revocation_sql: string;
  created_at: number;
  updated_at: number;
}

export interface LeaseView {
  id: string;
  config_id: string;
  username: string;
  created_at: number;
  expires_at: number;
  revoked_at: number | null;
}

// ── Mutation response DTOs (3.C.2) ───────────────────────────────────────────

/** Returned by POST /v1/identities/{id}/tokens. `token` is one-time. */
export interface AccessTokenMintResponse {
  token: string;
  meta: AccessTokenMetaDto;
}

/** Returned by POST /v1/admin/rotate-kms-key. */
export interface RotateKmsResponse {
  rotated_projects: number;
}

/**
 * Returned by POST /v1/admin/rotate-root-key.
 * `new_root_key` is one-time and only present when `!persisted`.
 */
export interface RotateRootResponse {
  persisted: boolean;
  new_root_key: string | null;
}

/** Returned by POST .../providers/{name}/creds. `password` is one-time. */
export interface IssuedCredsResponse {
  username: string;
  password: string;
  expires_at: number;
}
