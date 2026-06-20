"""Type stub for the cryptal_rust native extension (pyo3).

All methods that return a single object return dict[str, Any].
All methods that return a list return list[dict[str, Any]].
"""

from typing import Any

class Client:
    def __new__(
        cls,
        socket_path: str | None = None,
        url: str | None = None,
        token: str | None = None,
        trust_cert_path: str | None = None,
        trust_fingerprint: str | None = None,
        trust_system_roots: bool = False,
    ) -> Client: ...

    # Projects
    def create_project(self, slug: str, name: str) -> dict[str, Any]: ...
    def get_project(self, slug: str) -> dict[str, Any]: ...
    def list_projects(self) -> list[dict[str, Any]]: ...
    def update_project(self, slug: str, new_name: str | None = None) -> dict[str, Any]: ...
    def delete_project(self, slug: str) -> None: ...

    # Environments
    def create_environment(
        self,
        project: str,
        slug: str,
        name: str,
        position: int | None = None,
    ) -> dict[str, Any]: ...
    def get_environment(self, project: str, env: str) -> dict[str, Any]: ...
    def list_environments(self, project: str) -> list[dict[str, Any]]: ...
    def update_environment(
        self,
        project: str,
        env: str,
        name: str | None = None,
        position: int | None = None,
    ) -> dict[str, Any]: ...
    def delete_environment(self, project: str, env: str) -> None: ...

    # Folders
    def create_folder(
        self, project: str, env: str, parent_path: str, name: str
    ) -> dict[str, Any]: ...
    def list_folders(self, project: str, env: str, path: str) -> list[dict[str, Any]]: ...
    def update_folder(
        self,
        project: str,
        env: str,
        path: str,
        new_name: str | None = None,
        new_parent_path: str | None = None,
    ) -> dict[str, Any]: ...
    def delete_folder(self, project: str, env: str, path: str) -> None: ...

    # Secrets
    def put_secret(
        self,
        project: str,
        env: str,
        path: str,
        name: str,
        value: str,
        comment: str | None = None,
    ) -> dict[str, Any]: ...
    def get_secret(
        self,
        project: str,
        env: str,
        path: str,
        name: str,
        include_tags: bool = False,
        include_imports: bool = False,
    ) -> dict[str, Any]: ...
    def list_secrets(
        self,
        project: str,
        env: str,
        path: str,
        recursive: bool = False,
        include_tags: bool = False,
        tags: list[str] | None = None,
        include_imports: bool = False,
    ) -> list[dict[str, Any]]: ...
    def delete_secret(self, project: str, env: str, path: str, name: str) -> None: ...
    def list_versions_for_secret(
        self, project: str, env: str, path: str, name: str
    ) -> list[dict[str, Any]]: ...
    def get_secret_version(
        self, project: str, env: str, path: str, name: str, version: int
    ) -> dict[str, Any]: ...
    def restore_secret_version(
        self,
        project: str,
        env: str,
        path: str,
        name: str,
        version: int,
        comment: str | None = None,
    ) -> dict[str, Any]: ...
    def prune_versions(
        self,
        project: str,
        env: str,
        path: str,
        name: str,
        keep_last: int,
        older_than: int | None = None,
    ) -> dict[str, Any]: ...
    def get_secret_resolved(
        self, project: str, env: str, path: str, name: str
    ) -> dict[str, Any]: ...
    def get_secret_expanded(
        self,
        project: str,
        env: str,
        path: str,
        name: str,
        resolve: bool = False,
    ) -> dict[str, Any]: ...
    def get_secret_resolved_through_imports(
        self, project: str, env: str, path: str, name: str
    ) -> dict[str, Any]: ...

    # Personal secrets
    def put_personal_secret(
        self,
        project: str,
        env: str,
        path: str,
        name: str,
        value: str,
        comment: str | None = None,
    ) -> dict[str, Any]: ...
    def get_personal_secret(
        self, project: str, env: str, path: str, name: str
    ) -> dict[str, Any]: ...
    def list_personal_secrets(self, project: str, env: str, path: str) -> list[dict[str, Any]]: ...
    def delete_personal_secret(self, project: str, env: str, path: str, name: str) -> None: ...
    def restore_personal_version(
        self,
        project: str,
        env: str,
        path: str,
        name: str,
        version: int,
        comment: str | None = None,
    ) -> dict[str, Any]: ...

    # Tags
    def create_tag(self, project: str, slug: str, color: str | None = None) -> dict[str, Any]: ...
    def get_tag(self, project: str, slug: str) -> dict[str, Any]: ...
    def list_tags(self, project: str) -> list[dict[str, Any]]: ...
    def update_tag(
        self,
        project: str,
        slug: str,
        new_slug: str | None = None,
        new_color: str | None = None,
    ) -> dict[str, Any]: ...
    def delete_tag(self, project: str, slug: str) -> None: ...
    def attach_tag(self, project: str, env: str, path: str, name: str, tag: str) -> None: ...
    def detach_tag(self, project: str, env: str, path: str, name: str, tag: str) -> None: ...

    # Folder imports
    def create_folder_import(
        self,
        project: str,
        env: str,
        parent_path: str,
        source_env: str,
        source_path: str,
        recursive: bool = False,
        position: int | None = None,
    ) -> dict[str, Any]: ...
    def list_folder_imports(
        self, project: str, env: str, parent_path: str
    ) -> list[dict[str, Any]]: ...
    def update_folder_import(
        self,
        project: str,
        env: str,
        import_id: str,
        new_source_env: str | None = None,
        new_source_path: str | None = None,
        new_recursive: bool | None = None,
        new_position: int | None = None,
    ) -> dict[str, Any]: ...
    def delete_folder_import(self, project: str, env: str, import_id: str) -> None: ...

    # Identity kinds
    def create_identity_kind(self, slug: str, description: str | None = None) -> dict[str, Any]: ...
    def list_identity_kinds(self) -> list[dict[str, Any]]: ...
    def delete_identity_kind(self, slug: str) -> None: ...

    # Identities
    def create_identity(self, name: str, kind: str) -> dict[str, Any]: ...
    def get_identity(self, id: str) -> dict[str, Any]: ...
    def list_identities(self) -> list[dict[str, Any]]: ...
    def update_identity(
        self, id: str, name: str | None = None, kind: str | None = None
    ) -> dict[str, Any]: ...
    def delete_identity(self, id: str) -> None: ...

    # Access tokens
    def mint_token(
        self, identity_id: str, scope: list[str], expires_at: int | None = None
    ) -> dict[str, Any]: ...
    def list_tokens(self, identity_id: str) -> list[dict[str, Any]]: ...
    def revoke_token(self, token_id: str) -> None: ...

    # Audit
    def list_audit_events(
        self,
        project: str | None = None,
        actor: str | None = None,
        action: str | None = None,
        since: int | None = None,
        until: int | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> list[dict[str, Any]]: ...

    # Members
    def assign_member(
        self,
        identity_id: str,
        role: str,
        project: str | None = None,
    ) -> dict[str, Any]: ...
    def list_members(self, project: str | None = None) -> list[dict[str, Any]]: ...
    def remove_member(
        self,
        identity_id: str,
        project: str | None = None,
        role: str | None = None,
    ) -> None: ...
