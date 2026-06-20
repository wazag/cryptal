"""cryptal — local secrets manager."""

from __future__ import annotations

import os
from collections.abc import MutableMapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .auto_daemon import ensure_daemon
from .cryptal_rust import Client as NativeClient

__all__ = ["AccessTokenMint", "AuditAPI", "Client", "MembersAPI", "ensure_daemon"]

# `Seq` is a module-level alias for the builtin `list` used in method return
# annotations.  Several API classes define a method named `list`, which causes
# ty ≤0.0.50 to confuse the method with the built-in type inside that class's
# annotation scope.  Using this alias sidesteps the name-shadowing bug while
# keeping the annotations accurate and ruff-clean.
Seq = list


@dataclass
class AccessTokenMint:
    """Mint result. `token` is plaintext, only visible at this moment.
    `__repr__` redacts it so it cannot leak via tracebacks, REPL, or logs.
    """

    token: str = field(repr=False)
    meta: dict[str, Any]

    def __repr__(self) -> str:
        return f"AccessTokenMint(token='<redacted>', meta={self.meta!r})"


class ProjectsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(self, slug: str, name: str) -> dict[str, Any]:
        return self.native.create_project(slug, name)

    def get(self, slug: str) -> dict[str, Any]:
        return self.native.get_project(slug)

    def list(self) -> Seq[dict[str, Any]]:
        return self.native.list_projects()

    def update(self, slug: str, *, name: str | None = None) -> dict[str, Any]:
        return self.native.update_project(slug, name)

    def delete(self, slug: str) -> None:
        self.native.delete_project(slug)


class EnvironmentsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(
        self,
        project: str,
        slug: str,
        name: str,
        *,
        position: int | None = None,
    ) -> dict[str, Any]:
        return self.native.create_environment(project, slug, name, position)

    def get(self, project: str, env: str) -> dict[str, Any]:
        return self.native.get_environment(project, env)

    def list(self, project: str) -> Seq[dict[str, Any]]:
        return self.native.list_environments(project)

    def update(
        self,
        project: str,
        env: str,
        *,
        name: str | None = None,
        position: int | None = None,
    ) -> dict[str, Any]:
        return self.native.update_environment(project, env, name, position)

    def delete(self, project: str, env: str) -> None:
        self.native.delete_environment(project, env)


class FoldersAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(self, project: str, env: str, *, parent_path: str, name: str) -> dict[str, Any]:
        return self.native.create_folder(project, env, parent_path, name)

    def list(self, project: str, env: str, *, path: str = "/") -> Seq[dict[str, Any]]:
        return self.native.list_folders(project, env, path)

    def update(
        self,
        project: str,
        env: str,
        *,
        path: str,
        new_name: str | None = None,
        new_parent_path: str | None = None,
    ) -> dict[str, Any]:
        return self.native.update_folder(project, env, path, new_name, new_parent_path)

    def delete(self, project: str, env: str, *, path: str) -> None:
        self.native.delete_folder(project, env, path)


class SecretsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def put(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        value: str,
        comment: str | None = None,
    ) -> dict[str, Any]:
        return self.native.put_secret(project, env, path, name, value, comment)

    def get(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        include_tags: bool = False,
        include_imports: bool = False,
        resolve: bool = False,
        expand: bool = False,
    ) -> dict[str, Any]:
        if expand:
            return self.native.get_secret_expanded(project, env, path, name, resolve)
        if resolve and include_imports:
            return self.native.get_secret_resolved_through_imports(project, env, path, name)
        if resolve:
            return self.native.get_secret_resolved(project, env, path, name)
        return self.native.get_secret(project, env, path, name, include_tags, include_imports)

    def list(
        self,
        project: str,
        env: str,
        *,
        path: str = "/",
        recursive: bool = False,
        include_tags: bool = False,
        include_imports: bool = False,
        tags: Seq[str] | None = None,
    ) -> Seq[dict[str, Any]]:
        return self.native.list_secrets(
            project, env, path, recursive, include_tags, tags, include_imports
        )

    def delete(self, project: str, env: str, *, path: str, name: str) -> None:
        self.native.delete_secret(project, env, path, name)

    def list_versions(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
    ) -> Seq[dict[str, Any]]:
        return self.native.list_versions_for_secret(project, env, path, name)

    def get_version(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        version: int,
    ) -> dict[str, Any]:
        return self.native.get_secret_version(project, env, path, name, version)

    def restore(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        version: int,
        comment: str | None = None,
    ) -> dict[str, Any]:
        return self.native.restore_secret_version(project, env, path, name, version, comment)

    def prune_versions(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        keep_last: int,
        older_than: int | None = None,
    ) -> dict[str, Any]:
        return self.native.prune_versions(project, env, path, name, keep_last, older_than)


class PersonalSecretsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def put(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        value: str,
        comment: str | None = None,
    ) -> dict[str, Any]:
        return self.native.put_personal_secret(project, env, path, name, value, comment)

    def get(self, project: str, env: str, *, path: str, name: str) -> dict[str, Any]:
        return self.native.get_personal_secret(project, env, path, name)

    def list(self, project: str, env: str, *, path: str = "/") -> Seq[dict[str, Any]]:
        return self.native.list_personal_secrets(project, env, path)

    def delete(self, project: str, env: str, *, path: str, name: str) -> None:
        self.native.delete_personal_secret(project, env, path, name)

    def restore(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        version: int,
        comment: str | None = None,
    ) -> dict[str, Any]:
        return self.native.restore_personal_version(project, env, path, name, version, comment)


class TagsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(
        self,
        project: str,
        slug: str,
        *,
        color: str | None = None,
    ) -> dict[str, Any]:
        return self.native.create_tag(project, slug, color)

    def get(self, project: str, slug: str) -> dict[str, Any]:
        return self.native.get_tag(project, slug)

    def list(self, project: str) -> Seq[dict[str, Any]]:
        return self.native.list_tags(project)

    def update(
        self,
        project: str,
        slug: str,
        *,
        new_slug: str | None = None,
        new_color: str | None = None,
    ) -> dict[str, Any]:
        return self.native.update_tag(project, slug, new_slug, new_color)

    def delete(self, project: str, slug: str) -> None:
        self.native.delete_tag(project, slug)

    def attach(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        tag: str,
    ) -> None:
        self.native.attach_tag(project, env, path, name, tag)

    def detach(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        tag: str,
    ) -> None:
        self.native.detach_tag(project, env, path, name, tag)


class ImportsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(
        self,
        project: str,
        env: str,
        *,
        parent_path: str,
        source_env: str,
        source_path: str,
        recursive: bool = False,
        position: int | None = None,
    ) -> dict[str, Any]:
        return self.native.create_folder_import(
            project,
            env,
            parent_path,
            source_env,
            source_path,
            recursive,
            position,
        )

    def list(
        self,
        project: str,
        env: str,
        *,
        parent_path: str,
    ) -> Seq[dict[str, Any]]:
        return self.native.list_folder_imports(project, env, parent_path)

    def update(
        self,
        project: str,
        env: str,
        import_id: str,
        *,
        new_source_env: str | None = None,
        new_source_path: str | None = None,
        new_recursive: bool | None = None,
        new_position: int | None = None,
    ) -> dict[str, Any]:
        return self.native.update_folder_import(
            project,
            env,
            import_id,
            new_source_env,
            new_source_path,
            new_recursive,
            new_position,
        )

    def delete(self, project: str, env: str, import_id: str) -> None:
        self.native.delete_folder_import(project, env, import_id)


class IdentityKindsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(self, slug: str, *, description: str | None = None) -> dict[str, Any]:
        return self.native.create_identity_kind(slug, description)

    def list(self) -> Seq[dict[str, Any]]:
        return self.native.list_identity_kinds()

    def delete(self, slug: str) -> None:
        self.native.delete_identity_kind(slug)


class IdentitiesAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(self, *, name: str, kind: str) -> dict[str, Any]:
        return self.native.create_identity(name, kind)

    def get(self, identity_id: str) -> dict[str, Any]:
        return self.native.get_identity(identity_id)

    def list(self) -> Seq[dict[str, Any]]:
        return self.native.list_identities()

    def update(
        self,
        identity_id: str,
        *,
        name: str | None = None,
        kind: str | None = None,
    ) -> dict[str, Any]:
        return self.native.update_identity(identity_id, name, kind)

    def delete(self, identity_id: str) -> None:
        self.native.delete_identity(identity_id)


class TokensAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def mint(
        self,
        *,
        identity_id: str,
        scope: Seq[str],
        expires_at: int | None = None,
    ) -> AccessTokenMint:
        raw = self.native.mint_token(identity_id, scope, expires_at)
        return AccessTokenMint(token=raw["token"], meta=raw["meta"])

    def list(self, *, identity_id: str) -> Seq[dict[str, Any]]:
        return self.native.list_tokens(identity_id)

    def revoke(self, *, token_id: str) -> None:
        self.native.revoke_token(token_id)


class AuditAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def list(
        self,
        *,
        project: str | None = None,
        actor: str | None = None,
        action: str | None = None,
        since: int | None = None,
        until: int | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> Seq[dict[str, Any]]:
        return self.native.list_audit_events(project, actor, action, since, until, limit, offset)


class MembersAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def assign(
        self,
        *,
        identity_id: str,
        role: str,
        project: str | None = None,
    ) -> dict[str, Any]:
        """Assign a role to an identity (project-scoped or instance-scoped)."""
        return self.native.assign_member(identity_id, role, project)

    def list(self, *, project: str | None = None) -> Seq[dict[str, Any]]:
        """List role assignments."""
        return self.native.list_members(project)

    def remove(
        self,
        *,
        identity_id: str,
        role: str | None = None,
        project: str | None = None,
    ) -> None:
        """Remove role assignment(s)."""
        self.native.remove_member(identity_id, project, role)


class Client:
    def __init__(
        self,
        *,
        socket: str | Path | None = None,
        auto_spawn: bool = True,
        url: str | None = None,
        token: str | None = None,
        trust_cert_path: str | Path | None = None,
        trust_fingerprint: str | None = None,
        trust_system_roots: bool = False,
    ) -> None:
        url = url or os.environ.get("CRYPTAL_URL")
        token = token or os.environ.get("CRYPTAL_TOKEN")
        trust_cert_path = trust_cert_path or os.environ.get("CRYPTAL_TRUST_CERT")
        trust_fingerprint = trust_fingerprint or os.environ.get("CRYPTAL_TRUST_FINGERPRINT")
        if not trust_system_roots and os.environ.get("CRYPTAL_TRUST_SYSTEM") == "1":
            trust_system_roots = True

        if url is not None:
            if socket is not None:
                raise ValueError("specify either socket or url, not both")
            if token is None:
                raise ValueError("token is required for TCP URL")
            self.native = NativeClient(
                url=url,
                token=token,
                trust_cert_path=str(trust_cert_path) if trust_cert_path else None,
                trust_fingerprint=trust_fingerprint,
                trust_system_roots=trust_system_roots,
            )
        else:
            if socket is None:
                path = ensure_daemon() if auto_spawn else None
                if path is None:
                    raise RuntimeError("socket path not provided and auto_spawn disabled")
                socket_path = str(path)
            else:
                socket_path = str(socket)
                if auto_spawn:
                    ensure_daemon(Path(socket_path))
            self.native = NativeClient(socket_path=socket_path)

        self.projects = ProjectsAPI(self.native)
        self.environments = EnvironmentsAPI(self.native)
        self.folders = FoldersAPI(self.native)
        self.secrets = SecretsAPI(self.native)
        self.personal_secrets = PersonalSecretsAPI(self.native)
        self.tags = TagsAPI(self.native)
        self.imports = ImportsAPI(self.native)
        self.identity_kinds = IdentityKindsAPI(self.native)
        self.identities = IdentitiesAPI(self.native)
        self.tokens = TokensAPI(self.native)
        self.audit = AuditAPI(self.native)
        self.members = MembersAPI(self.native)

    def inject_env(
        self,
        project: str,
        env: str,
        *,
        path: str = "/",
        prefix: str = "",
        override: bool = False,
        into: MutableMapping[str, str] | None = None,
    ) -> dict[str, str]:
        """Fetch secrets under `path` and inject them as environment variables.

        Returns the dict of {VAR_NAME: value} entries that were actually
        injected.  By default writes into ``os.environ``; pass ``into``
        (any ``MutableMapping[str, str]``) to target a different dict.
        Existing keys are preserved unless ``override=True``.
        """
        target: MutableMapping[str, str] = into if into is not None else os.environ
        raw = self.secrets.list(project, env, path=path)
        injected: dict[str, str] = {}
        for secret in raw:
            key = prefix + secret["name"]
            value = str(secret["value"])
            if key not in target or override:
                target[key] = value
                injected[key] = value
        return injected
