"""cryptal — local secrets manager."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .auto_daemon import ensure_daemon
from .cryptal_rust import Client as NativeClient

__all__ = ["Client", "ensure_daemon"]


class ProjectsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(self, slug: str, name: str) -> dict[str, Any]:
        return self.native.create_project(slug, name)

    def get(self, slug: str) -> dict[str, Any]:
        return self.native.get_project(slug)

    def list(self) -> list[dict[str, Any]]:
        return self.native.list_projects()

    def update(self, slug: str, *, name: str | None = None) -> dict[str, Any]:
        return self.native.update_project(slug, name)

    def delete(self, slug: str) -> None:
        self.native.delete_project(slug)


class Client:
    def __init__(self, *, socket: str | Path | None = None, auto_spawn: bool = True) -> None:
        if socket is None:
            path = ensure_daemon() if auto_spawn else None
            if path is None:
                raise RuntimeError("socket path not provided and auto_spawn disabled")
            socket_path = str(path)
        else:
            socket_path = str(socket)
            if auto_spawn:
                ensure_daemon(Path(socket_path))
        self.native = NativeClient(socket_path)
        self.projects = ProjectsAPI(self.native)
