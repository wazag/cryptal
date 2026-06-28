# Python SDK

## Install

```bash
pip install maturin
maturin develop --release   # from the repo root, for development
# or
pip install cryptal          # when a release wheel is published
```

The package is `cryptal`; it exposes a `Client` class and an `ensure_daemon` helper.

## Daemon auto-spawn

When using the UDS / named-pipe path (the default), `Client(auto_spawn=True)` (the default) will:

1. Check whether the daemon socket is alive.
2. If not, launch the bundled `cryptal-daemon` binary (from `cryptal/bin/`) as a detached background process.
3. Wait up to 3 seconds for the socket to become ready.

The binary is bundled inside the wheel at `cryptal/bin/cryptal-daemon`. Set `auto_spawn=False` if you manage the daemon lifecycle externally.

Socket / pipe path resolution (unless `CRYPTAL_SOCKET` is set):

| Platform | Default socket / pipe path |
|---|---|
| Linux | `$XDG_RUNTIME_DIR/cryptal.sock` (UDS) |
| macOS / other unix | `/tmp/cryptal-<uid>.sock` (UDS) |
| Windows | `\\.\pipe\cryptal-<USERNAME>` (named pipe; **provisional — implemented but not yet validated; no CI / Windows runner**) |

## Environment variables

| Variable | Purpose |
|---|---|
| `CRYPTAL_SOCKET` | Override UDS socket path |
| `CRYPTAL_URL` | TCP base URL, e.g. `https://127.0.0.1:8443` |
| `CRYPTAL_TOKEN` | Bearer token for TCP connections |
| `CRYPTAL_TRUST_CERT` | Path to server PEM certificate for pinning |
| `CRYPTAL_TRUST_FINGERPRINT` | Hex SHA-256 fingerprint for pinning (colons and an optional `sha256:` prefix are accepted) |
| `CRYPTAL_TRUST_SYSTEM` | Set to `1` to trust the system CA store |

## Quick-start

```python
import cryptal

# UDS — daemon is auto-spawned if not running
c = cryptal.Client()

# Create a project + environment
c.projects.create("myapp", "My App")
c.environments.create("myapp", "production", "Production")

# Store a secret
c.secrets.put("myapp", "production", path="/", name="DATABASE_URL",
               value="postgres://localhost/myapp")

# Read it back
secret = c.secrets.get("myapp", "production", path="/", name="DATABASE_URL")
print(secret["value"])

# TCP with TLS fingerprint pinning
tc = cryptal.Client(
    url="https://192.168.1.10:8443",
    token="cryp_...",
    trust_fingerprint="aabbcc...",  # hex SHA-256; colons and an optional `sha256:` prefix are accepted
)
```

## Client constructor

```python
Client(
    *,
    socket: str | Path | None = None,    # explicit UDS socket path
    auto_spawn: bool = True,             # auto-start daemon if needed
    url: str | None = None,              # TCP base URL (mutually exclusive with socket)
    token: str | None = None,            # bearer token (required for TCP)
    trust_cert_path: str | Path | None = None,  # pin by certificate file
    trust_fingerprint: str | None = None,        # pin by SHA-256 hex fingerprint
    trust_system_roots: bool = False,            # trust system CA store
)
```

Specify either `socket` (UDS) or `url`+`token` (TCP), not both. All parameters fall back to their corresponding environment variables.

---

## API reference

### `client.projects` — `ProjectsAPI`

| Method | Signature | Returns | Description |
|---|---|---|---|
| `create` | `(slug, name)` | `dict` | Create a project |
| `get` | `(slug)` | `dict` | Get project by slug |
| `list` | `()` | `list[dict]` | List all projects |
| `update` | `(slug, *, name=None)` | `dict` | Update project name |
| `delete` | `(slug)` | `None` | Delete project and all children |

---

### `client.environments` — `EnvironmentsAPI`

| Method | Signature | Returns | Description |
|---|---|---|---|
| `create` | `(project, slug, name, *, position=None)` | `dict` | Create environment |
| `get` | `(project, env)` | `dict` | Get environment |
| `list` | `(project)` | `list[dict]` | List environments (ordered by position) |
| `update` | `(project, env, *, name=None, position=None)` | `dict` | Update name/position |
| `delete` | `(project, env)` | `None` | Delete environment |

---

### `client.folders` — `FoldersAPI`

| Method | Signature | Returns | Description |
|---|---|---|---|
| `create` | `(project, env, *, parent_path, name)` | `dict` | Create folder under parent |
| `list` | `(project, env, *, path="/")` | `list[dict]` | List direct children of path |
| `update` | `(project, env, *, path, new_name=None, new_parent_path=None)` | `dict` | Rename or move folder |
| `delete` | `(project, env, *, path)` | `None` | Delete folder and descendants |

---

### `client.secrets` — `SecretsAPI`

| Method | Signature | Returns | Description |
|---|---|---|---|
| `put` | `(project, env, *, path, name, value, comment=None)` | `dict` | Upsert secret (creates or bumps version) |
| `get` | `(project, env, *, path, name, include_tags=False, include_imports=False, resolve=False, expand=False)` | `dict` | Get secret. `expand=True` expands `${...}` references (see [References](references.md)); `resolve=True` applies personal-shadow resolution; `resolve=True, include_imports=True` composes personal override with import resolution (#39); both `expand` and `resolve` can compose |
| `list` | `(project, env, *, path="/", recursive=False, include_tags=False, include_imports=False, tags=None)` | `list[dict]` | List secrets in folder |
| `delete` | `(project, env, *, path, name)` | `None` | Delete secret and all versions |
| `list_versions` | `(project, env, *, path, name)` | `list[dict]` | List version metadata (no values) |
| `get_version` | `(project, env, *, path, name, version)` | `dict` | Get a specific version with decrypted value |
| `restore` | `(project, env, *, path, name, version, comment=None)` | `dict` | Restore version (creates a new version) |
| `prune_versions` | `(project, env, *, path, name, keep_last, older_than=None)` | `dict` | Delete old versions, keeping the most recent `keep_last` (≥1; current version never deleted). `older_than` is an optional Unix ms cutoff. Returns `{"deleted": N}` |

---

### `client.personal_secrets` — `PersonalSecretsAPI`

Personal secrets are per-identity overrides that shadow shared secrets when `secrets.get(resolve=True)` is used. All methods require an authenticated identity (TCP with a token).

| Method | Signature | Returns | Description |
|---|---|---|---|
| `put` | `(project, env, *, path, name, value, comment=None)` | `dict` | Upsert personal secret for the calling identity |
| `get` | `(project, env, *, path, name)` | `dict` | Get personal secret |
| `list` | `(project, env, *, path="/")` | `list[dict]` | List personal secrets owned by calling identity |
| `delete` | `(project, env, *, path, name)` | `None` | Delete personal secret |
| `restore` | `(project, env, *, path, name, version, comment=None)` | `dict` | Restore personal-secret version |

---

### `client.tags` — `TagsAPI`

| Method | Signature | Returns | Description |
|---|---|---|---|
| `create` | `(project, slug, *, color=None)` | `dict` | Create tag (optional hex color) |
| `get` | `(project, slug)` | `dict` | Get tag |
| `list` | `(project)` | `list[dict]` | List tags for project |
| `update` | `(project, slug, *, new_slug=None, new_color=None)` | `dict` | Rename or recolor tag |
| `delete` | `(project, slug)` | `None` | Delete tag (detaches from all secrets) |
| `attach` | `(project, env, *, path, name, tag)` | `None` | Attach tag to a secret |
| `detach` | `(project, env, *, path, name, tag)` | `None` | Detach tag from a secret |

---

### `client.imports` — `ImportsAPI`

| Method | Signature | Returns | Description |
|---|---|---|---|
| `create` | `(project, env, *, parent_path, source_env, source_path, recursive=False, position=None)` | `dict` | Create folder import |
| `list` | `(project, env, *, parent_path)` | `list[dict]` | List imports on a folder |
| `update` | `(project, env, import_id, *, new_source_env=None, new_source_path=None, new_recursive=None, new_position=None)` | `dict` | Update import |
| `delete` | `(project, env, import_id)` | `None` | Delete import |

---

### `client.identity_kinds` — `IdentityKindsAPI`

| Method | Signature | Returns | Description |
|---|---|---|---|
| `create` | `(slug, *, description=None)` | `dict` | Create identity kind |
| `list` | `()` | `list[dict]` | List all identity kinds |
| `delete` | `(slug)` | `None` | Delete identity kind |

---

### `client.identities` — `IdentitiesAPI`

| Method | Signature | Returns | Description |
|---|---|---|---|
| `create` | `(*, name, kind)` | `dict` | Create identity |
| `get` | `(identity_id)` | `dict` | Get identity by ULID |
| `list` | `()` | `list[dict]` | List all identities |
| `update` | `(identity_id, *, name=None, kind=None)` | `dict` | Update name/kind |
| `delete` | `(identity_id)` | `None` | Delete identity (cascades to tokens) |

---

### `client.tokens` — `TokensAPI`

| Method | Signature | Returns | Description |
|---|---|---|---|
| `mint` | `(*, identity_id, scope, expires_at=None)` | `AccessTokenMint` | Mint a new bearer token. `scope` is a list of capability strings |
| `list` | `(*, identity_id)` | `list[dict]` | List token metadata (no plaintexts) |
| `revoke` | `(*, token_id)` | `None` | Revoke a token by ID |

`AccessTokenMint` is a dataclass with `token: str` (plaintext, shown once) and `meta: dict`. Its `__repr__` redacts the token to prevent accidental leakage in logs.

---

### `client.audit` — `AuditAPI`

Requires a token with `audit:*:read` scope on the TCP path.

| Method | Signature | Returns | Description |
|---|---|---|---|
| `list` | `(*, project=None, actor=None, action=None, since=None, until=None, limit=None, offset=None)` | `list[dict]` | List audit events. All params optional. `since`/`until` are Unix epoch ms. `limit` defaults to 100 (max 1000). |

---

## Top-level helpers

### `client.inject_env`

```python
client.inject_env(
    project: str,
    env: str,
    *,
    path: str = "/",
    prefix: str = "",
    override: bool = False,
    into: MutableMapping[str, str] | None = None,
) -> dict[str, str]
```

Fetches all secrets under `path` (non-recursive) and injects them as environment variables. By default writes into `os.environ`; pass any `MutableMapping[str, str]` as `into` to target a different dict. Existing keys are preserved unless `override=True`. Returns the `{VAR_NAME: value}` dict of entries that were actually injected.

```python
# inject all secrets under /backend into os.environ, prefixed with APP_
injected = c.inject_env("myapp", "production", path="/backend", prefix="APP_")
```

---

## TCP client usage

```python
import cryptal

# First, create an identity and mint a token over UDS (no auth needed)
c = cryptal.Client()
kind = c.identity_kinds.create("human")
identity = c.identities.create(name="alice", kind="human")
mint = c.tokens.mint(identity_id=identity["id"], scope=["*:*:*"])
print(mint.token)  # cryp_... — save this

# Then use the token over TCP
tc = cryptal.Client(
    url="https://127.0.0.1:8443",
    token=mint.token,
    trust_cert_path="/path/to/server.cert.pem",  # or use trust_fingerprint
)
projects = tc.projects.list()
```
