# cryptal web UI

The cryptal web UI is a browser-based dashboard for browsing and managing secrets — revealing values on demand, writing (set/delete/restore/new folder), inspecting the audit log, watching the live event feed, and admin surfaces (members, identities, tokens, key rotation, dynamic secrets). It is built with React + Vite and embedded directly in the `cryptal-daemon` binary via the `web-ui` cargo feature.

## Building and running

### 1. Build the frontend

```bash
cd web
npm ci
npm run build
```

This produces `web/dist/` with content-hashed assets (`assets/index-<hash>.js`, `assets/index-<hash>.css`) and a bare `index.html`. Or use the justfile shortcut if it is wired up:

```bash
just build-web
```

### 2. Build the daemon with the web-ui feature

```bash
cargo build --release -p cryptal-daemon --features web-ui
```

The build embeds `web/dist/` into the binary via `rust-embed`. The `web/dist/` directory must exist at compile time; always build the frontend before the daemon.

### 3. Run the daemon

**Over TLS (recommended for any non-loopback access):**

```bash
./target/release/cryptal-daemon --listen-tcp 0.0.0.0:7100
# TLS cert is auto-generated and saved alongside the data dir on first start.
```

**Loopback only — no TLS (development / quick test):**

```bash
CRYPTAL_DATA_DIR=$(mktemp -d) \
  ./target/release/cryptal-daemon \
  --listen-tcp 127.0.0.1:8787 \
  --no-tls
```

`--no-tls` is refused for non-loopback addresses.

### 4. Open the dashboard

Point a browser at `http://127.0.0.1:8787/` (plaintext loopback) or `https://<host>:7100/` (TLS).

When using the auto-generated self-signed certificate you will need to:
- Trust the generated PEM via `--trust-cert <path>`, or
- In a browser: accept the certificate warning, or add it to your trust store.

The dashboard is served at `/`. All `/v1/…` API routes continue to work normally — the SPA fallback only applies to paths that are not recognized API routes.

### Local UI development (hot reload)

For iterating on the dashboard UI you don't need to rebuild the daemon embed each time. Run a daemon (e.g. the loopback/no-TLS form above on `:8443`) and start the Vite dev server:

```bash
cd web && npm run dev   # serves http://localhost:5173 with hot module reload
```

The dev server proxies `/v1/*` to `http://127.0.0.1:8443` (edit `web/vite.config.ts` if your daemon listens elsewhere), so the SPA talks to the real daemon while CSS/TSX changes apply instantly. Build the embed (`just build-web` + rebuild the daemon) only when you want the production, same-origin artifact.

## Authentication

The dashboard requires a bearer token. On the login screen paste a token minted with:

```bash
cryptal tokens mint --identity <name> --scope "secrets:read audit:read"
```

The token is stored **exclusively in JavaScript memory** for the duration of the session. It is never written to `localStorage`, `sessionStorage`, cookies, or the URL. Clicking **Lock** immediately clears the token from memory, aborts the live SSE stream, and returns to the login screen. Closing the tab has the same effect.

Only a **401** (invalid/expired token) locks the session. A **403** (a resource you lack permission for — on a read or a write) is surfaced inline as "Insufficient permissions for this resource" and keeps you logged in, so a viewer browsing into one folder they cannot read is never logged out of the whole dashboard.

Because the token is in memory only, reloading the page (or opening a deep link) returns you to the login screen — but **your route is preserved**: the current URL is unchanged, so re-entering the token returns you to exactly where you were. The login screen acknowledges this with a "Session ended — you'll return to `<route>`" hint when you arrive at a non-root route.

## What is available

### Browse

Navigate the project → environment → folder → secret tree. Secret values are never fetched during browsing (the list API is called with `mask=true`; the `value` field is always blank). Clicking a secret opens the Secret Detail screen.

### Secret detail and reveal on demand

The Secret Detail screen shows:

- **Name** and **current version** badge.
- **Version history** table: version number, creation time, optional comment.
- **Reveal** button — fetches the plaintext value with a dedicated `GET .../secrets/<name>` call. The value is shown in a monospace code block held only in component state. It is cleared automatically on:
  - Clicking **Hide**,
  - Navigating away (component unmount),
  - Clicking **Lock**,
  - Any change to the project / environment / secret path.
- **Resolve references** toggle — when checked, Reveal re-fetches with `?expand=true`, resolving `${...}` references in the value.

**Copy is intentionally not provided.** This is a deliberate security choice to reduce unintended clipboard exposure. If you need the value in another application, reveal it, read it, then hide it.

### Audit log

The **Audit** link in the header opens a paginated table of recent events (50 per page, oldest-first within a page). Columns: time, actor ID, action, resource path, project ID. Use Prev / Next to page through the log.

### Live event feed

A collapsible feed pane (toggle via the **Feed** button in the header) shows the last 200 server events in real time. The feed is connected via a fetch-based SSE stream to `/v1/events`; the stream is authenticated with the in-memory bearer token. Each row shows:

```
kind  ·  project/env  ·  path/name  ·  time
```

No secret **values** appear in the feed; `ServerEvent` carries only metadata (kind, project, env, path, name, timestamp). A green dot indicates the stream is connected (shown as soon as the stream is established — the server's keep-alive heartbeats keep an idle stream healthy without producing events); a pulsing red dot indicates reconnection is in progress (exponential backoff, up to 10 s).

## Security posture

| Property | Detail |
|---|---|
| Token storage | JavaScript memory only. Never persisted. |
| Value storage | JavaScript memory only, held only while revealed. Cleared on hide/navigate/lock/unmount. |
| Browse | Calls `GET .../secrets?mask=true` — value field is always blank. |
| Reveal | On-demand only, explicit user action. One dedicated API call per reveal. |
| Clipboard | No copy button. No programmatic clipboard access. |
| Transport | Same-origin fetch and SSE; no external origins. |
| Content-Security-Policy | `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'; connect-src 'self'` |
| Deployment | Loopback / trusted network only. No public Internet exposure without proper TLS and network controls. |
| Native EventSource | Not used (cannot set `Authorization` header). All SSE is via `fetch` + `ReadableStream`. |
| Error boundary | An app-level error boundary catches render-time errors and shows a recoverable "Something went wrong / Reload" fallback instead of a blank page; the error text is sent to the console only, never surfaced into the UI. |

## Write operations (3.B)

The dashboard supports the core editing loop for shared secrets. A member role or
higher is required for every write operation; a viewer token receives a 403, surfaced
inline as "Insufficient permissions: a member role or higher is required". Writes are
RBAC-gated server-side — the client never gates on role and fails closed at the daemon.

Every successful mutation (across secrets, folders, identities, members, tokens,
providers, and leases) shows a transient **toast** in the bottom-right corner
confirming the action. Toasts carry only outcome messages (e.g. `Secret "DB_URL" updated`)
— never secret values.

### New secret

On the Browser screen, click **+ New secret** to open a form with two fields: **Name**
(text) and **Value** (`type="password"`). The value field is a password input, so it is
never rendered as plaintext in the DOM. The typed value lives only in component state
while the modal is open and is cleared from memory when the modal closes — on success
**or** cancel. After a successful create the folder listing refreshes.

### New folder

Click **+ New folder** on the Browser toolbar, enter a folder name, and click **Create**.
The listing refreshes on success.

### Set / edit value

On the Secret detail screen, click **Set value** to open a modal with a single **New
value** field (`type="password"`). The value lives in component state only and is cleared
on close. On success the version history refreshes and any previously-revealed value is
cleared — a mutation invalidates the shown value, so you must Reveal again.

### Delete secret

Each secret row on the Browser screen has a **Delete** button; the Secret detail screen
has a top-level **Delete** button. Both open a confirmation dialog. Confirming calls the
daemon `DELETE` endpoint. On Browser the listing refreshes; on Secret detail the page
navigates back to the folder browser.

### Restore version

On the Secret detail screen, each row of the version history table has a **Restore**
button. Clicking it opens a confirmation dialog ("Restore to version N?"). Confirming
calls `POST .../restore`; the version history refreshes and any revealed value is cleared.

### Security notes

- The secret value field is `type="password"` and is never rendered as plaintext.
- The value lives exclusively in React component state for the lifetime of the modal and
  is cleared on close (success or cancel).
- `PUT /secrets` and `POST .../restore` return the secret with its plaintext; the client
  methods return `void` and **drop** that body — write-path plaintext never enters any
  React state.
- Destructive operations (delete, restore) require a confirmation dialog before execution.
- No new CSP/origin surface and no CSRF concern (bearer-header auth, not an ambient cookie).

## Admin surfaces (3.C)

The dashboard includes a full admin surface reachable via the **Admin** header link. All admin routes are under `/admin/...`. An `owner` or `admin` role is required; a 403 is surfaced inline as "Insufficient permissions". The client performs no client-side RBAC gating — it fails closed at the daemon.

### Admin pages

| Page | Route | Description |
|---|---|---|
| Admin home | `/admin` | Links to all admin sub-pages |
| Members | `/admin/members` | View and manage role assignments (instance or per-project scope) |
| Identities | `/admin/identities` | View and manage identities |
| Tokens | `/admin/identities/:id/tokens` | View and manage access tokens for an identity |
| Key Rotation | `/admin/rotation` | View rotation status and trigger key rotation |
| Dynamic Secrets | `/admin/dynamic` | Manage providers and leases per project |

### Mutations per page

**Members** — **Assign** button opens a form (identity ID + role select `[viewer, member, admin, owner]`); scope follows the current scope selector (instance or project). Per-row **Remove** opens a confirmation dialog.

**Identities** — **New identity** opens a form (name + kind, default `user`). Per-row **Delete** opens a confirmation dialog.

**Tokens** — **Mint token** opens a form (scope comma-separated + optional expires-in-days). On success a `SecretOnceModal` displays the minted token. Per-row **Revoke** opens a confirmation dialog.

**Key Rotation** — **Rotate KMS** opens a confirmation dialog; on success a status message reports how many project DEKs were re-wrapped. **Rotate root key** opens an emphatic confirmation dialog; on success, if the deployment is file-backed the key is persisted automatically (status message only); if env-backed, a `SecretOnceModal` displays the new root key once.

**Dynamic Secrets** — **New provider** opens a form (name + kind select `[postgres]` + default TTL seconds + **DSN password field** + optional creation/revocation SQL). Per-provider **Issue creds** opens a small form (optional TTL override) and on success a `SecretOnceModal` displays the issued password. Per-provider **Delete** and per-lease **Revoke** are gated by confirmation dialogs. The leases table's **Status** column shows one of three colour-coded states — **active** (green), **expired** (amber — past its expiry but not yet revoked), or **revoked** (muted, with the revocation time); a lease past its expiry is never shown as "active". Revoke remains available for any non-revoked lease (it drops the lingering database role).

### One-time-secret modal (`SecretOnceModal`)

Three flows surface a secret **exactly once** in the browser:

- **Minted access token** — returned by `POST /v1/identities/{id}/tokens`
- **Issued database password** — returned by `POST .../providers/{name}/creds`
- **New root key** — returned by `POST /v1/admin/rotate-root-key` when the deployment is env-backed (`!persisted`)

In all three cases the secret value flows from the API response directly into a `SecretOnceModal` displayed over the page. The modal shows:

- A loud **"⚠ Copy now — this will not be shown again"** warning banner
- The secret value in a selectable `<code>` block (visible plaintext so the user can copy it manually)
- Non-secret context (token ID/scope/expiry, cred username/expiry, root-key deployment instructions)
- A **Done** button that dismisses the modal

**Dismissing the modal (Done button, Esc, backdrop click) clears the parent's state, removing the value from the DOM permanently.** The value is never logged, persisted, put in the URL, echoed into a status string, or passed through the SSE feed. No auto-clipboard.

### DSN password field

The provider DSN (database admin connection string) is entered in a `type="password"` input. It is never rendered as plaintext in the DOM. The value is held only in `FormModal` component state while the form is open and is cleared on close (success or cancel). The `putProvider` API client method accepts the DSN as a parameter but the returned `ProviderConfigView` (which never includes the DSN) is discarded; the DSN is never echoed back.

### RBAC

Admin operations require an `owner` or `admin` role. A 401 from any mutation locks the session immediately (calls `clear()`). A 403 surfaces inline as "Insufficient permissions". No client-side role check — the daemon is the authority.
