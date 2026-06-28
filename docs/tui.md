# cryptal-tui — Terminal UI

`cryptal-tui` is an interactive terminal user interface for browsing and managing secrets stored in the cryptal daemon. It supports both read and write operations: navigate the secret tree, reveal values, and mutate secrets (set/edit, create folder, delete, restore version) — all from the keyboard, with a confirm step guarding every destructive action.

## Running

```bash
cargo build --release -p cryptal-tui
./target/release/cryptal-tui [FLAGS]
```

or after `cargo install`:

```bash
cryptal-tui [FLAGS]
```

### Connection flags

The same connection flags as the `cryptal` CLI are accepted:

| Flag | Env var | Default | Description |
|---|---|---|---|
| `--socket <PATH>` | `CRYPTAL_SOCKET` | OS default UDS path | Unix-domain socket path |
| `--url <URL>` | `CRYPTAL_URL` | — | TCP/TLS server URL (e.g. `https://host:7100`) |
| `--token <TOKEN>` | `CRYPTAL_TOKEN` | — | Bearer token for TCP connections |
| `--trust-cert <PATH>` | `CRYPTAL_TRUST_CERT` | — | Trust a PEM CA/server certificate for TLS |
| `--trust-fingerprint <HEX>` | `CRYPTAL_TRUST_FINGERPRINT` | — | Trust a server cert by SHA-256 fingerprint (64 hex chars) |
| `--trust-system` | `CRYPTAL_TRUST_SYSTEM` | — | Trust the OS certificate store for TLS verification |

### Quick-start flags

You can pre-seed the navigation context to jump directly to a project or path:

```bash
cryptal-tui --project myapp --env prod --path /config
```

## Navigation

### Screens

The TUI has five screens, traversed by a breadcrumb:

```
cryptal › <project> › <env> › <path> › <secret-name>
```

| Screen | How to reach |
|---|---|
| **Projects** | Startup |
| **Environments** | Enter on a project |
| **Browser** | Enter on an environment |
| **Secret Detail** | Enter on a secret in Browser |
| **Audit** | Press `a` from anywhere |

### Keymap

| Key | Context | Action |
|---|---|---|
| `j` / `↓` | All | Move selection down |
| `k` / `↑` | All | Move selection up |
| `g` | All | Jump to first item |
| `G` | All | Jump to last item |
| `Enter` / `l` / `→` | All | Select / descend |
| `Esc` / `h` / `←` | All | Back / ascend |
| `q` / `Ctrl-C` | All | Quit |
| `?` | All | Toggle help overlay (scroll with `↑`/`↓` or `j`/`k`, `PgUp`/`PgDn`, `g`/`G`; `?` or `Esc` to close) |
| `/` | All | Enter filter mode (type to filter list) |
| `a` | All | Jump to Audit log |
| `m` | All | Open admin hub |
| `e` | All | Toggle live SSE event feed pane |
| `R` | All | Refresh current screen (useful after SSE change hint) |
| `r` | Secret Detail | Toggle reveal/hide plaintext value |
| `i` | Secret Detail | Cycle reveal mode: raw → resolved → expanded |
| `s` | Secret Detail | Set / edit the current secret's value (opens input overlay) |
| `d` | Browser | Delete the selected secret (opens confirm overlay) |
| `d` | Secret Detail | Delete the current secret (opens confirm overlay) |
| `u` | Secret Detail | Restore the selected version (opens confirm overlay) |
| `n` | Browser | New secret (opens input overlay — prompts name, then value) |
| `N` | Browser | New folder (opens input overlay) |
| `n` | Audit | Next page |
| `p` | Audit | Previous page |

### Filter mode

Press `/` to enter filter mode. Type to filter the current list by name/path. Press `Enter` to confirm (filter stays active), `Esc` to cancel (filter cleared). The active filter is shown in the status bar.

Status-bar messages are colour-coded: **success/informational** messages (e.g. "set KEY", "created folder", "re-wrapped N project DEKs") appear in green; **errors** (e.g. a 403 or a failed operation) appear in red.

When a list or table is empty, the screen shows a centred message (e.g. "No projects yet.", "This folder is empty.", "No tokens for this identity.") instead of a blank bordered box.

## Write operations

The TUI supports mutating secrets and admin entities from the keyboard. All write operations are RBAC-gated server-side; a 403 from the daemon surfaces as an error in the status bar.

### Input overlay

Triggered by `n` (new secret), `N` (new folder), or `s` (set/edit value on Secret Detail). A small centred popup captures text input:

- **New secret** (`n` on Browser) — two-step: first prompts for the name, then re-opens with the value prompt. The secret name is carried automatically into step 2.
- **New folder** (`N` on Browser) — single-step: prompts for the folder name.
- **Set / edit value** (`s` on Secret Detail) — single-step: prompts for the new value; the secret name is taken from the current detail screen.

Press `Enter` to confirm, `Esc` to cancel (clears the buffer).

The typed value is **not masked on screen** while you type — this matches the CLI behaviour and avoids usability issues when self-entering secrets. The value is **redacted in `Debug` output and logs** and is never persisted or placed on the SSE feed.

### Confirm overlay

Triggered by destructive actions (`d`, `D`, `u`, `x`). A red-bordered popup presents the pending action:

```mermaid
flowchart LR
    Q["Confirm<br/>Delete provider 'pg-main'? (y/N)"]
    OK["Action dispatched<br/>(screen refreshes)"]
    CX["Cancelled<br/>(overlay closes)"]
    Q -->|"y or Y"| OK
    Q -->|"n / N / Esc"| CX
```

- Press `y` or `Y` to confirm — the action is dispatched, the screen refreshes on success.
- Press `n`, `N`, or `Esc` to cancel — no action is taken, the overlay closes.
- All other keys are absorbed by the overlay (navigation, quit etc. are blocked while confirming).

`d` on a folder row in Browser does nothing (only secrets can be deleted); a status hint is shown instead.

After deleting a secret from Secret Detail, the screen attempts to reload (which may surface a 404 in the status bar — this is expected and acceptable in this cut).

### Write operations — admin

Admin screens expose mutations via two additional overlay types.

#### Multi-field form overlay

Triggered by `a` (assign member, create identity, mint token, put provider) on the relevant admin screen. A centred popup renders one input row per field:

- `Tab` / `↓` — move focus to the next field (wraps).
- `Shift-Tab` / `↑` — move focus to the previous field (wraps).
- `←` / `→` — cycle a `Select` field through its options.
- Typing / `Backspace` — edit a `Text` field.
- `Enter` — validate and submit. If a required field is empty or a numeric field fails to parse, `app.status` is set and the form stays open for correction.
- `Esc` — cancel, no action taken.

Secret-typed inputs (e.g. the provider admin DSN) are **shown as typed on screen** (so you can verify entry) but are **redacted in `Debug` output and logs** — they never appear in status messages, Saved/Failed strings, or any log dump.

Mutations per admin screen:

| Screen | Key | Action |
|---|---|---|
| Members | `a` | Assign a role to an identity (identity_id + role form) |
| Members | `d` | Remove selected member (confirm gate) |
| Identities | `a` | Create a new identity (name + kind form) |
| Identities | `d` | Delete selected identity (confirm gate) |
| Tokens | `a` | Mint an access token (scope + expires form) |
| Tokens | `d` | Revoke selected token (confirm gate) |
| Rotation | `k` | Rotate KMS key — re-wraps all project DEKs (confirm gate) |
| Rotation | `o` | Rotate root key — shown once if env-backed (confirm gate) |
| Dynamic Secrets | `Tab` | Switch focus between Providers and Leases tables |
| Dynamic Secrets | `a` | Create/update a provider (6-field form incl. admin DSN) |
| Dynamic Secrets | `i` | Issue credentials for the selected provider (uses provider default TTL) |
| Dynamic Secrets | `D` | Delete selected provider (confirm gate) |
| Dynamic Secrets | `x` | Revoke selected lease (confirm gate; requires focus=Leases) |

#### One-time secret overlay

Three mutations return a secret that is **shown exactly once** and can never be retrieved again:

- **Minted access token** (`a` on Tokens, after submitting the mint form)
- **Issued database password** (`i` on Dynamic Secrets)
- **Rotated root key** (`o` on Rotation, when not file-persisted)

A prominent yellow-bordered overlay displays the secret value with a `copy now — will not be shown again` warning. **Press any key to dismiss** — the value is immediately cleared from memory.

The overlay is **drawn topmost**: even if another overlay is open behind it, the secret is always visible and copyable.

**Security note:** the one-time secret value is:

- **never logged** or placed in a `Saved`/`Failed` status string
- **never auto-copied** to the clipboard (intentional — requires explicit user action)
- **never persisted** to disk in any form
- **redacted in all `Debug` output** — `format!("{app:?}")` prints `<redacted>` for the value field

## Secret Detail screen

Selecting a secret in the Browser enters the Secret Detail screen, which shows:

- Path, current version, created and updated timestamps
- Version history list (j/k to scroll)
- Revealed value (press `r` to reveal, `r` again to hide)

### Reveal modes

Press `i` to cycle through three reveal modes:

| Mode | Description |
|---|---|
| **raw** | The stored value, unexpanded and unresolved |
| **resolved** | Personal shadow takes precedence over shared secret |
| **expanded** | Personal-resolved value with `${...}` references expanded |

### Security note

The revealed plaintext value is held **only in RAM** for the lifetime of the TUI session. It is:

- **never written to disk** in any form
- **never logged** or included in error messages
- **automatically cleared** whenever you navigate away from the Secret Detail screen (Esc, `h`, `a`, or any other navigation key)

When setting a secret value via the input overlay, the typed text is **not masked on screen** (consistent with the CLI), but is **redacted in `Debug` output and log dumps** (prints `<redacted>` instead of the buffer). The value is never written to disk, never placed on the SSE feed, and is cleared from memory immediately on submit or cancel.

All destructive actions (delete, restore) require an explicit `y` confirmation in the confirm overlay — single-keystroke deletion is not possible.

## Live event feed

Press `e` to toggle the live SSE feed pane at the bottom of the screen. The pane appears as soon as it is toggled on (showing "No events yet." until the first event arrives) and shows the 8 most recent server-sent events (newest first), in real time as secrets change.

When an event matches the current screen's project/environment/path, a yellow `●` indicator appears and the status bar suggests pressing `R` to refresh.

The feed works over both UDS and TCP connections; on TCP the bearer token is attached automatically. If the SSE subscription fails at startup (e.g. auth error or network issue), the feed is silently disabled and a status hint is shown.

## Audit screen

Press `a` from anywhere to open the Audit log. It shows a paginated table of audit events with columns: timestamp, actor, action, and resource.

Use `n` / `p` to page forward / backward. Use `/` to filter visible rows. Press `Esc` or `h` to return to the Projects screen.

## Admin screens

Press `m` from anywhere to open the **Admin hub** — a menu of admin surfaces supporting both read and write operations.

### Admin hub

The hub presents four entries:

| Entry | Screen |
|---|---|
| Members | Role-assignment listing for the current project (or instance scope if no project is open) |
| Identities | Identity listing; press `Enter` on a row to drill into that identity's tokens |
| Rotation | Key-rotation status: age, policy, and due status for the KMS and root keys |
| Dynamic Secrets | Dynamic-secret providers + active leases (**requires a project context**) |

Use `j`/`k` to move, `Enter` to enter a screen, `Esc` to return to Projects.

### Members screen

Shows role assignments (`IDENTITY | SCOPE | ROLE | CREATED`). When a project is in context, scope shows the project slug; at the top level (no project open) it shows `instance`. Press `R` to refresh, `Esc` to return to the hub.

### Identities screen

Shows all identities (`ID | NAME | KIND | CREATED`). Press `Enter` on a row to open the **Tokens** screen for that identity. Press `R` to refresh, `Esc` to return to the hub.

### Tokens screen

Shows access-token metadata for the selected identity (`ID | SCOPE | EXPIRES | CREATED | LAST USED`). The token plaintext is never present in this DTO — this is metadata-only. Press `R` to refresh, `Esc` to return to Identities.

### Key Rotation screen

Shows the rotation status for both the KMS key and the root key (`KIND | LAST ROTATED | AGE | POLICY | DUE | COUNT`). Press `R` to refresh, `Esc` to return to the hub.

### Dynamic Secrets screen

Shows two stacked tables:

- **Providers** (`NAME | KIND | DEFAULT TTL | UPDATED`) — the configured dynamic-secret provider configurations.
- **Leases** (`ID | USERNAME | CREATED | EXPIRES | STATUS`) — active and historical leases. The `STATUS` column shows one of three states, colour-coded: **revoked** (grey, with the revocation timestamp), **expired** (yellow — past `EXPIRES` but never explicitly revoked), or **active** (green). A lease past its expiry is never shown as "active".

The focused table is highlighted with a `▸` prefix and a bright border; the unfocused table dims. No DSN, no password, no secret material is ever shown in these tables — the DTOs are metadata-only.

**Requires a project context** — if no project is open, a status message is shown and the hub stays active.

Press `Tab` to switch focus between Providers and Leases. Press `j`/`k` to move within the focused table. Press `R` to refresh, `Esc` to return to the hub.

### Keybindings for admin screens

| Key | Context | Action |
|---|---|---|
| `m` | All | Open admin hub |
| `Enter` | Identities | Drill into tokens for selected identity |
| `a` | Members | Assign member (opens form) |
| `d` | Members | Remove selected member (confirm gate) |
| `a` | Identities | Create new identity (opens form) |
| `d` | Identities | Delete selected identity (confirm gate) |
| `a` | Tokens | Mint access token (opens form) |
| `d` | Tokens | Revoke selected token (confirm gate) |
| `k` | Rotation | Rotate KMS key (confirm gate) |
| `o` | Rotation | Rotate root key (confirm gate; shown once if env-backed) |
| `Tab` | Dynamic Secrets | Switch focus Providers ↔ Leases |
| `a` | Dynamic Secrets | Create/update provider (opens 6-field form) |
| `i` | Dynamic Secrets | Issue credentials for selected provider (focus=Providers) |
| `D` | Dynamic Secrets | Delete selected provider (confirm gate; focus=Providers) |
| `x` | Dynamic Secrets | Revoke selected lease (confirm gate; focus=Leases) |
| `R` | Admin screens | Refresh current admin screen |
| `Esc` / `h` | Tokens | Back to Identities |
| `Esc` / `h` | Other admin screens | Back to admin hub |
| `Esc` / `h` | Admin hub | Back to Projects |
