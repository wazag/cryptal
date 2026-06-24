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
| `?` | All | Toggle help overlay |
| `/` | All | Enter filter mode (type to filter list) |
| `a` | All | Jump to Audit log |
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

## Write operations

The TUI supports mutating secrets from the keyboard. All write operations are RBAC-gated server-side (`member` role or above required); a 403 from the daemon surfaces as an error in the status bar.

### Input overlay

Triggered by `n` (new secret), `N` (new folder), or `s` (set/edit value on Secret Detail). A small centred popup captures text input:

- **New secret** (`n` on Browser) — two-step: first prompts for the name, then re-opens with the value prompt. The secret name is carried automatically into step 2.
- **New folder** (`N` on Browser) — single-step: prompts for the folder name.
- **Set / edit value** (`s` on Secret Detail) — single-step: prompts for the new value; the secret name is taken from the current detail screen.

Press `Enter` to confirm, `Esc` to cancel (clears the buffer).

The typed value is **not masked on screen** while you type — this matches the CLI behaviour and avoids usability issues when self-entering secrets. The value is **redacted in `Debug` output and logs** and is never persisted or placed on the SSE feed.

### Confirm overlay

Triggered by `d` (delete) or `u` (restore version). A red-bordered popup presents the pending action:

```
┌─ Confirm ──────────────────────────────────────────────────────┐
│  Delete secret 'API_KEY'? (y/N)                                │
│                                                                │
│  y confirm   n/Esc cancel                                      │
└────────────────────────────────────────────────────────────────┘
```

- Press `y` or `Y` to confirm — the action is dispatched, the screen refreshes on success.
- Press `n`, `N`, or `Esc` to cancel — no action is taken, the overlay closes.
- All other keys are absorbed by the overlay (navigation, quit etc. are blocked while confirming).

`d` on a folder row in Browser does nothing (only secrets can be deleted); a status hint is shown instead.

After deleting a secret from Secret Detail, the screen attempts to reload (which may surface a 404 in the status bar — this is expected and acceptable in this cut).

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

Press `e` to toggle the live SSE feed pane at the bottom of the screen. The pane shows the 8 most recent server-sent events (newest first), in real time as secrets change.

When an event matches the current screen's project/environment/path, a yellow `●` indicator appears and the status bar suggests pressing `R` to refresh.

The feed works over both UDS and TCP connections; on TCP the bearer token is attached automatically. If the SSE subscription fails at startup (e.g. auth error or network issue), the feed is silently disabled and a status hint is shown.

## Audit screen

Press `a` from anywhere to open the Audit log. It shows a paginated table of audit events with columns: timestamp, actor, action, and resource.

Use `n` / `p` to page forward / backward. Use `/` to filter visible rows. Press `Esc` or `h` to return to the Projects screen.
