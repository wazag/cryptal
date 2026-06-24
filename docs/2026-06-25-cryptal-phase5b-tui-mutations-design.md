# Cryptal Phase 5.B — TUI Secret Mutations: Design + Plan

> **Status:** Approved (autonomous + best-judgment scope decision). 2026-06-25. Second cut of the Terminal UI. **Makes the read-only ratatui browser read-write for the core secret loop.** Admin surfaces (members/tokens/identities/rotation actions/dynamic-secrets) are deliberately deferred to **5.C** — each is a whole screen and a separate reviewable PR.

## Goal

Add write actions to the `cryptal-tui` browser so a terminal/ops user can manage secrets without dropping to the CLI: **set/edit** a secret value, **create a folder**, **delete** a secret, and **restore** a prior version — all from the existing navigation, guarded by a confirm step for destructive actions, with the same Elm-style purity and secret-handling discipline established in 5.A.

This cut is **shared-secret CRUD + folders + version restore**. Out of scope (→ 5.C and beyond): personal-secret writes, admin surfaces (rotation actions, dynamic-secret providers/leases, members/identities/tokens management), tags/imports editing, copy-to-clipboard, mouse, theming.

## Why this scope

The daily power-user loop is *navigate → read → change a value → confirm*. That loop is `put_secret` + `delete_secret` + `create_folder` + `restore_secret_version`, and it is fully served by **one reusable input overlay** and **one reusable confirm overlay**. Admin surfaces share neither the navigation context nor the input shape (they need distinct list screens and drill-downs), so folding them in would bloat the PR and the review. Keeping 5.B to the secret loop yields a complete, shippable tool and a tight review. Notably, `restore_secret_version`/`prune_versions` exist on the client but have **no CLI surface** — the TUI is their first interactive home (restore in this cut; prune deferred).

## Architecture — two reusable overlays

The TUI is strict MVU (`model`/`update` pure, `view` render-only, `runtime` the only I/O). 5.B adds two pieces of modal state to `App`, both modeled on the existing `filter_input_mode` block (update.rs:81) and `render_help_overlay` (view.rs:579):

### 1. Input overlay (`App.input: Option<InputState>`)
A single-field text-capture overlay with a typed continuation. While `input.is_some()`, `handle_key` routes characters to the buffer (exactly like filter-input mode) and ignores navigation keys. Enter submits, Esc cancels.

```rust
/// What to do with the captured buffer on submit. Carries any state
/// already gathered so multi-field flows (name → value) chain without
/// a separate stack.
pub enum InputAction {
    /// Step 1 of "new secret": captured the name; on submit re-open the
    /// overlay as `SecretValue { name }`.
    NewSecretName,
    /// Step 2 (or "edit existing"): captured the value; on submit emit
    /// `Cmd::PutSecret`. `name` is known (from step 1 or the detail screen).
    SecretValue { name: String },
    /// Captured a folder name; on submit emit `Cmd::CreateFolder`.
    NewFolderName,
}

pub struct InputState {
    pub prompt: String,      // label shown in the overlay ("New secret name", "Value", "Folder name")
    pub buffer: String,      // typed text
    pub action: InputAction, // continuation
    pub secret: bool,        // true when `buffer` holds a secret value → redact in Debug
}
```

**Multi-field flow** (new secret = name then value) is expressed by `InputAction::NewSecretName` re-opening the overlay with `SecretValue { name }` on submit — no extra stack, each step is a pure transition. Editing an existing secret jumps straight to `SecretValue { name }` (name from `detail_secret`). Comment is **not** prompted in this cut (passed as `None`) — keep the overlay single-field; revisit if users ask.

### 2. Confirm overlay (`App.confirm: Option<ConfirmState>`)
A yes/no gate for destructive actions. While `confirm.is_some()`, `y` confirms (emits the pending `Cmd`), `n`/Esc cancels; all other keys ignored.

```rust
pub enum ConfirmAction {
    DeleteSecret { name: String },
    RestoreVersion { version: i64 },
}
pub struct ConfirmState {
    pub prompt: String,           // "Delete secret 'API_KEY'? (y/N)"
    pub action: ConfirmAction,
}
```

### New `Cmd` variants (model.rs) → `execute_cmd` arms (runtime.rs)
```rust
Cmd::PutSecret      { project, env, path, name, value }
Cmd::DeleteSecret   { project, env, path, name }
Cmd::RestoreVersion { project, env, path, name, version }
Cmd::CreateFolder   { project, env, parent_path, name }
```
Each maps to the client call (`put_secret`/`delete_secret`/`restore_secret_version`/`create_folder`) → `Ok` ⇒ `Msg::Saved(String)` (human status), `Err(e)` ⇒ `Msg::Failed(format!(...))`. `put_secret`'s returned `SecretWithValueDto` carries the plaintext — runtime **discards it** (does not forward the value into any `Msg`); only a redacted confirmation string is surfaced.

### New `Msg::Saved(String)` (model.rs) → refresh-on-success (update.rs)
`update` gains a `Msg::Saved(s)` arm that sets `app.status = Some(s)`, clears `loading`, and **returns refresh `Cmd`s** for the current screen (so the Browser/SecretDetail list reflects the change). This is the first `Msg` arm besides `Key` that emits `Cmd`s — `apply_loaded` stays `vec![]`; only `Saved` triggers a re-fetch.

### Keybindings (only active when no overlay is open)
- **Browser** — `n`: new secret (→ input: name then value); `N`: new folder (→ input: folder name); `d`: delete the selected secret (→ confirm). `d`/`n` on a folder row: status hint "not a secret" / descend-then-add.
- **SecretDetail** — `s`: set/edit value (→ input: value, name known); `d`: delete this secret (→ confirm); `u`: restore the selected version (→ confirm) — version chosen via the existing `selected` index into `detail_versions`.

All new keys documented in the help overlay. Lowercase = create/edit, matching the existing flat scheme; destructive `d`/`u` always go through the confirm overlay.

## Security

- **Typed secret value** lives only in `InputState.buffer` with `secret=true`; `App`'s hand-written `Debug` (model.rs:311) is extended so a `secret` input buffer prints `"<redacted>"` (same treatment as `reveal`). Cleared on submit and cancel. Never logged, never persisted, never placed on the SSE feed.
- **`put_secret`'s returned plaintext** is dropped in `execute_cmd` — never forwarded into a `Msg` or the status line.
- **On-screen value is not masked** while typing (matches the CLI, which echoes `secrets set` values; masking hurts usability for self-entered secrets). The redaction is in `Debug`/logs, not the live render. Documented as a deliberate choice.
- **Destructive actions** (delete, restore) require explicit `y` in the confirm overlay — no single-keystroke deletion.
- Writes are RBAC-gated server-side (member+); a 403 surfaces via `Msg::Failed` in the status bar, no special handling.
- No new network surface — pure client of the existing API over the existing UDS/TCP+token transport.

## Testing

Pure `update` table-driven tests (the established pattern, no TTY):
- Input overlay: `n` opens name input; submitting name re-opens value input with the name carried; submitting value emits `Cmd::PutSecret { name, value }` and closes the overlay; Esc at either step cancels and clears the buffer. `N` → folder name → `Cmd::CreateFolder`. `s` on SecretDetail opens value input with the detail name.
- Confirm overlay: `d` opens confirm; `y` emits `Cmd::DeleteSecret`/closes; `n`/Esc cancels with no `Cmd`. `u` with a selected version emits `Cmd::RestoreVersion { version }`.
- While an overlay is open, navigation keys (`j`/`k`/Enter/`q`) are captured by the overlay, not acted on (no nav, no quit).
- `Msg::Saved` sets status and returns the correct refresh `Cmd` for Browser vs SecretDetail.
- Redaction: `format!("{:?}", app)` with a `secret=true` input buffer set does **not** contain the buffer contents.
- Selection bounds unchanged (empty list: `u` with no versions emits nothing).

Gate: `cargo fmt`, `clippy -D warnings`, all workspace tests, `cargo deny check advisories` (no new deps — ratatui/crossterm already in tree), `cargo audit`. No render tests (eyeballed).

## Decomposition

1. **5.B.1 — input overlay + creates.** Add `InputState`/`InputAction`, `Cmd::{PutSecret,CreateFolder}`, `Msg::Saved`; extend `Debug` redaction; the input-mode key routing in `handle_key`; `execute_cmd` arms; `view` input overlay + help/status updates; refresh-on-Saved. Keys: `n` (new secret), `N` (new folder), `s` (edit value on detail). `update` tests for the input flow + redaction.
2. **5.B.2 — confirm overlay + destructive actions + docs.** Add `ConfirmState`/`ConfirmAction`, `Cmd::{DeleteSecret,RestoreVersion}`; confirm-mode key routing (`d`, `u`); `execute_cmd` arms; `view` confirm overlay. `update` tests for confirm/cancel + restore-by-selection. Update `docs/tui.md`, `CHANGELOG.md`, `docs/roadmap.md` (5.B done, 5.C = admin surfaces). Full gate → commit-by-commit review → PR → merge.

## Out of scope (→ 5.C and beyond)

Personal-secret writes (separate namespace + a personal/shared toggle on the input form); admin surfaces (rotation actions, dynamic-secret providers/leases issue/revoke, members/identities/tokens management) — the **5.C** track; `prune_versions`; editing tags/imports; comment capture on set; copy-to-clipboard; mouse; theming. The **web dashboard (Phase 3)** remains the separate track after the TUI is read-write.

## Roadmap

Phase 5 — Terminal UI: `5.A` read-only browser + live feed (done); **`5.B` secret mutations (this)**; `5.C` admin surfaces. **Phase 3 — Web UI** sequenced after the TUI.
