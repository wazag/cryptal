# Cryptal Phase 5.D — TUI Admin Mutations: Design + Plan

> **Status:** Approved (autonomous + best-judgment scope decision). 2026-06-25. Final cut of the Terminal UI. **Makes the 5.C admin read screens read-write** — the last and highest-risk TUI work: it mints and reveals one-time secrets (access token, dynamic DB password, rotated root key) and accepts a secret input (provider DSN). Split into three sub-phases so the secret-handling cuts stay small and get focused review.

## Goal

Let the terminal/ops user perform admin actions without leaving the TUI: **assign/remove** role members, **create/delete** identities, **mint/revoke** access tokens, **rotate** the KMS and root keys, and **manage** dynamic-secret providers + leases (put/delete provider, issue/revoke credentials). Three of these surface a secret **exactly once** (minted token, issued DB password, env-backed rotated root key); one takes a secret **input** (provider admin DSN). The whole cut extends the `App.reveal` redaction discipline to cover these.

## Two new pieces of infrastructure

The 5.B overlays (single-field `input`, yes/no `confirm`) and the 5.C read screens stay. 5.D adds:

### 1. Multi-field **form overlay** (`App.form: Option<FormState>`)
The 5.B `input` overlay is single-field with a chained continuation — too thin for assign-member (identity + role + scope), create-identity (name + kind), mint-token (scope + expiry), or put-provider (name + kind + ttl + dsn + creation SQL + revocation SQL). The form overlay generalizes it:

```rust
pub enum FieldKind {
    /// Free text. `secret` ⇒ redact in Debug and (optionally) on screen.
    Text { secret: bool },
    /// Pick one of a fixed option list (role, kind, scope, provider kind).
    Select { options: Vec<String> },
}
pub struct FormField {
    pub label: String,
    pub value: String,        // current text, or the selected option for Select
    pub kind: FieldKind,
    pub optional: bool,       // empty allowed on submit
}
pub enum FormAction {        // what to emit when the form is submitted
    CreateIdentity,
    AssignMember,
    MintToken,
    PutProvider,
}
pub struct FormState {
    pub title: String,
    pub fields: Vec<FormField>,
    pub focused: usize,       // which field has focus
    pub action: FormAction,
}
```
**Interaction:** `Tab`/`Down` next field, `Shift-Tab`/`Up` previous, `Enter` submits the form (from any field), `Esc` cancels. On a `Text` field, chars/Backspace edit `value`. On a `Select` field, `←/→` (or `h/l`) cycle `options` into `value`. Submit validates (non-`optional` fields non-empty; numeric fields parse) and emits the action's `Cmd`; on a validation error it sets `app.status` and keeps the form open. The whole thing is a **pure** transition in `update` — the runtime only sees the resulting `Cmd`.

`FormState`/`FormField` carry a **hand-written `Debug`** that prints any `Text { secret: true }` field's `value` as `"<redacted>"` (the DSN, and any future secret field). Added to `App`'s redaction the same way `input`/`reveal` are.

### 2. **One-time secret** overlay (`App.secret_once: Option<SecretOnce>`)
Minting a token, issuing dynamic creds, and rotating an env-backed root key each return a secret that is shown **once** and never retrievable again. This overlay displays it with a loud "copy now — will not be shown again" banner; any key dismisses it and clears the value.

```rust
pub struct SecretOnce {
    pub title: String,        // "Access token minted", "Dynamic credentials", "New root key"
    pub label: String,        // "token", "password", "root key"
    pub value: String,        // the one-time secret — redacted in Debug, cleared on dismiss
    pub extra: Vec<(String, String)>, // non-secret context (username, expires, persisted=false…)
}
```
`SecretOnce.value` is redacted in its hand-written `Debug`; `App`'s `Debug` omits or redacts it. It is **never** written to disk, logged, placed on the SSE feed, or copied automatically (no clipboard in this cut — the user copies from the terminal, same security stance as 5.B's reveal). Dismiss (any key) sets `app.secret_once = None`. It is the only place these values ever live, and only transiently.

### Reused: the 5.B **confirm overlay**
All destructive admin actions route through the existing `confirm` overlay (extended `ConfirmAction`): remove member, delete identity, revoke token, **rotate KMS key**, **rotate root key**, delete provider, revoke lease. Key rotations get an extra-emphatic prompt.

### Overlay precedence in `handle_key`
Early-return order becomes: Ctrl-C → `secret_once` (any key dismisses) → `form` → `input` → `confirm` → `filter` → main match. Only one is ever open; `secret_once` is checked first so a freshly-minted secret can always be dismissed.

## New `Cmd` / `Msg` / results

New `Cmd` variants (each carries only what the client call needs; the **mint/issue/rotate ones return a secret**, handled specially in `execute_cmd`):
```rust
AssignMember { project: Option<String>, identity_id: String, role: String }
RemoveMember { project: Option<String>, identity_id: String, role: String }
CreateIdentity { name: String, kind: String }
DeleteIdentity { id: String }
MintToken { identity_id: String, scope: Vec<String>, expires_at: Option<i64> }
RevokeToken { token_id: String }
RotateKmsKey
RotateRootKey
PutProvider { project: String, name: String, kind: String, ttl: i64, dsn: String, creation_sql: Option<String>, revocation_sql: Option<String> }   // dsn redacted in Cmd Debug
DeleteProvider { project: String, name: String }
IssueCreds { project: String, provider: String, ttl: Option<i64> }
RevokeLease { project: String, lease_id: String }
```
`Cmd`'s hand-written `Debug` redacts `PutProvider.dsn` (mirrors `PutSecret.value`).

New `Msg` variant for the one-time-secret results:
```rust
Msg::SecretMinted(SecretOnce)   // runtime → update: open the secret_once overlay
```
Non-secret mutations reuse `Msg::Saved(String)` (which already refreshes the current screen). `execute_cmd`:
- `MintToken` → `mint_token` → `Msg::SecretMinted(SecretOnce { label:"token", value: resp.token, extra: [id, scope, expires] })`. **`resp.token` flows only into `SecretOnce`, never into a status string or log.**
- `IssueCreds` → `dynamic_issue_creds` → `Msg::SecretMinted(SecretOnce { label:"password", value: resp.password, extra:[username, expires] })`.
- `RotateRootKey` → `rotate_root_key(None)` → if `resp.persisted` ⇒ `Msg::Saved("root key rotated & persisted")`; else (env-backed) ⇒ `Msg::SecretMinted(SecretOnce { label:"root key", value: resp.new_root_key.unwrap(), extra:[("persisted","false")] })` with a "set CRYPTAL_ROOT_KEY and restart" note.
- `RotateKmsKey` → `rotate_kms_key` → `Msg::Saved(format!("re-wrapped {} project DEKs", resp.rotated_projects))`.
- `PutProvider`/`DeleteProvider`/`AssignMember`/`RemoveMember`/`CreateIdentity`/`DeleteIdentity`/`RevokeToken`/`RevokeLease` → `Msg::Saved(...)`. `PutProvider` drops the returned `ProviderConfigView` (`Ok(_)`) — no SQL/DSN echoed into a status.

`Msg::SecretMinted` in `update` sets `app.secret_once = Some(..)`, clears `loading`, and — because the underlying list changed — **also** returns the refresh `Cmd` for the current screen.

## Per-screen mutations & keybindings

Keys are added only to the relevant admin screen; all destructive ones go through `confirm`.
- **Members** — `a` assign (form: identity-id Text + role Select[owner/admin/member/viewer] + scope Select[instance / current-project, only if a project is in context]); `d` remove selected (→ confirm).
- **Identities** — `a` create (form: name Text + kind Select from `list_identity_kinds`, default "user"); `d` delete selected (→ confirm). (Identity-kind management itself stays out — low value in the TUI.)
- **Tokens** — `a` mint for the current identity (form: scope Text comma-separated → `Vec<String>` + expiry Text optional days/`-`); mint → **`secret_once`**. `d` revoke selected (→ confirm).
- **Rotation** — `k` rotate KMS (→ confirm → `Msg::Saved`); `o` rotate root (→ emphatic confirm → `Msg::Saved` if persisted, else **`secret_once`** with the new key).
- **Dynamic Secrets** — `a` put provider (form: name + kind Select[postgres] + ttl Text seconds + dsn **Text{secret:true}** + creation_sql Text optional + revocation_sql Text optional); `i` issue creds for the selected provider (form: ttl optional) → **`secret_once`** password; `D` delete provider (→ confirm); `x` revoke selected lease (→ confirm). (Selection within the two stacked tables: `active_list_len` becomes provider-count; leases get a separate small selector or are revoked via a lease-id form — see 5.D.3 detail.)

## Security (the crux of this phase)

- **One-time secrets** (minted token, issued password, env-backed root key) live **only** in `SecretOnce.value`, shown once, redacted in every `Debug`, cleared on dismiss. They never touch: a `Msg::Saved` string, the status bar, a log line, disk, or the SSE feed. No auto-copy/clipboard.
- **Secret input** (provider DSN) lives only in a `FormField` with `FieldKind::Text { secret: true }`, redacted in `FormState`/`App` `Debug`, dropped after the `Cmd` is emitted; `Cmd::PutProvider.dsn` is redacted in `Cmd` `Debug`; `execute_cmd` passes it straight to the client and the returned config (no DSN) is dropped.
- **Persisted-rotation path** never exposes a key (`rotate_root_key` persisted ⇒ only a status line).
- **Destructive gating** — every delete/revoke/rotate requires explicit `y` confirm; key rotations carry an emphatic prompt naming the consequence.
- **RBAC** — all are owner/admin server-side; a 403 surfaces via `Msg::Failed` in the status bar. No client-side role gating (fail closed at the daemon).
- **On-screen masking** — consistent with 5.B, typed secret inputs are shown as entered (the user's own value); the one-time-secret overlay shows the value (it must be copyable). Redaction is in Debug/logs, not the live render. Documented.

## Testing

Pure `update` tests (no TTY), per sub-phase:
- Form: open sets focused field; Tab/Shift-Tab move focus and wrap; `←/→` cycle Select options; text edit on Text fields; Enter validates (empty required → status, stays open) then emits the right `Cmd` with parsed values (scope split on commas, expiry days→`expires_at`, ttl parse); Esc cancels and drops the buffer; a `secret:true` field is redacted in `format!("{:?}", app)`.
- One-time secret: `Msg::SecretMinted` opens `secret_once`, sets `loading=false`, returns a refresh `Cmd`; any key dismisses and clears `value`; `format!("{:?}", app)` never contains the value.
- Confirm: each new `ConfirmAction` (`RemoveMember`/`DeleteIdentity`/`RevokeToken`/`RotateKms`/`RotateRoot`/`DeleteProvider`/`RevokeLease`) — `y` emits the right `Cmd`, `n`/Esc cancels.
- `execute_cmd` is covered indirectly; assert (in unit tests of the mapping where feasible) that a minted-token path never produces a `Msg::Saved` carrying the token.
- Overlay precedence: with `secret_once` open, `q`/`j`/`a` don't act (the secret is dismissed instead).

Gate each sub-phase: `cargo fmt`, `clippy -D warnings`, all workspace tests, `cargo deny check advisories`, `cargo audit`. No new deps.

## Decomposition (three sub-phases, each its own PR-worthy cut)

1. **5.D.1 — form overlay infra + non-secret mutations.** Build `FormState`/`FormField`/`FieldKind`/`FormAction` + the form key-routing + redacting `Debug`; reuse `confirm`. Wire **Identities** (create name+kind, delete) and **Members** (assign identity+role+scope, remove). New `Cmd::{CreateIdentity,DeleteIdentity,AssignMember,RemoveMember}` + `execute_cmd` + `Msg::Saved` refresh. No one-time secrets yet. Full `update` test suite for the form mechanism.
2. **5.D.2 — one-time-secret infra + Tokens + Rotation.** Build `SecretOnce` + the `secret_once` overlay (precedence-first key-capture) + `Msg::SecretMinted` + redacting `Debug`. Wire **Tokens** (mint→secret_once, revoke) and **Rotation** (rotate-kms confirm→Saved; rotate-root confirm→Saved-or-secret_once). The careful secret-handling cut — heavy review on "no token/key in any Saved/log".
3. **5.D.3 — Dynamic Secrets mutations + docs + finish.** Provider put (form incl. **secret DSN field**) / delete; issue creds → secret_once password; revoke lease. Lease/provider selection in the two-table screen. Update `docs/tui.md`, `CHANGELOG.md`, `docs/roadmap.md` (5.D done → **TUI feature-complete**; Phase 3 web next). Full gate → commit-by-commit review → PR → merge.

## Out of scope

Identity-kind CRUD in the TUI; token mint with arbitrary far-future expiry UX beyond a days field; provider kinds beyond postgres (matches the daemon); clipboard copy of one-time secrets (deliberate); editing existing provider SQL in place beyond re-put; mouse; theming. After 5.D the TUI is feature-complete and the next track is the **web dashboard (Phase 3)**.

## Roadmap

Phase 5 — Terminal UI: `5.A` read browser · `5.B` secret mutations · `5.C` admin read · **`5.D` admin mutations (this) → TUI feature-complete**. **Phase 3 — Web UI** follows.
