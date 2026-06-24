# Cryptal Phase 5.C — TUI Admin Read Surfaces: Design + Plan

> **Status:** Approved (autonomous + best-judgment scope decision). 2026-06-25. Third cut of the Terminal UI. **Adds read-only admin/ops visibility screens** to `cryptal-tui`. Admin *mutations* (assign/remove member, create/delete identity, mint/revoke token, rotate keys, issue/revoke leases, put/delete provider) are deferred to **5.D** — they need a multi-field form mechanism and careful one-time-secret reveal flows (minted token, issued password, rotated root key), which warrant their own design + PR.

## Goal

Give the terminal/ops user read visibility into the instance's identity & access and key-ops state without leaving the TUI: **who holds which role** (members), **what identities exist**, **what tokens an identity has** (metadata), **key-rotation status**, and **dynamic-secret providers + leases**. All read-only — a safe, comprehensive admin dashboard layer that complements the 5.B secret read-write loop.

## Why read-first (and why this is its own cut)

5.A shipped the read browser, 5.B made it read-write; 5.C extends the same rhythm to the admin domain. The admin *reads* are low-risk and structurally identical to the existing list/table screens — they need no new input machinery and touch no secret plaintext (the relevant DTOs already exclude it: `AccessTokenMetaDto` has no token, `LeaseView` no password, `ProviderConfigView` no DSN, `RotationStatus` no key material). The admin *writes* are a different beast: `assign_member` needs an identity + role + scope, `mint_token` needs a multi-value scope + optional expiry, and three flows surface a secret exactly once (minted token, issued DB password, rotated root key) that must reuse and extend the `App.reveal` redaction discipline. Bundling writes here would balloon the PR and mix a low-risk render layer with the highest-risk secret-handling code in the TUI. Splitting keeps 5.C a tight, reviewable, secret-free render cut and lets 5.D focus on the form + one-time-reveal infrastructure.

## Architecture

The TUI stays strict MVU (`model`/`update`/`view` pure, `runtime` the only I/O). 5.C adds **screens and read commands** — no new modal/overlay state, no mutations.

### Admin hub (new global entry point)
A new key **`m`** (manage; currently unbound — verified against the existing scheme) opens an **Admin hub** screen from anywhere navigation-y: a simple menu list — `Members`, `Identities`, `Rotation`, `Dynamic Secrets`. `Enter`/`l` enters the selected screen; `Esc`/`h` returns to the previous screen (Projects by default). Tokens are reached by drilling into an identity (below), not from the hub.

### New `Screen` variants
```rust
Screen::Admin,        // the hub menu
Screen::Members,
Screen::Identities,
Screen::Tokens,       // tokens for a selected identity
Screen::Rotation,
Screen::DynamicSecrets,
```
Each needs arms added in: `App::active_list_len` (model.rs:254), `render_main` (view.rs:116), the breadcrumb (view.rs:60), `refresh_current` (update.rs:259), `descend`/`go_back` (update.rs:305/394), and the status-bar hint (view.rs:532) — the same per-screen touch-points 5.A/5.B already established.

### New `App` state (loaded lists + drill context)
```rust
pub admin_menu_selected: usize,          // selection within the hub (or reuse `selected`)
pub members: Vec<RoleAssignmentDto>,
pub identities: Vec<IdentityDto>,
pub tokens: Vec<AccessTokenMetaDto>,
pub tokens_identity: Option<IdentityDto>, // which identity the Tokens screen is showing
pub rotation: Option<RotationStatusResponse>,
pub dyn_providers: Vec<ProviderConfigView>,
pub dyn_leases: Vec<LeaseView>,
```
All non-sensitive — no change to the redacting `Debug` is required (but every new field is still added to the hand-written `App` `Debug` so it stays complete; `finish_non_exhaustive` may continue to omit the bulky non-sensitive lists, consistent with how `projects`/`events` are already omitted).

### New `Cmd` variants (read-only) → `execute_cmd` arms (runtime.rs)
```rust
Cmd::LoadMembers   { project: Option<String> }       // client.list_members(project.as_deref())
Cmd::LoadIdentities                                   // client.list_identities()
Cmd::LoadTokens    { identity_id: String }            // client.list_tokens(&identity_id)
Cmd::LoadRotation                                     // client.rotation_status()
Cmd::LoadDynamic   { project: String }                // join: dynamic_list_providers + dynamic_list_leases(all=true)
```
Each `Ok` ⇒ a new `Loaded` variant; `Err` ⇒ `Msg::Failed`. No `Msg::Saved`, no mutation.

### New `Loaded` variants
```rust
Loaded::Members(Vec<RoleAssignmentDto>),
Loaded::Identities(Vec<IdentityDto>),
Loaded::Tokens(Vec<AccessTokenMetaDto>),
Loaded::Rotation(RotationStatusResponse),
Loaded::Dynamic { providers: Vec<ProviderConfigView>, leases: Vec<LeaseView> },
```

### Project context for project-scoped screens
- **Members**: `list_members` takes `Option<&str>`. Use `app.project.as_deref()` — when a project is in context, show that project's assignments; at the top (no project) show **instance-scope** assignments (`None`). The breadcrumb/status names which scope is shown.
- **Dynamic Secrets**: providers/leases are strictly per-project. If `app.project` is `None`, do **not** call; set `app.status = Some("dynamic secrets are per-project — open a project first")` and stay on the hub. Only enter the screen when a project is in context.
- **Identities / Tokens / Rotation**: instance-level — no project needed.

### Screens / rendering (read-only tables)
- **Admin** — a `List` of the four entries.
- **Members** — `Table`: IDENTITY · SCOPE (`instance` or project slug) · ROLE · CREATED.
- **Identities** — `Table`: ID · NAME · KIND · CREATED. `Enter` on a row → `Screen::Tokens` for that identity (sets `tokens_identity`, emits `Cmd::LoadTokens`).
- **Tokens** — `Table`: ID · SCOPE (joined) · EXPIRES · CREATED · LAST USED. Header names the identity. **Metadata only — no token plaintext exists in this DTO.**
- **Rotation** — reuse the CLI's kms/root layout: KIND · LAST ROTATED · AGE · POLICY · DUE · COUNT (two rows). Reuse the existing `format_epoch_ms` helper.
- **Dynamic Secrets** — two stacked tables: Providers (NAME · KIND · DEFAULT TTL · UPDATED) and Leases (ID · USERNAME · CREATED · EXPIRES · REVOKED). **No DSN, no password** (excluded by DTO).

All tables reuse the existing audit-table rendering style and the `active_filter` helper where a list is long.

### Navigation summary
`m` → Admin hub. In hub: `j/k` move, `Enter` enter screen, `Esc` back to Projects. In a screen: `j/k` move, `R` refresh, `Esc`/`h` back to hub (Tokens `Esc` → Identities). `/` filter where it helps. `q` quits. Live feed (`e`) and audit (`a`) remain globally available.

## Security

- **No secret plaintext** is loaded or rendered anywhere in this cut — verified against every DTO used (`AccessTokenMetaDto`, `LeaseView`, `ProviderConfigView`, `RotationStatusResponse`, `RoleAssignmentDto`, `IdentityDto` carry no value/token/password/DSN/key). The minted-token / issued-password / rotated-root-key flows that DO surface a one-time secret are all **writes** and are deferred to 5.D.
- All admin reads are RBAC-gated server-side (most are owner/admin); a 403 surfaces via `Msg::Failed` in the status bar (e.g. a viewer opening Members sees a clean error, not a crash).
- Pure client of the existing API; no new network surface; no change to the redacting `Debug` semantics (additions are non-sensitive metadata).

## Testing

Pure `update` table-driven tests (no TTY):
- `m` opens the Admin hub from Projects; `Esc` returns to Projects.
- Hub `Enter` on each entry sets the right `Screen` and emits the right `Cmd` (Members→`LoadMembers`, Identities→`LoadIdentities`, Rotation→`LoadRotation`).
- Dynamic entry with `app.project = None` does **not** emit `Cmd::LoadDynamic`, sets a status, stays on the hub; with a project set it emits `Cmd::LoadDynamic { project }`.
- Members `Cmd` carries `app.project` (Some vs None) correctly.
- `Enter` on an Identities row sets `tokens_identity` and emits `Cmd::LoadTokens { identity_id }`; `Esc` from Tokens returns to Identities.
- Each `Loaded::*` arm populates the right list and resets `selected = 0`.
- `active_list_len` returns the right length for every new screen (no panic on empty / selection bounds).
- `go_back` from each screen lands on the correct parent.

Gate: `cargo fmt`, `clippy -D warnings`, all workspace tests, `cargo deny check advisories` (no new deps), `cargo audit`. No render tests.

## Decomposition

1. **5.C.1 — hub + Members + Identities + Rotation.** Add the `Screen`/`Cmd`/`Loaded` variants and `App` fields; the `m` hub key + hub screen; Members, Identities, Rotation screens (read commands, `execute_cmd` arms, table renderers); all per-screen touch-point arms (`active_list_len`/`refresh_current`/`descend`/`go_back`/breadcrumb/status); help-overlay "Admin" section. `update` tests for hub nav + the three loads.
2. **5.C.2 — Tokens + Dynamic Secrets + docs.** Tokens screen (drill from Identities, `LoadTokens`); Dynamic Secrets screen (providers + leases, project-gated `LoadDynamic`); their renderers + nav arms. Update `docs/tui.md` (admin screens + `m` key), `CHANGELOG.md`, `docs/roadmap.md` (5.C done, 5.D = admin mutations). Full gate → commit-by-commit review → PR → merge.

## Out of scope (→ 5.D and beyond)

All admin **mutations**: assign/remove member, create/update/delete identity + identity kinds, mint/revoke token (one-time token reveal), rotate KMS/root key (one-time root-key reveal), issue/revoke dynamic leases (one-time password reveal), put/delete dynamic provider. These need a multi-field form mechanism (identity+role+scope, scope-list+expiry, provider DSN+SQL) and an extension of the reveal-redaction discipline to one-time secrets — the **5.D** track. Also still out: personal-secret writes, `prune_versions`, tag/import editing, copy-to-clipboard, mouse, theming. The **web dashboard (Phase 3)** follows the TUI track.

## Roadmap

Phase 5 — Terminal UI: `5.A` read browser (done); `5.B` secret mutations (done); **`5.C` admin read surfaces (this)**; `5.D` admin mutations. **Phase 3 — Web UI** sequenced after the TUI.
