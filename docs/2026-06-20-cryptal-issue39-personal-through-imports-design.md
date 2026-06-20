# Cryptal #39 — Personal overrides through imports Design

> **Status:** Approved (autonomous). 2026-06-20. Final Phase 2 item — composes two existing resolution axes.

## Problem

Two resolution axes exist but don't compose:
- **Personal shadow** (`get_secret_resolved`): a viewer identity's personal secret shadows the shared value — single secret, no imports.
- **Import resolution** (`resolve_secrets_at`): walks the folder-import graph, but reads **shared only** (`type='shared' AND owner_identity_id IS NULL`).

So a fetch is either personal-resolved OR import-resolved, never both. #39 makes the import-resolved view also honor the viewer's personal overrides.

## Semantics (decision)

Personal overrides apply **at each secret's actual location** during the import walk. When the resolver reads a folder's local secrets (for the importing folder or any imported source folder), it overlays the viewer's personal secrets at that folder: a personal secret shadows the shared secret of the same name, and personal-only secrets appear. The (now personal-or-shared) effective value then flows through the import graph. This is consistent: personal shadowing happens where the secret lives; imports carry the effective value.

`is_personal` on a resolved secret is `true` iff its value came from a personal override.

## Changes

### core (`crates/cryptal-core/src/storage/secrets.rs`)
- `resolve_secrets_at(..., viewer: Option<&str>, ...)`: after seeding local **shared** secrets into `by_name`, overlay the viewer's **personal** secrets at the same folder (replace/insert by name, mark `is_personal=true`). Recurse into imports passing the same `viewer`. `viewer=None` → shared-only (current behavior).
- New conn-level helper `list_personal_secrets_in_folder(conn, aead, folder_id, owner) -> Vec<(name, value, version, ...)>` (decrypt with `aad_secret_value`).
- `get_secret_resolved(project, env, path, name, viewer, include_imports: bool) -> Result<(SecretWithValue, bool)>`: when `include_imports`, resolve the folder via `resolve_secrets_at(viewer)` and pick `name` from the resulting map (personal+imports composed); else the existing single-secret personal-shadow path. (Update the existing 5-arg callers.)
- `get_secret`/`list_secrets`: thread `viewer` into the resolver call on the `include_imports` path (add a `viewer: Option<&str>` param, or route through `get_secret_resolved`). Keep `viewer=None` behavior identical.

### daemon (`crates/cryptal-daemon/src/secrets.rs`)
- `get_one`: compose the query flags — `resolve=true` enables personal (viewer = the authenticated identity), `include_imports=true` enables the import walk; **both together → personal-through-imports**. Pass the viewer into the resolver path. `expand` continues to layer on top of whatever base is selected.

## Tests

- core integration (`tests/personal_imports.rs`): env `dev` imports from env `staging` (or a folder import); a shared secret `X` exists at the source; identity **alice** has a personal override for `X`; resolving with `viewer=alice, include_imports=true` → alice's value (`is_personal=true`); **bob** (no override) → shared value (`is_personal=false`); personal override on a **local** secret still shadows through a folder import chain; personal-only secret surfaces.
- client TCP e2e: over TCP (with an owner/member role), `GET ?resolve=true&include_imports=true` returns the personal-shadowed, import-resolved value for the token's identity.

## Surfaces (likely no signature change needed)

The client/Python/CLI already pass `resolve` and `include_imports` independently; with the core fix they compose end-to-end. Verify and document: `secrets.get(resolve=True, include_imports=True)` / `cryptal secrets get --resolve --imports` (add `--resolve` to the CLI get if absent) now yields personal-through-imports.

## Out of scope

Expansion (`${...}`) composed with personal+imports (that already layers via `get_secret_expanded(resolve=…)`; personal+imports now flows through its base). Personal overrides on import **provenance** display.
