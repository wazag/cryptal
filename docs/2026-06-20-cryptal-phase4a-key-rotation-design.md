# Cryptal Phase 4.A — Key rotation (RK + KK) Design + Plan

> **Status:** Approved (autonomous, best-judgment). 2026-06-20. Closes #21. First Phase 4 sub-project.

## Goal

Rotate the two upper layers of the key hierarchy without re-encrypting secrets:
- **Root Key (RK) rotation** — re-wrap the KMS key (KK) under a new RK.
- **KMS/KK rotation** — generate a new KK and re-wrap every project DEK under it.

Secret values (sealed under per-project DEKs) are untouched by both; DEKs are untouched by RK rotation. Each rotation is a single transaction (atomic; no partial state).

## Key hierarchy (current)

RK (external: `CRYPTAL_ROOT_KEY` env, else `<config_dir>/root.key`, 0600) → `wrap_key(RK, KK, AAD_KMS_KEY)` = `kms_key.key_wrapped` (single row id=1) → `wrap_key(KK, DEK, aad_project_dek(pid))` = `project.dek_wrapped` (per project) → secrets sealed with DEK + `aad_secret_value(secret_id, version)`.

## Decisions

### KK rotation — `Storage::rotate_kms_key(actor_id: Option<&str>) -> Result<()>`
Single `with_tx`:
1. `new_kk = Key32::random()`.
2. For every project: `dek = unwrap_key(old_kk, project.dek_wrapped, aad_project_dek(pid))`; `project.dek_wrapped = wrap_key(new_kk, dek, aad_project_dek(pid))`; UPDATE.
3. `kms_key.key_wrapped = wrap_key(root_key, new_kk, AAD_KMS_KEY)`; UPDATE (+ `created_at`).
4. Audit `key:rotate-kms` (metadata: project count).
After commit: swap the in-memory `self.kms_key = new_kk` and **invalidate the PDK cache** (so cached DEKs aren't stale — though DEK *values* are unchanged, the cache is keyed by project and holds the DEK; the DEK value is the same after KK rotation, so the cache stays valid — but clear it defensively/document). RK unchanged.

### RK rotation — `Storage::rotate_root_key(new_root_key: Key32, actor_id: Option<&str>) -> Result<()>`
Single `with_tx`: `kms_key.key_wrapped = wrap_key(new_root_key, self.kms_key, AAD_KMS_KEY)`; UPDATE. Audit `key:rotate-root`. After commit: swap in-memory `self.root_key = new_root_key`. KK + DEKs + secrets unchanged. (The new RK must then be made durable for the next daemon start — handled at the daemon layer, see below.)

Both: `Storage` needs interior mutability for `kms_key`/`root_key` (they're currently owned `Key32`). Wrap them in a small `Mutex`/`RwLock` (or `arc_swap`) — minimal change; the rest of the code reads them via the existing `kms_key()` accessor (update it to clone out of the lock). Keep it clean and lock-scoped.

## Daemon surface

Admin routes (PROTECTED router; require **owner** — capability `*:*:*`, i.e. only an instance owner; register with a `(Domain, Action)` that only owner satisfies, e.g. a new `Domain::Admin` + `Action::Admin`, or simply require the route via the existing cap model so non-owner → 403):
- `POST /v1/admin/rotate-kms-key` → `rotate_kms_key(actor)`; returns `{ rotated_projects: n }`.
- `POST /v1/admin/rotate-root-key` (body optional `{ new_root_key?: <base64> }`): if absent, generate a fresh `Key32`. Call `rotate_root_key(new_rk, actor)`. **Persistence:** if the daemon is **file-backed** (no `CRYPTAL_ROOT_KEY` env), write the new RK to `<config_dir>/root.key` (0600) so it survives restart; if **env-backed**, do NOT/cannot persist — return the new RK (base64) in the response with `persisted: false` + a warning that the operator must update `CRYPTAL_ROOT_KEY`. Response: `{ persisted: bool, new_root_key?: <base64 only when not persisted> }`. The daemon needs to know its RK source + config_dir — thread that into `AppState` (a small `RootKeySource { File(PathBuf), Env }`).
- UDS: these are owner-gated like everything; over UDS (anonymous/trusted) they should still work for local admin — confirm the UDS path allows them (UDS has no auth layer, so it's allowed locally; that's consistent with the local-trust model).

## Client + CLI

- client: `rotate_kms_key() -> RotateKmsResponse`, `rotate_root_key(new_key: Option<&str>) -> RotateRootResponse`.
- CLI: `cryptal admin rotate-kms-key`; `cryptal admin rotate-root-key [--new-key <b64>] [--yes]` (destructive-ish → confirm unless `--yes`; print the returned new RK + persistence status; if `persisted=false`, loudly tell the operator to save it). Honor `--quiet`/`--json`.

## Testing

- **KK rotation** (core): create projects + secrets; `rotate_kms_key`; secrets still decrypt to the same plaintext; reopen the DB with the SAME RK → recovers the rotated KK and reads secrets; the `kms_key.key_wrapped` blob changed; project `dek_wrapped` blobs changed.
- **RK rotation** (core): `rotate_root_key(new_rk)`; in-memory reads still work; reopen with **new RK** works; reopen with **old RK** fails (KK unwrap fails); secrets read identically after.
- **combined**: rotate KK then RK then read; rotate twice.
- daemon/e2e: `POST /v1/admin/rotate-kms-key` over UDS → 200, secrets still readable; non-owner over TCP → 403; rotate-root-key file-backed → `persisted:true` + restart-equivalent (reopen) works; env-backed → `persisted:false` + key returned.
- CLI integration: `cryptal admin rotate-kms-key` succeeds; `rotate-root-key` prints status.
- Security: no key material in audit metadata or logs (only counts/flags); the returned RK appears only in the rotate-root-key response when not persisted (document that it transits once, like a minted token).

## Decomposition

1. **4.A.1 core**: interior-mutable RK/KK in `Storage` + `rotate_kms_key` + `rotate_root_key` + audit + core tests.
2. **4.A.2 surface**: daemon admin routes + RootKeySource/persistence + client + CLI + docs (`operations.md` rotation runbook, CHANGELOG, roadmap) + full gate + review + PR + merge.

## Out of scope (this cut)

Per-project **DEK rotation** + secret re-encryption (a heavier follow-up); scheduled/automatic rotation (Phase 4.B); rotation history beyond audit; multi-RK / key-versioning.
