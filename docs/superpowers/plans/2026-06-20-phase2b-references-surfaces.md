# Phase 2.B References — Python SDK + CLI + Docs Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire secret-reference expansion (`${...}` opt-in `expand` flag) into the Python SDK and CLI, add integration tests, and document everything.

**Architecture:** The Rust client already has `get_secret_expanded(project, env, path, name, resolve: bool)` which calls `?expand=true&resolve={bool}` on the daemon GET. We add a PyO3 wrapper in `cryptal-py`, extend `SecretsAPI.get` in `__init__.py`, add `--expand` to the `secrets get`, `run`, and `export` CLI commands, write tests, and update docs.

**Tech Stack:** Rust (pyo3, clap), Python (cryptal SDK, pytest), maturin, ruff, ty, cargo clippy.

---

## File Map

### Modified

- `crates/cryptal-py/src/lib.rs` — add `get_secret_expanded` native method
- `python/cryptal/__init__.py` — extend `SecretsAPI.get` with `expand: bool = False`
- `python/cryptal/cryptal_rust.pyi` — add `get_secret_expanded` stub
- `crates/cryptal-cli/src/main.rs` — add `--expand` to `SecretsGetArgs`, `RunArgs`, `ExportArgs`; thread through dispatch
- `crates/cryptal-cli/src/commands/secrets.rs` — `get` fn accepts `expand: bool`
- `crates/cryptal-cli/src/commands/run.rs` — `collect_env` accepts `expand: bool`, `run` fn accepts `expand: bool`
- `crates/cryptal-cli/src/commands/export.rs` — `run` fn accepts `expand: bool`
- `docs/cli.md` — document `--expand` on `secrets get`, `run`, `export`; link to `references.md`
- `docs/python-sdk.md` — document `expand=True` on `secrets.get`; link to `references.md`
- `docs/roadmap.md` — mark 2.B references done
- `CHANGELOG.md` — add 2.B entry under `[Unreleased]`
- `mkdocs.yml` — add `references.md` to nav

### Created

- `tests/python/test_references_e2e.py` — pytest e2e for expand=True
- `docs/references.md` — grammar, escape, semantics, errors, opt-in rule

---

## Task 1: PyO3 native method `get_secret_expanded`

**Files:**
- Modify: `crates/cryptal-py/src/lib.rs` (after `get_secret_resolved` at ~line 697)

- [ ] **Step 1: Add `get_secret_expanded` method to the `Client` impl block in `lib.rs`**

  In `crates/cryptal-py/src/lib.rs`, after the `get_secret_resolved` method (around line 718), add:

  ```rust
      fn get_secret_expanded(
          &self,
          py: Python<'_>,
          project: &str,
          env: &str,
          path: &str,
          name: &str,
          resolve: bool,
      ) -> PyResult<Py<PyDict>> {
          let c = self.inner.clone();
          let project = project.to_string();
          let env = env.to_string();
          let path = path.to_string();
          let name = name.to_string();
          let dto = py
              .detach(|| {
                  self.runtime.block_on(async move {
                      c.get_secret_expanded(&project, &env, &path, &name, resolve)
                          .await
                  })
              })
              .map_err(map_err)?;
          secret_value_dto_to_dict(py, &dto)
      }
  ```

- [ ] **Step 2: Build and verify compilation**

  Run: `~/.cargo/bin/cargo build -p cryptal-py 2>&1 | tail -20`
  Expected: `Compiling cryptal-py` followed by `Finished` with no errors.

- [ ] **Step 3: Run clippy on cryptal-py**

  Run: `~/.cargo/bin/cargo clippy -p cryptal-py --all-targets -- -D warnings 2>&1 | tail -20`
  Expected: No warnings or errors.

- [ ] **Step 4: Commit**

  ```bash
  git add crates/cryptal-py/src/lib.rs
  git commit -m "feat(py): add get_secret_expanded native method"
  ```

---

## Task 2: Update `cryptal_rust.pyi` stub

**Files:**
- Modify: `python/cryptal/cryptal_rust.pyi`

- [ ] **Step 1: Add `get_secret_expanded` to the stub**

  In `python/cryptal/cryptal_rust.pyi`, after the `get_secret_resolved` stub (~line 117), add:

  ```python
      def get_secret_expanded(
          self,
          project: str,
          env: str,
          path: str,
          name: str,
          resolve: bool = False,
      ) -> dict[str, Any]: ...
  ```

- [ ] **Step 2: Run ty check**

  Run: `uv run ty check python/cryptal 2>&1 | tail -20`
  Expected: No errors.

- [ ] **Step 3: Commit**

  ```bash
  git add python/cryptal/cryptal_rust.pyi
  git commit -m "feat(py): add get_secret_expanded stub to cryptal_rust.pyi"
  ```

---

## Task 3: Extend `SecretsAPI.get` with `expand` kwarg

**Files:**
- Modify: `python/cryptal/__init__.py` — `SecretsAPI.get` method

- [ ] **Step 1: Update `SecretsAPI.get` signature and dispatch logic**

  In `python/cryptal/__init__.py`, replace the `get` method of `SecretsAPI` (lines 131-145):

  ```python
      def get(
          self,
          project: str,
          env: str,
          *,
          path: str,
          name: str,
          include_tags: bool = False,
          include_imports: bool = False,
          resolve: bool = False,
          expand: bool = False,
      ) -> dict[str, Any]:
          if expand:
              return self.native.get_secret_expanded(project, env, path, name, resolve)
          if resolve:
              return self.native.get_secret_resolved(project, env, path, name)
          return self.native.get_secret(project, env, path, name, include_tags, include_imports)
  ```

- [ ] **Step 2: Run ruff and ty**

  Run: `uv run ruff check python/ tests/ 2>&1 | tail -20 && uv run ty check python/cryptal 2>&1 | tail -20`
  Expected: No errors.

- [ ] **Step 3: Commit**

  ```bash
  git add python/cryptal/__init__.py
  git commit -m "feat(py): secrets.get(expand=True) dispatches to get_secret_expanded"
  ```

---

## Task 4: Write pytest e2e test for references

**Files:**
- Create: `tests/python/test_references_e2e.py`

The test creates a daemon, puts a `HOST` secret in `/svc/`, puts `URL` referencing it, and checks `secrets.get(..., expand=True)` returns the expanded value. Also tests `$$` literal escape passthrough.

- [ ] **Step 1: Write the test file**

  Create `tests/python/test_references_e2e.py`:

  ```python
  """E2E tests for secret-reference expansion (Phase 2.B)."""

  import sys

  import pytest


  @pytest.fixture()
  def ref_daemon(cryptal_client):
      """Return a cryptal client that has a project with reference secrets set up."""
      c = cryptal_client
      c.projects.create("reftest", "Ref Test")
      c.environments.create("reftest", "dev", "Development")
      c.folders.create("reftest", "dev", parent_path="/", name="svc")
      # Shared value: /svc/HOST = "db.internal"
      c.secrets.put("reftest", "dev", path="/svc", name="HOST", value="db.internal")
      # Reference: /svc/URL = "${HOST}" (same folder → /svc/HOST)
      c.secrets.put("reftest", "dev", path="/svc", name="URL", value="${HOST}")
      # Escaped reference: should remain literal "literally ${HOST}"
      c.secrets.put("reftest", "dev", path="/svc", name="ESC", value="literally $${HOST}")
      return c


  @pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
  def test_expand_same_folder_reference(ref_daemon):
      """${HOST} in /svc/URL expands to the value of /svc/HOST."""
      c = ref_daemon
      result = c.secrets.get("reftest", "dev", path="/svc", name="URL", expand=True)
      assert result["value"] == "db.internal"


  @pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
  def test_expand_false_returns_raw_reference(ref_daemon):
      """Without expand=True the stored ${...} literal is returned unchanged."""
      c = ref_daemon
      result = c.secrets.get("reftest", "dev", path="/svc", name="URL", expand=False)
      assert result["value"] == "${HOST}"


  @pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
  def test_expand_dollar_dollar_escape(ref_daemon):
      """$${HOST} expands to the literal string ${HOST} (escape sequence)."""
      c = ref_daemon
      result = c.secrets.get("reftest", "dev", path="/svc", name="ESC", expand=True)
      assert result["value"] == "literally ${HOST}"


  @pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
  def test_expand_absolute_path_reference(ref_daemon):
      """${/svc/HOST} (absolute path reference) expands correctly."""
      c = ref_daemon
      # Put a secret at / that references /svc/HOST via absolute path
      c.secrets.put("reftest", "dev", path="/", name="ABSREF", value="${/svc/HOST}")
      result = c.secrets.get("reftest", "dev", path="/", name="ABSREF", expand=True)
      assert result["value"] == "db.internal"


  @pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
  def test_expand_composes_with_resolve(ref_daemon):
      """expand=True with resolve=True still works (uses expanded shared value when no personal override)."""
      c = ref_daemon
      result = c.secrets.get("reftest", "dev", path="/svc", name="URL", expand=True, resolve=True)
      # No personal secret → same as shared expanded
      assert result["value"] == "db.internal"
  ```

- [ ] **Step 2: Build wheel and run the new tests (no-run first to confirm they load)**

  Run: `maturin develop --uv 2>&1 | tail -5`
  Expected: `Installed cryptal` with no errors.

  Run: `uv run pytest tests/python/test_references_e2e.py --collect-only 2>&1 | tail -20`
  Expected: Lists 5 test items with no collection errors.

- [ ] **Step 3: Run the tests**

  Run: `uv run pytest tests/python/test_references_e2e.py -v 2>&1 | tail -30`
  Expected: All 5 tests pass (`5 passed`).

- [ ] **Step 4: Commit**

  ```bash
  git add tests/python/test_references_e2e.py
  git commit -m "test(py): e2e tests for secret-reference expand"
  ```

---

## Task 5: CLI — add `--expand` to `secrets get`

**Files:**
- Modify: `crates/cryptal-cli/src/main.rs` — `SecretsGetArgs`, `dispatch_secrets`
- Modify: `crates/cryptal-cli/src/commands/secrets.rs` — `get` function

- [ ] **Step 1: Add `--expand` field to `SecretsGetArgs` in `main.rs`**

  In `crates/cryptal-cli/src/main.rs`, replace the `SecretsGetArgs` struct (lines 258-266):

  ```rust
  #[derive(Parser)]
  struct SecretsGetArgs {
      /// Secret name.
      name: String,

      /// Use the import-resolved view.
      #[arg(long)]
      imports: bool,

      /// Expand `${...}` secret references in the returned value.
      #[arg(long)]
      expand: bool,
  }
  ```

- [ ] **Step 2: Thread `expand` through `dispatch_secrets` in `main.rs`**

  In `dispatch_secrets` (around line 1069), replace the `SecretsCmd::Get` arm:

  ```rust
          SecretsCmd::Get(args) => {
              commands::secrets::get(project, env, path, &args.name, args.imports, args.expand, json).await
          }
  ```

- [ ] **Step 3: Update `get` function signature in `secrets.rs`**

  In `crates/cryptal-cli/src/commands/secrets.rs`, replace the `get` function (starting at line 162):

  ```rust
  pub async fn get(
      project: Option<&str>,
      env: Option<&str>,
      path: Option<&str>,
      name: &str,
      imports: bool,
      expand: bool,
      json: bool,
  ) -> Result<(), CliError> {
      let (client, ctx) = resolve_context_and_client(project, env, path).await?;

      let secret = if expand {
          client
              .get_secret_expanded(
                  &ctx.project,
                  &ctx.env,
                  &ctx.path,
                  name,
                  false, // resolve
              )
              .await
              .map_err(CliError::from)?
      } else {
          client
              .get_secret(
                  &ctx.project,
                  &ctx.env,
                  &ctx.path,
                  name,
                  false, // include_tags
                  imports,
              )
              .await
              .map_err(CliError::from)?
      };

      if json {
          return print_json(&to_json_view(&secret, true));
      }

      // Scripting-clean: value + single trailing newline.
      println_value(&secret.value);
      Ok(())
  }
  ```

- [ ] **Step 4: Build and clippy**

  Run: `~/.cargo/bin/cargo build -p cryptal-cli 2>&1 | tail -20`
  Expected: `Finished` with no errors.

  Run: `~/.cargo/bin/cargo clippy -p cryptal-cli --all-targets -- -D warnings 2>&1 | tail -20`
  Expected: No warnings.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/cryptal-cli/src/main.rs crates/cryptal-cli/src/commands/secrets.rs
  git commit -m "feat(cli): secrets get --expand"
  ```

---

## Task 6: CLI — add `--expand` to `run` and `export`

**Files:**
- Modify: `crates/cryptal-cli/src/main.rs` — `RunArgs`, `ExportArgs`, dispatch arms
- Modify: `crates/cryptal-cli/src/commands/run.rs` — `collect_env`, `run` fn
- Modify: `crates/cryptal-cli/src/commands/export.rs` — `run` fn

- [ ] **Step 1: Add `--expand` to `RunArgs` and `ExportArgs` in `main.rs`**

  Replace the `RunArgs` struct (around line 297):

  ```rust
  #[derive(Parser)]
  struct RunArgs {
      /// Include secrets from sub-folders.
      #[arg(long)]
      recursive: bool,

      /// Use the import-resolved view.
      #[arg(long)]
      imports: bool,

      /// Expand `${...}` secret references in injected values.
      #[arg(long)]
      expand: bool,

      /// Command and arguments to execute.
      #[arg(last = true, required = true)]
      cmd: Vec<String>,
  }
  ```

  Replace the `ExportArgs` struct (around line 314):

  ```rust
  #[derive(Parser)]
  struct ExportArgs {
      /// Include secrets from sub-folders.
      #[arg(long)]
      recursive: bool,

      /// Use the import-resolved view.
      #[arg(long)]
      imports: bool,

      /// Expand `${...}` secret references in exported values.
      #[arg(long)]
      expand: bool,

      /// Output format.
      #[arg(long, default_value = "dotenv", value_enum)]
      format: ExportFormat,
  }
  ```

- [ ] **Step 2: Thread `expand` through dispatch for `Run` and `Export` in `main.rs`**

  In the `Command::Run(args)` arm (around line 896):

  ```rust
          Command::Run(args) => {
              commands::run::run(
                  cli.project.as_deref().unwrap_or(""),
                  cli.env.as_deref().unwrap_or(""),
                  cli.path.as_deref().unwrap_or("/"),
                  args.recursive,
                  args.imports,
                  args.expand,
                  &args.cmd,
              )
              .await
          }
  ```

  In the `Command::Export(args)` arm (around line 908):

  ```rust
          Command::Export(args) => {
              commands::export::run(
                  cli.project.as_deref().unwrap_or(""),
                  cli.env.as_deref().unwrap_or(""),
                  cli.path.as_deref().unwrap_or("/"),
                  args.recursive,
                  args.imports,
                  args.expand,
                  args.format,
              )
              .await
          }
  ```

- [ ] **Step 3: Update `collect_env` in `run.rs` to accept `expand: bool`**

  In `crates/cryptal-cli/src/commands/run.rs`, replace the `collect_env` function signature and body:

  ```rust
  /// Fetch secrets at the resolved context and build a sorted `(name, value)` list.
  ///
  /// Rules:
  /// - When `expand` is true, each secret's value is fetched with
  ///   `get_secret_expanded` (one request per secret) rather than using the
  ///   list-level value. This resolves any `${...}` references at read time.
  /// - Calls `list_secrets` with `include_tags = false`, `tags = &[]`.
  /// - Rejects any name containing `=` or a NUL byte → [`CliError::Usage`] (exit 2).
  /// - On `recursive`, duplicate names across folders → [`CliError::Conflict`] (exit 5).
  /// - Returns entries sorted by name for deterministic output.
  pub async fn collect_env(
      client: &cryptal_client::Client,
      ctx: &context::Context,
      recursive: bool,
      imports: bool,
      expand: bool,
  ) -> Result<Vec<(String, String)>, CliError> {
      let resp = client
          .list_secrets(
              &ctx.project,
              &ctx.env,
              &ctx.path,
              recursive,
              false, // include_tags
              &[],
              imports,
          )
          .await?;

      // Validate names.
      for secret in &resp.secrets {
          if secret.name.contains('=') || secret.name.contains('\0') {
              return Err(CliError::Usage(format!(
                  "illegal env var name: {}",
                  secret.name
              )));
          }
      }

      // On recursive, detect duplicate names.
      if recursive {
          let mut seen: std::collections::HashMap<&str, usize> =
              std::collections::HashMap::new();
          for secret in &resp.secrets {
              *seen.entry(secret.name.as_str()).or_insert(0) += 1;
          }
          let mut conflicts: Vec<&str> = seen
              .into_iter()
              .filter(|(_, count)| *count > 1)
              .map(|(name, _)| name)
              .collect();
          if !conflicts.is_empty() {
              conflicts.sort_unstable();
              return Err(CliError::Conflict(format!(
                  "duplicate env var name(s) across sub-folders: {}",
                  conflicts.join(", ")
              )));
          }
      }

      // Build pairs: when expand, fetch the expanded value per-secret.
      let mut map: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
      if expand {
          for secret in resp.secrets {
              let expanded = client
                  .get_secret_expanded(
                      &ctx.project,
                      &ctx.env,
                      &secret.path,
                      &secret.name,
                      false, // resolve
                  )
                  .await?;
              map.insert(secret.name, expanded.value);
          }
      } else {
          for secret in resp.secrets {
              map.insert(secret.name, secret.value);
          }
      }

      Ok(map.into_iter().collect())
  }
  ```

  Also update `run` function signature in `run.rs` (around line 145):

  ```rust
  pub async fn run(
      project: &str,
      env: &str,
      path: &str,
      recursive: bool,
      imports: bool,
      expand: bool,
      cmd: &[String],
  ) -> Result<(), CliError> {
      if cmd.is_empty() {
          return Err(CliError::Usage("no command given".into()));
      }

      let (program, args) = (&cmd[0], &cmd[1..]);

      let (client, ctx) = resolve_context_and_client(project, env, path).await?;
      let pairs = collect_env(&client, &ctx, recursive, imports, expand).await?;

      let status = std::process::Command::new(program)
          .args(args)
          .stdin(Stdio::inherit())
          .stdout(Stdio::inherit())
          .stderr(Stdio::inherit())
          .envs(pairs)
          .status();

      match status {
          Ok(s) => {
              let code = s.code().unwrap_or(127);
              std::process::exit(code);
          }
          Err(e) => {
              eprintln!("error: cannot exec {program}: {e}");
              std::process::exit(127);
          }
      }
  }
  ```

  Also remove the duplicate `use` statements since `BTreeMap` and `HashMap` are now used inline inside the function. Check the existing imports at the top of `run.rs` and keep only what's needed.

- [ ] **Step 4: Update `export.rs` `run` function to accept `expand: bool`**

  In `crates/cryptal-cli/src/commands/export.rs`, replace the `run` function signature (around line 100):

  ```rust
  pub async fn run(
      project: &str,
      env: &str,
      path: &str,
      recursive: bool,
      imports: bool,
      expand: bool,
      format: ExportFormat,
  ) -> Result<(), CliError> {
      let (client, ctx) = resolve_context_and_client(project, env, path).await?;
      let pairs = collect_env(&client, &ctx, recursive, imports, expand).await?;

      match format {
          ExportFormat::Dotenv => {
              for (name, value) in &pairs {
                  println!("{}=\"{}\"", name, dotenv_escape(value));
              }
          }
          ExportFormat::Shell => {
              for (name, value) in &pairs {
                  println!("export {}='{}'", name, shell_escape(value));
              }
          }
          ExportFormat::Json => {
              let map: serde_json::Map<String, serde_json::Value> = pairs
                  .into_iter()
                  .map(|(k, v)| (k, serde_json::Value::String(v)))
                  .collect();
              let obj = serde_json::Value::Object(map);
              println!(
                  "{}",
                  serde_json::to_string(&obj)
                      .map_err(|e| CliError::Other(anyhow!("JSON serialisation failed: {e}")))?
              );
          }
      }

      Ok(())
  }
  ```

- [ ] **Step 5: Fix imports in `run.rs` if needed**

  The `collect_env` function now uses `std::collections::BTreeMap` and `std::collections::HashMap` inline instead of importing them at the top. Check the top of `run.rs` for the existing `use` imports:

  ```rust
  use std::collections::{BTreeMap, HashMap};
  ```

  Since those types are now referenced via `std::collections::` inside the function, remove the top-level imports if they are no longer referenced elsewhere in `run.rs`. Verify that no other function in the file uses `BTreeMap` or `HashMap` directly before removing.

  Actually simpler: keep the existing `use std::collections::{BTreeMap, HashMap};` at the top and update `collect_env` to use `BTreeMap` and `HashMap` directly (without the `std::collections::` prefix). This is cleaner.

  So the `collect_env` function should use `BTreeMap` and `HashMap` directly (matching the existing top-level imports).

- [ ] **Step 6: Build workspace and clippy**

  Run: `~/.cargo/bin/cargo build --workspace 2>&1 | tail -20`
  Expected: `Finished` with no errors.

  Run: `~/.cargo/bin/cargo clippy --workspace --all-targets -- -D warnings 2>&1 | tail -30`
  Expected: No warnings or errors.

  Run: `~/.cargo/bin/cargo fmt --all --check 2>&1 | tail -10`
  Expected: No diff output (exit 0).

- [ ] **Step 7: Run CLI unit tests**

  Run: `~/.cargo/bin/cargo test -p cryptal-cli 2>&1 | tail -20`
  Expected: All tests pass.

- [ ] **Step 8: Commit**

  ```bash
  git add crates/cryptal-cli/src/main.rs crates/cryptal-cli/src/commands/run.rs crates/cryptal-cli/src/commands/export.rs
  git commit -m "feat(cli): run/export --expand (collect_env expand=bool)"
  ```

---

## Task 7: CLI integration test for `--expand`

The CLI integration tests live in `tests/python/` using the Python-bundled daemon, or can be unit tests in the CLI crate itself. Since the daemon is required for expand e2e, we verify via Python tests that use the CLI binary.

However, the spec asks for CLI integration tests: `cryptal secrets get URL --expand` and `cryptal run --expand`. These are best done through the e2e Python test infrastructure (spawn daemon, use CLI subprocess).

- [ ] **Step 1: Check if there's a CLI binary e2e test pattern**

  Run: `grep -rn "subprocess.*cryptal\|cryptal-cli\|Command::new.*cryptal" /Users/wassim/My_Projects/cryptal/tests/ 2>/dev/null | head -10`

  If there's no existing CLI subprocess test, add CLI tests to `test_references_e2e.py`.

- [ ] **Step 2: Add CLI tests to `test_references_e2e.py`**

  The `cryptal` CLI binary must be available. After the Python SDK tests, add:

  ```python
  import base64
  import os
  import shutil
  import subprocess
  import sys
  import tempfile
  import time
  from pathlib import Path


  def _cli_bin() -> Path | None:
      """Find the cryptal CLI binary."""
      # Try cargo target directory
      repo = Path(__file__).parent.parent.parent
      release = repo / "target" / "release" / "cryptal"
      debug = repo / "target" / "debug" / "cryptal"
      for p in (release, debug):
          if p.exists():
              return p
      found = shutil.which("cryptal")
      if found:
          return Path(found)
      return None


  @pytest.fixture()
  def cli_ref_env(tmp_path):
      """Spawn a daemon + create reference secrets; yield (socket_path, env_vars)."""
      if sys.platform == "win32":
          pytest.skip("Windows support lands in phase 1.E")
      cli = _cli_bin()
      if cli is None:
          pytest.skip("cryptal CLI binary not found — run `cargo build -p cryptal-cli` first")

      import cryptal

      data_dir = tmp_path / "data"
      data_dir.mkdir()
      with tempfile.TemporaryDirectory(prefix="cx", dir="/tmp") as short:
          sock = Path(short) / "c.sock"
          daemon = Path(cryptal.__file__).parent / "bin" / "cryptal-daemon"
          root_key = base64.b64encode(os.urandom(32)).decode().rstrip("=")
          proc = subprocess.Popen(
              [str(daemon), "--data-dir", str(data_dir), "--socket", str(sock)],
              env={**os.environ, "CRYPTAL_ROOT_KEY": root_key},
              stdout=subprocess.DEVNULL,
              stderr=subprocess.DEVNULL,
          )
          try:
              # Wait for socket
              deadline = time.monotonic() + 5
              import socket as _socket

              while time.monotonic() < deadline:
                  try:
                      s = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
                      s.settimeout(0.5)
                      s.connect(str(sock))
                      s.close()
                      break
                  except OSError:
                      time.sleep(0.1)

              # Seed data via SDK
              c = cryptal.Client(socket=sock, auto_spawn=False)
              c.projects.create("cli-ref", "CLI Ref")
              c.environments.create("cli-ref", "dev", "Dev")
              c.folders.create("cli-ref", "dev", parent_path="/", name="svc")
              c.secrets.put("cli-ref", "dev", path="/svc", name="HOST", value="db.internal")
              c.secrets.put("cli-ref", "dev", path="/svc", name="URL", value="${HOST}")

              cli_env = {
                  **os.environ,
                  "CRYPTAL_SOCKET": str(sock),
                  "CRYPTAL_PROJECT": "cli-ref",
                  "CRYPTAL_ENV": "dev",
                  "CRYPTAL_PATH": "/svc",
              }
              yield cli, cli_env
          finally:
              proc.terminate()
              try:
                  proc.wait(timeout=2)
              except subprocess.TimeoutExpired:
                  proc.kill()
                  proc.wait()


  @pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
  def test_cli_secrets_get_expand(cli_ref_env):
      """cryptal secrets get URL --expand prints the expanded value."""
      cli, env = cli_ref_env
      result = subprocess.run(
          [str(cli), "secrets", "get", "URL", "--expand"],
          env=env,
          capture_output=True,
          text=True,
      )
      assert result.returncode == 0, f"stderr: {result.stderr}"
      assert result.stdout.strip() == "db.internal"


  @pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
  def test_cli_run_expand(cli_ref_env):
      """cryptal run --expand injects expanded values."""
      cli, env = cli_ref_env
      result = subprocess.run(
          [str(cli), "run", "--expand", "--", "sh", "-c", 'printf "%s" "$URL"'],
          env=env,
          capture_output=True,
          text=True,
      )
      assert result.returncode == 0, f"stderr: {result.stderr}"
      assert result.stdout == "db.internal"
  ```

  Add the new imports at the top of the file (merge with the existing test file from Task 4).

- [ ] **Step 3: Build the CLI release binary**

  Run: `~/.cargo/bin/cargo build -p cryptal-cli --release 2>&1 | tail -10`
  Expected: `Finished release` with no errors.

- [ ] **Step 4: Run the full test file**

  Run: `uv run pytest tests/python/test_references_e2e.py -v 2>&1 | tail -30`
  Expected: All tests pass (skip CLI tests only if binary not found).

- [ ] **Step 5: Commit**

  ```bash
  git add tests/python/test_references_e2e.py
  git commit -m "test(cli): integration tests for secrets get --expand and run --expand"
  ```

---

## Task 8: Write `docs/references.md`

**Files:**
- Create: `docs/references.md`

- [ ] **Step 1: Write the references doc**

  Create `docs/references.md`:

  ```markdown
  # Secret References

  Secret values can embed references to other secrets in the same project using
  the `${...}` syntax. References are expanded **on demand** — the stored value
  always keeps the literal `${...}` text; expansion only happens when you pass
  `expand=true` to the API, `--expand` to the CLI, or `expand=True` to the
  Python SDK.

  ## Grammar

  A reference is `${SPEC}` where `SPEC` (whitespace-trimmed) identifies a target
  secret within the **same project**:

  | Syntax | Resolves to |
  |---|---|
  | `${NAME}` | Current env, **same folder** as the referencing secret, name `NAME` |
  | `${/a/b/NAME}` | Current env, absolute folder `/a/b`, name `NAME` |
  | `${env:NAME}` | Environment `env`, same folder, name `NAME` |
  | `${env:/a/b/NAME}` | Environment `env`, absolute folder `/a/b`, name `NAME` |

  `NAME` must match `[A-Za-z_][A-Za-z0-9_.-]*`; environment slugs must match
  `[a-z0-9-]+`.

  **Nesting** — references can point to secrets that themselves contain references;
  the expander recurses up to a depth of **32**.

  ## Escaping

  To include a literal `${...}` in a value (no expansion), double the leading `$`:

  ```
  $${NAME}  →  ${NAME}   (literal, no expansion)
  ```

  Any `${...}` that does not parse as a valid reference (e.g. `${not valid ref!}`)
  is left **as-is** — cryptal never unexpectedly mangles values.

  ## Errors

  | Condition | Behaviour |
  |---|---|
  | Reference target does not exist | Error: `unresolved reference ${...}` |
  | Cycle detected (`A → B → A`) | Error: cycle detected |
  | Nesting depth exceeds 32 | Error: max expansion depth exceeded |

  ## Opt-in

  Expansion is **always opt-in** and never changes stored values:

  ```bash
  # Raw stored value (with ${...} literal)
  cryptal secrets get URL

  # Expanded value
  cryptal secrets get URL --expand
  ```

  ## Same-project rule

  References **always resolve within the same project**. Cross-project references
  are not supported.

  ## Composition with `--imports` / `resolve`

  Expansion resolves references against **shared** secrets (the un-shadowed
  values). Combining expansion with personal-secret overrides or import
  resolution is deferred (see [issue #39](#)); use `expand=True` alone for
  reference expansion.

  ## Examples

  Store a base value and reference it:

  ```bash
  cryptal secrets set HOST "db.internal"
  cryptal secrets set URL "postgres://${HOST}/app"

  cryptal secrets get URL --expand
  # → postgres://db.internal/app
  ```

  Absolute path reference:

  ```bash
  cryptal secrets set /infra/HOST "db.internal"
  cryptal secrets set DB_URL "postgres://${/infra/HOST}/app"
  cryptal secrets get DB_URL --expand
  # → postgres://db.internal/app
  ```

  Cross-environment reference:

  ```bash
  # In env "dev", reference a value from "staging"
  cryptal secrets set SHARED_KEY "${staging:SHARED_KEY}"
  cryptal secrets get SHARED_KEY --expand
  # → (value of SHARED_KEY in the staging environment)
  ```

  Inject expanded values into a subprocess:

  ```bash
  cryptal run --expand -- node app.js
  ```

  Export expanded values:

  ```bash
  cryptal export --expand --format dotenv > .env
  ```

  ## Python SDK

  ```python
  import cryptal

  c = cryptal.Client()

  # Store a reference
  c.secrets.put("myapp", "prod", path="/", name="HOST", value="db.internal")
  c.secrets.put("myapp", "prod", path="/", name="DB_URL", value="postgres://${HOST}/app")

  # Get the expanded value
  secret = c.secrets.get("myapp", "prod", path="/", name="DB_URL", expand=True)
  print(secret["value"])  # → postgres://db.internal/app

  # Without expand — raw stored value
  raw = c.secrets.get("myapp", "prod", path="/", name="DB_URL")
  print(raw["value"])  # → postgres://${HOST}/app
  ```

  See [CLI reference](cli.md) and [Python SDK](python-sdk.md) for the full
  `--expand` / `expand=True` parameter documentation.
  ```

- [ ] **Step 2: Commit**

  ```bash
  git add docs/references.md
  git commit -m "docs: references.md — grammar, escape, errors, examples"
  ```

---

## Task 9: Update `mkdocs.yml` nav, `cli.md`, `python-sdk.md`, `roadmap.md`, `CHANGELOG.md`

**Files:**
- Modify: `mkdocs.yml`
- Modify: `docs/cli.md`
- Modify: `docs/python-sdk.md`
- Modify: `docs/roadmap.md`
- Modify: `CHANGELOG.md`

- [ ] **Step 1: Add references.md to mkdocs.yml nav**

  In `mkdocs.yml`, in the `nav:` section, add after `- RBAC: rbac.md`:

  ```yaml
      - References: references.md
  ```

- [ ] **Step 2: Update `docs/cli.md` — `secrets get` section**

  In `docs/cli.md`, replace the `cryptal secrets get` synopsis block:

  ```
  cryptal secrets get <NAME> [--imports] [--json]
  ```

  with:

  ```
  cryptal secrets get <NAME> [--expand] [--imports] [--json]
  ```

  And in the flag table for `cryptal secrets get`, add a row:

  ```
  | `--expand` | Expand `${...}` secret references in the returned value. See [References](references.md) |
  ```

  Also update the example section for `cryptal secrets get` to add:

  ```bash
  # Expand ${...} references in the returned value
  cryptal secrets get DB_URL --expand
  ```

- [ ] **Step 3: Update `docs/cli.md` — `cryptal run` section**

  Replace the `cryptal run` synopsis:

  ```
  cryptal run [--recursive] [--imports] -- <CMD> [ARGS…]
  ```

  with:

  ```
  cryptal run [--recursive] [--imports] [--expand] -- <CMD> [ARGS…]
  ```

  Add to the `run` description below the existing text:

  ```markdown
  With `--expand`, each secret's value is expanded (resolving `${...}` references)
  before being injected into the child process environment. See [References](references.md).

  **Example:**

  ```bash
  cryptal run --expand -- node app.js
  ```
  ```

- [ ] **Step 4: Update `docs/cli.md` — `cryptal export` section**

  Replace the `cryptal export` synopsis:

  ```
  cryptal export [--recursive] [--imports] [--format dotenv|shell|json]
  ```

  with:

  ```
  cryptal export [--recursive] [--imports] [--expand] [--format dotenv|shell|json]
  ```

  Add `--expand` to the flag table:

  ```
  | `--expand` | off | Expand `${...}` references in exported values. See [References](references.md) |
  ```

- [ ] **Step 5: Update `docs/python-sdk.md` — `SecretsAPI.get` row**

  In the `client.secrets` table, replace the `get` row:

  ```
  | `get` | `(project, env, *, path, name, include_tags=False, include_imports=False, resolve=False)` | `dict` | Get secret. With `resolve=True` applies personal-shadow and import resolution |
  ```

  with:

  ```
  | `get` | `(project, env, *, path, name, include_tags=False, include_imports=False, resolve=False, expand=False)` | `dict` | Get secret. `expand=True` expands `${...}` references (see [References](references.md)); `resolve=True` applies personal-shadow resolution; both can compose |
  ```

- [ ] **Step 6: Update `docs/roadmap.md` — mark 2.B done**

  In `docs/roadmap.md`, in the Phase 2 table, replace the `2.B` row:

  ```
  | 2.B | References (secret value referencing other secrets) | Planned |
  ```

  with:

  ```
  | 2.B | References (secret value referencing other secrets) | Done |
  ```

  Also replace the paragraph `Remaining Phase 2 work: 2.B (references), 2.C (RBAC)…`:

  ```
  Remaining Phase 2 work: issue #39 (personal-secret overrides through `run`/`export` import resolution).
  ```

- [ ] **Step 7: Update `CHANGELOG.md`**

  In `CHANGELOG.md`, under `## [Unreleased]` → `### Added`, add at the top:

  ```markdown
  - **Secret references (`${...}` expansion)** — secret values can embed references
    to other secrets in the same project using `${NAME}`, `${/path/NAME}`,
    `${env:NAME}`, or `${env:/path/NAME}` syntax. Expansion is opt-in at read time
    (`expand=true` on the API, `--expand` on the CLI, `expand=True` in Python SDK);
    stored values are never mutated. `$${...}` escapes to a literal `${...}`.
    Errors on unresolved references, cycles, or depth > 32.
    CLI: `cryptal secrets get --expand`, `cryptal run --expand`, `cryptal export --expand`.
    Python: `client.secrets.get(..., expand=True)`.
    See [docs/references.md](docs/references.md).
  ```

- [ ] **Step 8: Commit docs**

  ```bash
  git add mkdocs.yml docs/cli.md docs/python-sdk.md docs/roadmap.md CHANGELOG.md
  git commit -m "docs: document --expand / expand=True, references.md, roadmap 2.B done"
  ```

---

## Task 10: Full verification pass

- [ ] **Step 1: cargo fmt check**

  Run: `~/.cargo/bin/cargo fmt --all --check 2>&1`
  Expected: No output (exit 0). If there are diffs, run `~/.cargo/bin/cargo fmt --all` and re-check.

- [ ] **Step 2: cargo clippy workspace clean**

  Run: `~/.cargo/bin/cargo clippy --workspace --all-targets -- -D warnings 2>&1 | tail -30`
  Expected: No warnings or errors.

- [ ] **Step 3: cargo test -p cryptal-cli**

  Run: `~/.cargo/bin/cargo test -p cryptal-cli 2>&1 | tail -20`
  Expected: All tests pass.

- [ ] **Step 4: cargo deny check**

  Run: `~/.cargo/bin/cargo deny check 2>&1 | tail -20`
  Expected: No errors (may have informational output).

- [ ] **Step 5: Build release daemon and ditto into python/cryptal/bin/**

  Run:
  ```bash
  ~/.cargo/bin/cargo build -p cryptal-daemon --release 2>&1 | tail -5
  ditto /Users/wassim/My_Projects/cryptal/target/release/cryptal-daemon /Users/wassim/My_Projects/cryptal/python/cryptal/bin/cryptal-daemon
  ```
  Expected: No errors.

- [ ] **Step 6: maturin develop**

  Run: `maturin develop --uv 2>&1 | tail -10`
  Expected: `Installed cryptal` with no errors.

- [ ] **Step 7: ruff check**

  Run: `uv run ruff check python/ tests/ 2>&1 | tail -20`
  Expected: No errors.

- [ ] **Step 8: ty check**

  Run: `uv run ty check python/cryptal 2>&1 | tail -20`
  Expected: No errors.

- [ ] **Step 9: Run all Python tests**

  Run: `uv run pytest tests/python/ -v 2>&1 | tail -40`
  Expected: All tests pass (or skip on Windows). Note count of passed/skipped.

- [ ] **Step 10: Final commit if any fmt fixes were needed**

  If `cargo fmt --all` changed anything, commit:

  ```bash
  git add -u
  git commit -m "chore: rustfmt across phase 2.B surfaces"
  ```

---

## Self-Review Checklist

After completing all tasks, verify:

1. **client signature confirmed**: `get_secret_expanded(project, env, path, name, resolve: bool) -> Result<SecretWithValueDto>` — matches usage in py wrapper and CLI.
2. **expand + resolve composition**: In `SecretsAPI.get`, `expand=True` takes priority; `resolve` is passed through to `get_secret_expanded` so both can compose. `expand=False, resolve=True` falls through to the existing `get_secret_resolved` path.
3. **collect_env expand**: Lists secrets first (get names/paths), then for each calls `get_secret_expanded(path=secret.path, name=secret.name, ...)` — uses the secret's own `path` field (not the context path) so recursive and multi-folder work correctly.
4. **No behavior change when `--expand` absent**: All existing paths are unchanged; `expand` defaults to `false` everywhere.
5. **stdout scripting-clean**: `secrets get --expand` still prints `value + newline` only; `--json` outputs full object.
6. **No leading underscores**: All new files follow the no-leading-underscore convention.
7. **docs/references.md added to mkdocs.yml nav**: Yes, in Task 9.
8. **Deferred note**: Both `references.md` and `cli.md`/`python-sdk.md` document that expansion + personal/import composition is deferred (#39).
