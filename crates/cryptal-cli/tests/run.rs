//! Integration tests: `cryptal run`.
//!
//! Boots a fresh daemon over a Unix domain socket in a temp dir,
//! seeds secrets via the UDS client, then invokes `cryptal run` via assert_cmd.

#[cfg(unix)]
mod unix_tests {
    use assert_cmd::cargo::CommandCargoExt;
    use cryptal_client::Client;
    use std::{path::Path, process::Command, time::Duration};
    use tempfile::tempdir;

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    async fn wait_for_socket(path: &Path) {
        for _ in 0..50 {
            if path.exists() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("daemon socket never appeared at {}", path.display());
    }

    struct DaemonHandle {
        child: std::process::Child,
        pub socket: std::path::PathBuf,
    }

    impl Drop for DaemonHandle {
        fn drop(&mut self) {
            self.child.kill().ok();
            self.child.wait().ok();
        }
    }

    fn spawn_daemon() -> DaemonHandle {
        let data_dir = Box::leak(Box::new(tempdir().unwrap()));
        let sock_dir = Box::leak(Box::new(tempfile::tempdir_in("/tmp").unwrap()));
        let sock = sock_dir.path().join("c.sock");
        let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();
        let child = Command::cargo_bin("cryptal-daemon")
            .unwrap()
            .env("CRYPTAL_ROOT_KEY", &rk_b64)
            .arg("--data-dir")
            .arg(data_dir.path())
            .arg("--socket")
            .arg(&sock)
            .spawn()
            .unwrap();
        DaemonHandle {
            child,
            socket: sock,
        }
    }

    async fn setup_project_env(socket: &Path, project: &str, _env: &str) {
        let client = Client::unix(socket);
        client.create_project(project, project).await.unwrap();
    }

    /// Build a `cryptal` command with context flags and isolated config.
    fn cmd(socket: &Path, project: &str, env: &str) -> Command {
        let cfg_dir = Box::leak(Box::new(tempdir().unwrap()));
        let cfg_path = cfg_dir.path().join("cli.toml");
        let mut c = Command::cargo_bin("cryptal").unwrap();
        c.env("CRYPTAL_SOCKET", socket.to_str().unwrap())
            .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
            .env_remove("CRYPTAL_PROJECT")
            .env_remove("CRYPTAL_ENV")
            .env_remove("CRYPTAL_PATH")
            .env_remove("CRYPTAL_URL")
            .env_remove("CRYPTAL_TOKEN")
            .arg("--project")
            .arg(project)
            .arg("--env")
            .arg(env);
        c
    }

    // -----------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------

    /// `run` injects the secret as an env var visible to the child.
    #[tokio::test]
    async fn run_injects_env_var() {
        let h = spawn_daemon();
        wait_for_socket(&h.socket).await;
        setup_project_env(&h.socket, "run1", "dev").await;

        // Seed GREETING=hi via the UDS client.
        let client = Client::unix(&h.socket);
        client
            .put_secret("run1", "dev", "/", "GREETING", "hi", None)
            .await
            .unwrap();

        let out = cmd(&h.socket, "run1", "dev")
            .args(["run", "--", "sh", "-c", "printf '%s' \"$GREETING\""])
            .output()
            .unwrap();

        assert!(
            out.status.success(),
            "run failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "hi",
            "GREETING not injected into child env"
        );
    }

    /// `run` propagates the child's exit code.
    #[tokio::test]
    async fn run_propagates_child_exit_code() {
        let h = spawn_daemon();
        wait_for_socket(&h.socket).await;
        setup_project_env(&h.socket, "run2", "dev").await;

        let out = cmd(&h.socket, "run2", "dev")
            .args(["run", "--", "sh", "-c", "exit 7"])
            .output()
            .unwrap();

        assert_eq!(
            out.status.code(),
            Some(7),
            "expected exit code 7, got {:?}",
            out.status.code()
        );
    }

    /// `run` with a nonexistent program exits 127.
    #[tokio::test]
    async fn run_spawn_failure_exits_127() {
        let h = spawn_daemon();
        wait_for_socket(&h.socket).await;
        setup_project_env(&h.socket, "run3", "dev").await;

        let out = cmd(&h.socket, "run3", "dev")
            .args(["run", "--", "this-cmd-does-not-exist-xyz"])
            .output()
            .unwrap();

        assert_eq!(
            out.status.code(),
            Some(127),
            "expected exit 127 for missing program, got {:?}",
            out.status.code()
        );
    }

    /// `run` with no command given (empty cmd list) exits 2 (usage error).
    #[tokio::test]
    async fn run_no_command_exits_2() {
        let h = spawn_daemon();
        wait_for_socket(&h.socket).await;
        setup_project_env(&h.socket, "run4", "dev").await;

        // `--last` in clap requires at least one argument to pass through;
        // we omit `--` entirely — clap sees no trailing args → empty Vec.
        let out = cmd(&h.socket, "run4", "dev").arg("run").output().unwrap();

        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for no command, got {:?}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// `--recursive` with a duplicate name across folders exits 5.
    #[tokio::test]
    async fn run_recursive_collision_exits_5() {
        let h = spawn_daemon();
        wait_for_socket(&h.socket).await;
        setup_project_env(&h.socket, "run5", "dev").await;

        let client = Client::unix(&h.socket);

        // Create two sub-folders under root.
        client.create_folder("run5", "dev", "/", "a").await.unwrap();
        client.create_folder("run5", "dev", "/", "b").await.unwrap();

        // Set the same name DUP in both folders.
        client
            .put_secret("run5", "dev", "/a", "DUP", "value-a", None)
            .await
            .unwrap();
        client
            .put_secret("run5", "dev", "/b", "DUP", "value-b", None)
            .await
            .unwrap();

        let out = cmd(&h.socket, "run5", "dev")
            .args(["run", "--recursive", "--", "sh", "-c", "true"])
            .output()
            .unwrap();

        assert_eq!(
            out.status.code(),
            Some(5),
            "expected exit 5 for duplicate name, got {:?}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("DUP"),
            "error message should mention the conflicting name:\n{stderr}"
        );
    }
}
