//! Integration tests: `cryptal export`.
//!
//! Boots a fresh daemon over a Unix domain socket in a temp dir,
//! seeds secrets via the UDS client, then invokes `cryptal export` via assert_cmd.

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

    /// `export` (dotenv, default) contains `GREETING="hi"`.
    #[tokio::test]
    async fn export_dotenv_contains_quoted_value() {
        let h = spawn_daemon();
        wait_for_socket(&h.socket).await;
        setup_project_env(&h.socket, "exp1", "dev").await;

        let client = Client::unix(&h.socket);
        client
            .put_secret("exp1", "dev", "/", "GREETING", "hi", None)
            .await
            .unwrap();

        let out = cmd(&h.socket, "exp1", "dev")
            .arg("export")
            .output()
            .unwrap();

        assert!(
            out.status.success(),
            "export failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("GREETING=\"hi\""),
            "expected GREETING=\"hi\" in dotenv output:\n{stdout}"
        );
    }

    /// `export --format json` parses to a map with `GREETING=hi`.
    #[tokio::test]
    async fn export_json_parses_correctly() {
        let h = spawn_daemon();
        wait_for_socket(&h.socket).await;
        setup_project_env(&h.socket, "exp2", "dev").await;

        let client = Client::unix(&h.socket);
        client
            .put_secret("exp2", "dev", "/", "GREETING", "hi", None)
            .await
            .unwrap();

        let out = cmd(&h.socket, "exp2", "dev")
            .args(["export", "--format", "json"])
            .output()
            .unwrap();

        assert!(
            out.status.success(),
            "export --format json failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let map: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("valid JSON from export --format json");
        assert_eq!(
            map.get("GREETING").and_then(|v| v.as_str()),
            Some("hi"),
            "GREETING missing or wrong in JSON output"
        );
    }

    /// `export --format shell` contains `export GREETING='hi'`.
    #[tokio::test]
    async fn export_shell_contains_export_statement() {
        let h = spawn_daemon();
        wait_for_socket(&h.socket).await;
        setup_project_env(&h.socket, "exp3", "dev").await;

        let client = Client::unix(&h.socket);
        client
            .put_secret("exp3", "dev", "/", "GREETING", "hi", None)
            .await
            .unwrap();

        let out = cmd(&h.socket, "exp3", "dev")
            .args(["export", "--format", "shell"])
            .output()
            .unwrap();

        assert!(
            out.status.success(),
            "export --format shell failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("export GREETING='hi'"),
            "expected shell export line in output:\n{stdout}"
        );
    }

    /// A value containing `"` and a newline is properly escaped in dotenv output.
    #[tokio::test]
    async fn export_dotenv_escapes_special_chars() {
        let h = spawn_daemon();
        wait_for_socket(&h.socket).await;
        setup_project_env(&h.socket, "exp4", "dev").await;

        let client = Client::unix(&h.socket);
        // Value: `say "hello"\nworld` — has a double-quote and a real newline.
        client
            .put_secret("exp4", "dev", "/", "TRICKY", "say \"hello\"\nworld", None)
            .await
            .unwrap();

        let out = cmd(&h.socket, "exp4", "dev")
            .arg("export")
            .output()
            .unwrap();

        assert!(
            out.status.success(),
            "export failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);

        // The dotenv line must be on a single line with escaped chars.
        // Escaped form: `say \"hello\"\nworld`
        assert!(
            stdout.contains(r#"TRICKY="say \"hello\"\nworld""#),
            "dotenv output not properly escaped:\n{stdout}"
        );
    }
}
