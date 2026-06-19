//! Smoke tests: `cryptal --version` and `cryptal --help`.

use assert_cmd::prelude::*;
use std::process::Command;

#[test]
fn version_exits_zero() {
    Command::cargo_bin("cryptal")
        .unwrap()
        .arg("--version")
        .assert()
        .success();
}

#[test]
fn help_contains_secrets_and_run() {
    let output = Command::cargo_bin("cryptal")
        .unwrap()
        .arg("--help")
        .output()
        .unwrap();
    // clap prints --help to stdout and exits 0.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("secrets"),
        "`--help` output did not contain 'secrets':\n{stdout}"
    );
    assert!(
        stdout.contains("run"),
        "`--help` output did not contain 'run':\n{stdout}"
    );
}
