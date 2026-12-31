//! Integration tests for the sentinel-watch CLI binary.

use std::process::Command;

#[test]
fn version_flag_prints_version() {
    let out = Command::new(env!("CARGO_BIN_EXE_sentinel-watch"))
        .arg("--version")
        .output()
        .expect("failed to execute sentinel-watch");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("sentinel-watch 0.1.0"));
}

#[test]
fn once_no_color_renders_dashboard() {
    let out = Command::new(env!("CARGO_BIN_EXE_sentinel-watch"))
        .args(["--once", "--no-color"])
        .output()
        .expect("failed to execute sentinel-watch");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("SECURITY ALERTS"));
    assert!(stdout.contains("LISTENING SOCKETS"));
    assert!(stdout.contains("ESTABLISHED:"));
    assert!(!stdout.contains("\x1b["));
}

#[test]
fn json_flag_emits_valid_structure() {
    let out = Command::new(env!("CARGO_BIN_EXE_sentinel-watch"))
        .arg("--json")
        .output()
        .expect("failed to execute sentinel-watch");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.trim_start().starts_with('{'));
    assert!(stdout.trim_end().ends_with('}'));
    assert!(stdout.contains("\"metrics\""));
    assert!(stdout.contains("\"alerts\""));
    assert!(stdout.contains("\"listening\""));
}
