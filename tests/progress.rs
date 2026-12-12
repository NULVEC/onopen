//! The loading bar is for people at a terminal. Piped or redirected output —
//! CI logs, `--json`, `--sarif`, a report saved to a file — must not carry a
//! single byte of it.

use std::path::Path;
use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/trapped");
    Command::new(env!("CARGO_BIN_EXE_onopen"))
        .args(args)
        .arg(&fixture)
        .env_remove("NO_COLOR")
        .env("TERM", "xterm-256color")
        .output()
        .expect("onopen runs")
}

fn assert_no_bar(output: &std::process::Output, what: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Looking for projects")
            && !stderr.contains("checks")
            && !stderr.contains('\r')
            && !stderr.contains('\u{1b}'),
        "{what}: progress leaked into stderr: {stderr:?}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("Looking for projects") && !stdout.contains('\r'),
        "{what}: progress leaked into stdout"
    );
}

#[test]
fn no_bar_when_stderr_is_not_a_terminal() {
    for args in [
        &[][..],
        &["--json"][..],
        &["--sarif"][..],
        &["--explain"][..],
        &["--no-progress"][..],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_no_bar(&output, &format!("{args:?}"));
    }
}

#[test]
fn no_progress_does_not_change_the_report() {
    let with = run(&["--json"]);
    let without = run(&["--json", "--no-progress"]);
    let strip = |o: &std::process::Output| {
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        v["findings"].clone()
    };
    assert_eq!(strip(&with), strip(&without));
    assert_eq!(with.status.code(), without.status.code());
}
