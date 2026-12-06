//! Every finding points at the line it came from.
//!
//! The line is what a reviewer jumps to, and what code scanning annotates in
//! a pull request. A wrong one sends them to the harmless part of the file, so
//! each rule's line is pinned here against the hostile fixture.

use serde_json::Value;
use std::path::Path;
use std::process::Command;

fn findings() -> Vec<Value> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("trapped");
    let output = Command::new(env!("CARGO_BIN_EXE_onopen"))
        .arg(&root)
        .arg("--json")
        .env("NO_COLOR", "1")
        .output()
        .expect("onopen should run");
    let doc: Value = serde_json::from_slice(&output.stdout).expect("--json must emit JSON");
    doc["findings"].as_array().unwrap().clone()
}

/// The line of the first finding with this rule in this file.
fn line_of(findings: &[Value], rule: &str, file: &str) -> Option<u64> {
    findings
        .iter()
        .find(|f| f["rule"] == rule && f["file"] == file)
        .unwrap_or_else(|| panic!("no {rule} finding in {file}"))
        .get("line")
        .and_then(Value::as_u64)
}

#[test]
fn vscode_findings_point_at_their_line() {
    let all = findings();
    for (rule, file, line) in [
        ("vscode/task-run-on-folder-open", ".vscode/tasks.json", 9),
        ("vscode/setting-runs-binary", ".vscode/settings.json", 3),
        ("vscode/terminal-env-injection", ".vscode/settings.json", 5),
        ("vscode/pre-launch-task", ".vscode/launch.json", 9),
        ("vscode/launch-workspace-binary", ".vscode/launch.json", 12),
    ] {
        assert_eq!(line_of(&all, rule, file), Some(line), "{rule} in {file}");
    }
}

#[test]
fn lines_and_columns_start_at_one_and_come_together() {
    for finding in findings() {
        match (finding.get("line"), finding.get("column")) {
            (Some(line), Some(column)) => {
                assert!(line.as_u64().unwrap() >= 1, "{finding}");
                assert!(column.as_u64().unwrap() >= 1, "{finding}");
            }
            (None, None) => {}
            _ => panic!("line and column must both be there or both be absent: {finding}"),
        }
    }
}
