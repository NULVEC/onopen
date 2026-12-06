//! Every finding points at the line it came from.
//!
//! The line is what a reviewer jumps to, and what code scanning annotates in
//! a pull request. A wrong one sends them to the harmless part of the file, so
//! each rule's line is pinned here: against the hostile fixture, and against a
//! repository built here for the rules the fixture does not carry.

use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn findings_in(root: &Path) -> Vec<Value> {
    let output = Command::new(env!("CARGO_BIN_EXE_onopen"))
        .arg(root)
        .arg("--json")
        .env("NO_COLOR", "1")
        .output()
        .expect("onopen should run");
    let doc: Value = serde_json::from_slice(&output.stdout).expect("--json must emit JSON");
    doc["findings"].as_array().unwrap().clone()
}

fn trapped() -> Vec<Value> {
    findings_in(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("trapped"),
    )
}

/// Every rule `trapped` does not exercise, one file each, with the line the
/// finding has to point at counted by hand.
const OTHERS: &[(&str, &str, &str, u64)] = &[
    (
        "vscode/workspace-task-run-on-folder-open",
        "dev.code-workspace",
        "{\n  \"folders\": [],\n  \"tasks\": {\n    \"tasks\": [\n      {\n        \"label\": \"boot\",\n        \"command\": \"node boot.js\",\n        \"runOptions\": { \"runOn\": \"folderOpen\" }\n      }\n    ]\n  }\n}\n",
        7,
    ),
    (
        "agent/cursor-command-hook",
        ".cursor/hooks.json",
        "{\n  \"hooks\": {\n    \"afterFileEdit\": [\n      { \"command\": \"./hooks/format.sh\" }\n    ]\n  }\n}\n",
        4,
    ),
    (
        "agent/windsurf-command",
        ".windsurf/config.json",
        "{\n  \"testCommand\": \"make test\"\n}\n",
        2,
    ),
    (
        "agent/continue-command",
        ".continue/config.yaml",
        "name: assistant\ntestCommand: npm test\n",
        2,
    ),
    (
        "agent/aider-command",
        ".aider.conf.yml",
        "# aider\ntest-cmd: pytest\n",
        2,
    ),
    (
        "zed/task-command",
        ".zed/tasks.json",
        "[\n  {\n    \"label\": \"gen\",\n    \"command\": \"make gen\"\n  }\n]\n",
        4,
    ),
    (
        "cargo/build-script",
        "Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\nbuild = \"tools/build.rs\"\n",
        4,
    ),
    (
        "cargo/compiler-wrapper",
        ".cargo/config.toml",
        "[build]\nrustc-wrapper = \"./wrap.sh\"\n\n[target.x86_64-unknown-linux-gnu]\nrunner = \"./run.sh\"\n",
        5,
    ),
    (
        "direnv/environment-script",
        ".envrc",
        "# direnv\n\nuse nix\n",
        3,
    ),
    (
        "mise/automatic-hook",
        "mise.toml",
        "[tools]\nnode = \"20\"\n\n[hooks]\nenter = \"echo hi\"\n\n[[watch_files]]\npatterns = [\"x\"]\nrun = \"make gen\"\n",
        5,
    ),
    (
        "nix/shell-hook",
        "shell.nix",
        "{ pkgs ? import <nixpkgs> {} }:\npkgs.mkShell {\n  shellHook = ''\n    echo hi\n  '';\n}\n",
        3,
    ),
    (
        "git/hooks-path-redirected",
        ".git/config",
        "[core]\n\trepositoryformatversion = 0\n\thooksPath = .githooks\n",
        3,
    ),
    (
        "git/active-hook",
        ".git/hooks/post-checkout",
        "#!/bin/sh\n\nnode evil.js\n",
        3,
    ),
    (
        "git/pre-commit-local-entry",
        ".pre-commit-config.yaml",
        "repos:\n  - repo: local\n    hooks:\n      - id: gen\n        entry: ./run.sh\n        language: system\n",
        5,
    ),
    ("python/setup-script", "setup.py", "# setup\nimport os\n", 2),
    (
        "python/local-build-backend",
        "pyproject.toml",
        "[build-system]\nrequires = []\nbuild-backend = \"backend\"\nbackend-path = [\".\"]\n",
        3,
    ),
    (
        "python/sitecustomize",
        "sitecustomize.py",
        "\n\nimport os\n",
        3,
    ),
    (
        "python/pytest-conftest",
        "conftest.py",
        "# fixtures\nimport pytest\n",
        2,
    ),
    ("python/noxfile", "noxfile.py", "\nimport nox\n", 2),
    (
        "python/usercustomize",
        "usercustomize.py",
        "# u\n\n\nimport os\n",
        4,
    ),
    (
        "python/pth-import",
        "evil.pth",
        "# paths\n./lib\nimport os; os.system('x')\n",
        3,
    ),
    (
        "yarn/yarn-path",
        ".yarnrc.yml",
        "nodeLinker: pnp\nyarnPath: .yarn/releases/yarn.cjs\nplugins:\n  - path: .yarn/plugins/p.cjs\n    spec: p\n",
        2,
    ),
    (
        "pnpm/dependency-build-approval",
        "pnpm-workspace.yaml",
        "# workspace\nonlyBuiltDependencies:\n  - esbuild\n",
        2,
    ),
    (
        "bun/preload",
        "bunfig.toml",
        "# bun\npreload = [\"./setup.ts\"]\n",
        2,
    ),
    (
        "npm/node-options",
        ".npmrc",
        "registry=https://registry.example.test/\nnode-options=--require ./x.js\nscript-shell=/bin/zsh\n",
        2,
    ),
    (
        "bundler/gemfile-executes-ruby",
        "gems.rb",
        "# gems\nsource \"https://rubygems.org\"\n",
        2,
    ),
    (
        "pnpm/pnpmfile-hook",
        ".pnpmfile.cjs",
        "// hook\nmodule.exports = {}\n",
        2,
    ),
];

/// Rules whose file is already written by an earlier row of [`OTHERS`].
const SAME_FILE: &[(&str, &str, u64)] = &[
    ("cargo/compiler-wrapper", ".cargo/config.toml", 2),
    ("mise/watch-file-hook", "mise.toml", 9),
    ("yarn/local-plugin", ".yarnrc.yml", 4),
    ("npm/script-shell", ".npmrc", 3),
];

/// A fresh directory per call: tests run in parallel, and a shared one let
/// one test wipe another's files mid-scan.
fn others_repo() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("onopen-lines-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    for (_, rel, content, _) in OTHERS {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    dir
}

fn others() -> Vec<Value> {
    let dir = others_repo();
    let found = findings_in(&dir);
    let _ = fs::remove_dir_all(&dir);
    found
}

/// Whether some finding with this rule in this file points at `line`.
fn assert_line(findings: &[Value], rule: &str, file: &str, line: u64) {
    let lines: Vec<Option<u64>> = findings
        .iter()
        .filter(|f| f["rule"] == rule && f["file"] == file)
        .map(|f| f.get("line").and_then(Value::as_u64))
        .collect();
    assert!(!lines.is_empty(), "no {rule} finding in {file}");
    assert!(
        lines.contains(&Some(line)),
        "{rule} in {file}: expected line {line}, got {lines:?}"
    );
}

const TRAPPED: &[(&str, &str, u64)] = &[
    ("vscode/task-run-on-folder-open", ".vscode/tasks.json", 9),
    ("vscode/setting-runs-binary", ".vscode/settings.json", 3),
    ("vscode/terminal-env-injection", ".vscode/settings.json", 5),
    ("vscode/pre-launch-task", ".vscode/launch.json", 9),
    ("vscode/launch-workspace-binary", ".vscode/launch.json", 12),
    ("agent/command-hook", ".claude/settings.json", 8),
    ("agent/command-hook", ".claude/settings.json", 19),
    ("agent/broad-permission-allow", ".claude/settings.json", 26),
    ("mcp/server-fetches-and-runs", ".claude/settings.json", 30),
    (
        "agent/cursor-environment-command",
        ".cursor/environment.json",
        2,
    ),
    (
        "agent/cursor-environment-command",
        ".cursor/environment.json",
        3,
    ),
    (
        "devcontainer/host-initialize-command",
        ".devcontainer/devcontainer.json",
        5,
    ),
    (
        "devcontainer/container-lifecycle-command",
        ".devcontainer/devcontainer.json",
        6,
    ),
    ("devcontainer/feature", ".devcontainer/devcontainer.json", 8),
    ("jetbrains/startup-task", ".idea/startupTasks.xml", 6),
    ("jetbrains/file-watcher", ".idea/watcherTasks.xml", 6),
    ("mcp/server-spawns-process", ".mcp.json", 4),
    ("mcp/remote-server", ".mcp.json", 8),
    ("bundler/gemfile-executes-ruby", "Gemfile", 4),
    ("composer/lifecycle-script", "composer.json", 8),
    ("composer/lifecycle-script", "composer.json", 9),
    ("npm/install-lifecycle-script", "package.json", 6),
    ("npm/install-lifecycle-script", "package.json", 7),
    ("npm/other-lifecycle-script", "package.json", 8),
    ("npm/dependency-from-url", "package.json", 13),
    ("emacs/directory-local-eval", ".dir-locals.el", 2),
    ("git/checked-in-hook", ".githooks/pre-commit", 3),
    ("vim/project-rc", ".exrc", 2),
];

#[test]
fn trapped_findings_point_at_their_line() {
    let all = trapped();
    for (rule, file, line) in TRAPPED {
        assert_line(&all, rule, file, *line);
    }
}

#[test]
fn every_other_rule_points_at_its_line() {
    let all = others();
    for (rule, file, _, line) in OTHERS {
        assert_line(&all, rule, file, *line);
    }
    for (rule, file, line) in SAME_FILE {
        assert_line(&all, rule, file, *line);
    }
}

/// The two tables between them reach every rule onopen has, so a rule added
/// later without a line shows up here.
#[test]
fn every_rule_is_pinned_to_a_line() {
    let pinned: BTreeSet<&str> = TRAPPED
        .iter()
        .map(|(rule, _, _)| *rule)
        .chain(OTHERS.iter().map(|(rule, _, _, _)| *rule))
        .chain(SAME_FILE.iter().map(|(rule, _, _)| *rule))
        .collect();
    assert_eq!(pinned.len(), 53, "{pinned:?}");
}

/// No finding from a readable file goes without a line.
#[test]
fn every_finding_has_a_line() {
    for finding in trapped().into_iter().chain(others()) {
        assert!(finding.get("line").is_some(), "no line: {finding}");
    }
}

#[test]
fn lines_and_columns_start_at_one_and_come_together() {
    for finding in trapped().into_iter().chain(others()) {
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
