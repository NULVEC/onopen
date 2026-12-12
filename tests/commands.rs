//! The 1.1 commands: `save`, `show`, `key`, `key export`, `why`, `rules`,
//! `web`, and the promise that without a terminal nothing asks and no menu
//! appears.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

fn trapped() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("trapped")
}

/// A fresh directory per call: cargo runs these tests in parallel.
fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("onopen-commands-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Run onopen in `cwd` with its key kept under `home`. stdin is not a
/// terminal here, which is the point of several tests.
fn onopen(cwd: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_onopen"))
        .args(args)
        .current_dir(cwd)
        .env("ONOPEN_HOME", home)
        .env("NO_COLOR", "1")
        .env_remove("CI")
        .output()
        .expect("onopen should run")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Save the trapped fixture to `<dir>/report.onopen` with a key in `<dir>/home`.
fn saved(name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let dir = scratch(name);
    let home = dir.join("home");
    let file = dir.join("report.onopen");
    let out = onopen(
        &dir,
        &home,
        &[
            "save",
            trapped().to_str().unwrap(),
            "-o",
            file.to_str().unwrap(),
            "--yes",
            "--no-progress",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(file.is_file());
    (dir, home, file)
}

#[test]
fn save_without_a_terminal_needs_yes_and_writes_nothing() {
    let dir = scratch("save-no-yes");
    let home = dir.join("home");
    let out = onopen(&dir, &home, &["save", trapped().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("--yes"), "{}", text(&out.stderr));
    let left: Vec<_> = fs::read_dir(&dir).unwrap().collect();
    assert!(left.is_empty(), "nothing may be written: {left:?}");
    assert!(!home.exists(), "no key may be created");
}

#[test]
fn save_writes_the_default_name_and_never_replaces_a_file() {
    let dir = scratch("save-default");
    let home = dir.join("home");
    for _ in 0..2 {
        let out = onopen(&dir, &home, &["save", trapped().to_str().unwrap(), "--yes"]);
        assert_eq!(out.status.code(), Some(1), "exit code is the scan's");
        assert!(text(&out.stdout).contains("Saved trapped-"));
    }
    let mut names: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".onopen"))
        .collect();
    names.sort();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.iter().all(|n| n.starts_with("trapped-")), "{names:?}");
    assert!(names.iter().any(|n| n.ends_with("-2.onopen")), "{names:?}");
}

#[test]
fn show_opens_it_and_seals_it_again_with_a_new_key() {
    let (dir, home, file) = saved("show");
    let before = fs::read_to_string(&file).unwrap();
    let key_before = onopen(&dir, &home, &["key", file.to_str().unwrap()]);
    assert_eq!(key_before.status.code(), Some(0));

    let out = onopen(&dir, &home, &["show", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("DON'T OPEN THIS YET"), "{stdout}");
    assert!(stdout.contains(".claude/settings.json:8"), "{stdout}");
    assert!(!stdout.contains("What now?"), "no menu without a terminal");
    assert!(text(&out.stderr).contains("sealed again"));

    let after = fs::read_to_string(&file).unwrap();
    assert_ne!(before, after, "the file is sealed again");
    let key_after = onopen(&dir, &home, &["key", file.to_str().unwrap()]);
    assert_ne!(key_before.stdout, key_after.stdout, "with a new key");
    // No temporary file is left next to it.
    let left: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn an_altered_report_is_refused_whole() {
    let (dir, home, file) = saved("altered");
    let original = fs::read_to_string(&file).unwrap();
    let mut lines: Vec<String> = original.split('\n').map(str::to_string).collect();
    // Swap two different symbols of the body.
    let body: Vec<char> = lines[3].chars().collect();
    let j = (1..body.len()).find(|&j| body[j] != body[0]).unwrap();
    let mut changed = body.clone();
    changed.swap(0, j);
    lines[3] = changed.into_iter().collect();
    fs::write(&file, lines.join("\n")).unwrap();
    let tampered = fs::read(&file).unwrap();

    for args in [&["show"][..], &["key"][..]] {
        let mut args = args.to_vec();
        args.push(file.to_str().unwrap());
        let out = onopen(&dir, &home, &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(text(&out.stderr).contains("ALTERED"), "{args:?}");
        assert!(out.stdout.is_empty(), "nothing half-read: {args:?}");
    }
    assert_eq!(
        fs::read(&file).unwrap(),
        tampered,
        "an altered file is left alone"
    );
}

#[test]
fn another_computer_cannot_show_it() {
    let (dir, _, file) = saved("foreign");
    let elsewhere = dir.join("other-home");
    let out = onopen(&dir, &elsewhere, &["show", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("not written on this computer"));
    assert!(out.stdout.is_empty());
}

#[test]
fn something_else_is_not_a_report() {
    let dir = scratch("not-a-report");
    let file = dir.join("x.onopen");
    fs::write(&file, "hello").unwrap();
    let out = onopen(&dir, &dir.join("home"), &["show", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("not an onopen report"));
}

#[test]
fn a_key_backup_restores_the_key() {
    let (dir, home, file) = saved("export");
    let backup = dir.join("backup.key");

    let refused = onopen(&dir, &home, &["key", "export", backup.to_str().unwrap()]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(!backup.exists(), "nothing written without --yes");

    let out = onopen(
        &dir,
        &home,
        &["key", "export", backup.to_str().unwrap(), "--yes"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let again = onopen(
        &dir,
        &home,
        &["key", "export", backup.to_str().unwrap(), "--yes"],
    );
    assert_eq!(again.status.code(), Some(2), "never replaces a file");

    let restored = dir.join("restored");
    fs::create_dir_all(&restored).unwrap();
    fs::copy(&backup, restored.join("key")).unwrap();
    let out = onopen(&dir, &restored, &["show", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
}

#[test]
fn why_numbers_findings_as_the_report_does() {
    let dir = scratch("why");
    let home = dir.join("home");
    let report = text(&onopen(&dir, &home, &[trapped().to_str().unwrap(), "--no-progress"]).stdout);
    // The location line under finding 3 in the report…
    let lines: Vec<&str> = report.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim_start().starts_with("!  3 "))
        .expect("the report has a finding 3");
    let location = lines[at + 1..]
        .iter()
        .find(|l| l.contains(" · "))
        .unwrap()
        .trim()
        .to_string();

    // …is the location `why 3` explains.
    let out = onopen(&dir, &home, &["why", "3", trapped().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let why = text(&out.stdout);
    assert!(why.contains(&location), "{location}\n{why}");
    assert!(
        why.contains("runs on:") && why.contains("To stop it"),
        "{why}"
    );
    assert!(why.contains('›'), "the excerpt marks the line: {why}");

    let out = onopen(&dir, &home, &["why", "999", trapped().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("no finding #999"));
}

#[test]
fn rules_and_web_only_print() {
    let dir = scratch("print");
    let home = dir.join("home");
    let rules = onopen(&dir, &home, &["rules"]);
    assert_eq!(rules.status.code(), Some(0));
    assert!(text(&rules.stdout).contains("vscode/task-run-on-folder-open"));
    assert!(text(&rules.stdout).contains("53 rules"));

    let web = onopen(&dir, &home, &["web"]);
    assert_eq!(web.status.code(), Some(0));
    let out = text(&web.stdout);
    assert!(out.contains("https://veltron.cc/onopen-viewer"), "{out}");
    assert!(!out.contains('\x1b'), "no hyperlink escape off a terminal");
    assert!(!home.exists(), "neither touches the key");
}

#[test]
fn a_report_with_broken_bytes_is_altered_not_unknown() {
    let (dir, home, file) = saved("broken-bytes");
    let mut bytes = fs::read(&file).unwrap();
    let end = bytes.len() - 2;
    bytes[end] = b'X'; // the last byte of a three-byte symbol
    fs::write(&file, bytes).unwrap();
    let out = onopen(&dir, &home, &["show", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out.stderr).contains("ALTERED"),
        "{}",
        text(&out.stderr)
    );
    assert!(out.stdout.is_empty());
}

#[test]
fn a_folder_named_like_a_command_is_reached_with_dot_slash() {
    let dir = scratch("shadow");
    let home = dir.join("home");
    // Without a terminal, a lone name that was a scan in 1.0 must not pass.
    for name in ["rules", "web", "help"] {
        assert_eq!(onopen(&dir, &home, &[name]).status.code(), Some(0));
        fs::create_dir_all(dir.join(name)).unwrap();
        let verb = onopen(&dir, &home, &[name]);
        assert_eq!(verb.status.code(), Some(2), "{name}");
        assert!(verb.stdout.is_empty(), "{name}");
        assert!(text(&verb.stderr).contains(&format!("onopen ./{name}")));
    }
    let folder = onopen(&dir, &home, &["./rules", "--json"]);
    assert_eq!(folder.status.code(), Some(0));
    let doc: serde_json::Value = serde_json::from_slice(&folder.stdout).unwrap();
    assert_eq!(doc["root"], "./rules");
}

#[test]
fn without_a_terminal_a_scan_is_exactly_1_0() {
    let dir = scratch("no-menu");
    let home = dir.join("home");
    let out = onopen(&dir, &home, &[trapped().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!text(&out.stdout).contains("What now?"));
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
    assert!(!home.exists(), "a scan never creates the key");
}

#[test]
fn a_command_name_after_an_option_or_dashes_is_a_folder() {
    // The GitHub Action relies on this for a `path` such as `web`.
    let dir = scratch("dashes");
    let home = dir.join("home");
    for name in ["why", "save", "show", "key", "rules", "web", "help"] {
        fs::create_dir_all(dir.join(name)).unwrap();
        for args in [
            &["--depth", "6", "--json", "--no-fail", "--", name][..],
            &["--json", name],
            &["--json", "--", name],
        ] {
            let out = onopen(&dir, &home, args);
            assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
            let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(doc["root"], name);
        }
    }
}
