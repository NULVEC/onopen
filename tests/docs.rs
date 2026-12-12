//! The README shows output and the short help promises a longer one. Both are
//! compared with the real binary here, so neither can drift from it.

use std::path::Path;
use std::process::{Command, Output};

fn onopen(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_onopen"))
        .args(args)
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures"))
        .env("NO_COLOR", "1")
        .env_remove("COLUMNS")
        .output()
        .expect("onopen should run")
}

fn stdout(args: &[&str]) -> String {
    String::from_utf8(onopen(args).stdout)
        .unwrap()
        .replace("\r\n", "\n")
}

#[test]
fn the_readme_shows_what_onopen_prints() {
    let readme = include_str!("../README.md").replace("\r\n", "\n");
    for args in [&["./unknown-repo"][..], &["why", "3", "./unknown-repo"]] {
        let block = format!(
            "```\n$ onopen {}\n\n{}\n```\n",
            args.join(" "),
            stdout(args).trim_matches('\n')
        );
        assert!(
            readme.contains(&block),
            "README.md is out of date; it should contain:\n{block}"
        );
    }
}

#[test]
fn the_short_help_is_the_same_however_it_is_asked_for() {
    let short = stdout(&["help"]);
    assert_eq!(short, stdout(&["-h"]));
    assert_eq!(short, stdout(&["--help"]));
    assert!(short.lines().count() <= 15, "{short}");
    for shown in ["onopen [PATH]", "why", "save", "show", "web", "help --all"] {
        assert!(short.contains(shown), "{shown} missing from:\n{short}");
    }
    assert!(!short.contains("--sarif"), "{short}");
}

#[test]
fn help_all_leaves_nothing_out() {
    let all = stdout(&["help", "--all"]);
    for command in ["why", "save", "show", "key", "rules", "web", "help"] {
        assert!(
            all.contains(&format!("\n  {command} ")),
            "{command}:\n{all}"
        );
    }
    for flag in [
        "--json",
        "--sarif",
        "--explain",
        "--quiet",
        "--no-fail",
        "--only",
        "--skip",
        "--depth",
        "--ignore-file",
        "--show-suppressed",
        "--no-progress",
        "--no-menu",
        "--list-scanners",
        "--version",
    ] {
        assert!(all.contains(flag), "{flag}:\n{all}");
    }
}

#[test]
fn help_explains_one_command() {
    assert!(stdout(&["help", "save"]).contains("What happens:"));
    assert!(stdout(&["help", "key", "export"]).contains("What happens:"));
    let unknown = onopen(&["help", "nope"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(unknown.stdout.is_empty());
}
