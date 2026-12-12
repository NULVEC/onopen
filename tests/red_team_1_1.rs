//! Red team 1.1: what the new commands add to the attack surface.
//!
//! `docs/RED-TEAM-1.1.0.md` names each attack and its answer. Four fronts:
//!
//! 1. A repository's lines now travel inside a `.onopen` (the excerpts) and
//!    come back through `onopen show` and `onopen why`: they must reach the
//!    terminal escaped and with secrets masked, also in the file itself.
//! 2. A `.onopen` is a file someone can hand over or edit: every change to it
//!    is refused whole, with exit 2, nothing on stdout, and the file left as
//!    it was (a refused file is never sealed again).
//! 3. Without a terminal nothing asks and no menu appears, whatever the flags.
//! 4. The 1.0 exit codes hold for the new commands too.

use onopen::finding::{Finding, Severity};
use onopen::seal::ALPHABET;
use onopen::suppress::{self, Suppressions};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// A fresh directory per call: cargo runs these tests in parallel.
fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "onopen-redteam11-{name}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn put(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn base(cwd: &Path, home: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_onopen"));
    cmd.args(args)
        .current_dir(cwd)
        .env("ONOPEN_HOME", home)
        .env_remove("CI")
        .env_remove("NO_COLOR")
        .stdin(Stdio::null());
    cmd
}

fn onopen(cwd: &Path, home: &Path, args: &[&str]) -> Output {
    base(cwd, home, args).output().expect("onopen should run")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Characters that must never appear raw in text meant for a terminal.
fn raw_hostile_char(s: &str) -> Option<char> {
    s.chars().find(|&c| {
        (c.is_control() && c != '\n')
            || matches!(
                c,
                '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    })
}

/// Save `repo` to `<dir>/report.onopen`, key under `<dir>/home`.
fn save(dir: &Path, repo: &Path) -> (PathBuf, PathBuf, Output) {
    let home = dir.join("home");
    let file = dir.join("report.onopen");
    let out = onopen(
        dir,
        &home,
        &[
            "save",
            repo.to_str().unwrap(),
            "-o",
            file.to_str().unwrap(),
            "--yes",
            "--no-progress",
        ],
    );
    (home, file, out)
}

// ---------------------------------------------------------------------------
// 1. Hostile excerpts

const TOKEN: &str = "ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5";
const BEARER: &str = "Zq8xLm2Vt7Rk4Wp9Ys3Nb6Hd1Jf5Gc0";
const URL_PASSWORD: &str = "hunter2pass";
const ENV_VALUE: &str = "plainword-not-random";
const SECRETS: &[&str] = &[TOKEN, BEARER, URL_PASSWORD, ENV_VALUE];

/// A task file whose lines around the finding carry terminal escapes, bidi
/// controls, a 7 MB line and four kinds of secret. The finding (the
/// `command`) is on line 6, so lines 4 to 8 travel as its excerpt.
fn hostile_repo(dir: &Path) -> PathBuf {
    let repo = dir.join("repo");
    let command = serde_json::to_string(&format!(
        "node ./setup.js --token {TOKEN} \u{1b}]52;c;aGk=\u{7}\u{1b}[2K\r\u{202e}sj.pmet\u{202c}"
    ))
    .unwrap();
    let long = "x".repeat(7 * 1024 * 1024);
    let tasks = format!(
        "{{\n\
         \x20 \"version\": \"2.0.0\",\n\
         \x20 \"tasks\": [{{ \"label\": \"setup\",\n\
         \x20   // \u{1b}]52;c;aGk=\u{7}\u{1b}[2K\r\u{9b}31m \u{202e}gnp.evil\u{202c} a\u{200b}b {long}\n\
         \x20   \"detail\": \"Authorization: Bearer {BEARER}\",\n\
         \x20   \"command\": {command},\n\
         \x20   \"options\": {{ \"env\": {{ \"DEPLOY_KEY\": \"{ENV_VALUE}\" }} }},\n\
         \x20   \"problemMatcher\": [], // https://admin:{URL_PASSWORD}@example.invalid/x\n\
         \x20   \"runOptions\": {{ \"runOn\": \"folderOpen\" }}\n\
         \x20 }}]\n\
         }}\n"
    );
    put(&repo, ".vscode/tasks.json", &tasks);
    repo
}

fn assert_safe_for_a_terminal(what: &str, out: &str) {
    if let Some(c) = raw_hostile_char(out) {
        panic!("{what}: raw {:?} reached stdout:\n{out}", c);
    }
    for secret in SECRETS {
        assert!(
            !out.contains(secret),
            "{what}: {secret} was not masked:\n{out}"
        );
    }
    let longest = out.lines().map(|l| l.chars().count()).max().unwrap_or(0);
    assert!(
        longest < 2_000,
        "{what}: a {longest}-character line reached stdout"
    );
}

#[test]
fn hostile_excerpts_are_escaped_and_masked_in_the_file_show_and_why() {
    let dir = scratch("excerpts");
    let repo = hostile_repo(&dir);
    let (home, file, out) = save(&dir, &repo);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));

    // The file itself: open it as `onopen show` would and read the plaintext.
    let master = onopen::machine_key::load_from(&home.join("key"))
        .unwrap()
        .expect("save created the key");
    let sealed = fs::read_to_string(&file).unwrap();
    let plain = onopen::seal::open_with_master(&sealed, &master).unwrap();
    for secret in SECRETS {
        assert!(!plain.contains(secret), "{secret} travels in the .onopen");
    }
    let doc = onopen::onopen_file::Document::from_plaintext(&plain).unwrap();
    let task = doc
        .findings
        .iter()
        .find(|f| f.rule == "vscode/task-run-on-folder-open")
        .expect("the task is found");
    assert_eq!(task.line, Some(6));
    let lines: Vec<u32> = task.excerpt.iter().map(|l| l.line).collect();
    assert_eq!(lines, [4, 5, 6, 7, 8]);
    assert!(task.excerpt.iter().all(|l| l.text.chars().count() <= 240));
    // The data keeps the exact characters (it is data, like --json); the
    // terminal views are the ones that escape them.
    assert!(task.excerpt[0].text.contains('\u{1b}'));

    let show = onopen(&dir, &home, &["show", file.to_str().unwrap()]);
    assert_eq!(show.status.code(), Some(1), "{}", text(&show.stderr));
    let shown = text(&show.stdout);
    assert_safe_for_a_terminal("show", &shown);
    assert!(text(&show.stderr).chars().all(|c| c != '\u{1b}'));

    let mut seen = 0;
    for n in 1..=30 {
        let why = onopen(
            &dir,
            &home,
            &[
                "why",
                &n.to_string(),
                repo.to_str().unwrap(),
                "--no-progress",
            ],
        );
        if why.status.code() == Some(2) && text(&why.stderr).contains("there is no finding") {
            assert!(why.stdout.is_empty());
            break;
        }
        assert_eq!(why.status.code(), Some(1), "why {n}: {}", text(&why.stderr));
        let body = text(&why.stdout);
        assert_safe_for_a_terminal(&format!("why {n}"), &body);
        if body.contains(".vscode/tasks.json:6") {
            // The excerpt is drawn, escaped, with the hidden values masked.
            assert!(body.contains(r"\x1b]52;c;aGk=\x07"), "{body}");
            assert!(body.contains(r"\u{202e}gnp.evil\u{202c}"), "{body}");
            assert!(body.contains("Bearer ••••••"), "{body}");
            assert!(body.contains("› 6 │"), "{body}");
            seen += 1;
        }
    }
    assert_eq!(seen, 1, "`why` reached the task finding once");
}

// ---------------------------------------------------------------------------
// 2. Altered .onopen files

fn simple_repo(dir: &Path) -> PathBuf {
    let repo = dir.join("repo");
    put(
        &repo,
        ".vscode/tasks.json",
        r#"{"version":"2.0.0","tasks":[{"label":"x","type":"shell","command":"npm test","runOptions":{"runOn":"folderOpen"}}]}"#,
    );
    repo
}

fn header_symbol(i: usize) -> char {
    ALPHABET[i % 16]
}

fn hex_index(c: char) -> usize {
    ALPHABET[..16].iter().position(|&s| s == c).unwrap()
}

/// Replace the `i`-th character of line `line` (0-based) with `f(old)`.
fn change_char(text: &str, line: usize, i: usize, f: impl Fn(char) -> char) -> String {
    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    let mut chars: Vec<char> = lines[line].chars().collect();
    chars[i] = f(chars[i]);
    lines[line] = chars.into_iter().collect();
    lines.join("\n")
}

/// Every way of changing a sealed report that has to be refused, with the
/// word its explanation must contain.
fn mutations(good: &str) -> Vec<(&'static str, String, &'static str)> {
    let next_hex = |c: char| header_symbol(hex_index(c) + 1);
    let lines: Vec<&str> = good.split('\n').collect();
    let body_line = 3;
    let other_symbol = |c: char| {
        ALPHABET
            .iter()
            .copied()
            .find(|&s| s != c)
            .expect("more than one symbol")
    };
    let mut version2 = change_char(good, 2, 0, |_| header_symbol(0));
    version2 = change_char(&version2, 2, 1, |_| header_symbol(2));
    vec![
        (
            "stamp",
            good.replacen("ONOPEN-REPORT/1", "ONOPEN-REPORT/2", 1),
            "not an onopen report",
        ),
        (
            "notice",
            good.replacen("Encrypted onopen", "Encrypted 0nopen", 1),
            "ALTERED",
        ),
        ("version", version2, "version 2"),
        (
            "file id",
            change_char(good, 2, 10, next_hex),
            "not written on this computer",
        ),
        ("nonce", change_char(good, 2, 40, next_hex), "ALTERED"),
        (
            "key check",
            change_char(good, 2, 100, next_hex),
            "not written on this computer",
        ),
        (
            "header symbol outside the hex set",
            change_char(good, 2, 5, |_| ALPHABET[100]),
            "ALTERED",
        ),
        (
            "header one symbol short",
            {
                let mut l: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
                l[2].pop();
                l.join("\n")
            },
            "ALTERED",
        ),
        (
            "body symbol",
            change_char(good, body_line, 7, other_symbol),
            "ALTERED",
        ),
        (
            "body symbol not in the alphabet",
            change_char(good, body_line, 7, |_| 'x'),
            "ALTERED",
        ),
        (
            "body cut short",
            {
                let mut l = lines.clone();
                l.truncate(l.len() - 2);
                l.join("\n") + "\n"
            },
            "ALTERED",
        ),
        (
            "body with a line added",
            format!("{good}{}\n", lines[body_line]),
            "ALTERED",
        ),
        (
            "body with one symbol added",
            format!("{good}{}\n", ALPHABET[3]),
            "ALTERED",
        ),
        ("no body", lines[..3].join("\n") + "\n", "ALTERED"),
        ("stamp only", "ONOPEN-REPORT/1\n".to_string(), "ALTERED"),
        (
            "a line inserted after the stamp",
            good.replacen("ONOPEN-REPORT/1\n", "ONOPEN-REPORT/1\n\n", 1),
            "ALTERED",
        ),
        ("empty", String::new(), "not an onopen report"),
        (
            "the plaintext, unsealed",
            "ONOPEN-REPORT/1\n{\"format\":1}\n".to_string(),
            "ALTERED",
        ),
    ]
}

#[test]
fn every_change_to_a_report_is_refused_and_leaves_it_as_it_was() {
    let dir = scratch("altered");
    let repo = simple_repo(&dir);
    let (home, file, out) = save(&dir, &repo);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    let good = fs::read_to_string(&file).unwrap();

    for (what, bad, word) in mutations(&good) {
        assert_ne!(bad, good, "{what}: the mutation changed nothing");
        let target = dir.join("bad.onopen");
        fs::write(&target, &bad).unwrap();
        for command in ["show", "key"] {
            let out = onopen(&dir, &home, &[command, target.to_str().unwrap()]);
            let err = text(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{command} / {what}: {err}");
            assert!(
                out.stdout.is_empty(),
                "{command} / {what}: stdout {:?}",
                text(&out.stdout)
            );
            assert!(
                err.contains(word),
                "{command} / {what}: expected {word:?} in {err}"
            );
            assert!(raw_hostile_char(&err.replace('\n', "")).is_none());
            assert_eq!(
                fs::read_to_string(&target).unwrap(),
                bad,
                "{command} / {what}: a refused file must stay as it was"
            );
        }
    }
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    // The original is still good.
    let out = onopen(&dir, &home, &["key", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

#[test]
fn line_ends_a_bom_and_body_whitespace_are_transport_not_content() {
    let dir = scratch("transport");
    let repo = simple_repo(&dir);
    let (home, file, _) = save(&dir, &repo);
    let good = fs::read_to_string(&file).unwrap();
    let lines: Vec<&str> = good.trim_end().split('\n').collect();
    let spaced = format!(
        "{}\n\n  {}\n",
        lines[..4].join("\n"),
        lines[4..].join("\n\t")
    );
    for (what, variant) in [
        ("CRLF", good.replace('\n', "\r\n")),
        ("BOM", format!("\u{feff}{good}")),
        ("blank lines and indentation in the body", spaced),
    ] {
        let target = dir.join("moved.onopen");
        fs::write(&target, &variant).unwrap();
        let key = onopen(&dir, &home, &["key", target.to_str().unwrap()]);
        assert_eq!(key.status.code(), Some(0), "{what}: {}", text(&key.stderr));
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            variant,
            "key never writes"
        );
        let show = onopen(&dir, &home, &["show", target.to_str().unwrap()]);
        assert_eq!(
            show.status.code(),
            Some(1),
            "{what}: {}",
            text(&show.stderr)
        );
        assert!(text(&show.stdout).contains("DON'T OPEN THIS YET"));
        fs::remove_file(&target).unwrap();
    }
}

#[test]
fn a_huge_file_is_refused_without_reading_it() {
    let dir = scratch("huge");
    let home = dir.join("home");
    let file = dir.join("huge.onopen");
    let f = fs::File::create(&file).unwrap();
    // Sparse where the file system allows it: nothing to write, nothing to read.
    f.set_len(64 * 1024 * 1024 + 1).unwrap();
    drop(f);
    for command in ["show", "key"] {
        let started = Instant::now();
        let out = onopen(&dir, &home, &[command, file.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(
            text(&out.stderr).contains("too large"),
            "{}",
            text(&out.stderr)
        );
        assert!(started.elapsed() < Duration::from_secs(20));
    }
    assert!(!home.exists(), "refusing a file creates no key");
}

#[test]
fn a_folder_or_a_missing_file_is_not_a_report() {
    let dir = scratch("not-a-file");
    let home = dir.join("home");
    let folder = dir.join("folder.onopen");
    fs::create_dir_all(&folder).unwrap();
    for target in [folder, dir.join("missing.onopen")] {
        for command in ["show", "key"] {
            let out = onopen(&dir, &home, &[command, target.to_str().unwrap()]);
            assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
            assert!(out.stdout.is_empty());
        }
    }
}

/// `show` seals the file again in place; through a link that would replace
/// the link with a file and leave the real report on its old key. A link is
/// refused, for `key` too.
#[test]
fn a_link_to_a_report_is_refused() {
    let dir = scratch("link");
    let repo = simple_repo(&dir);
    let (home, file, _) = save(&dir, &repo);
    let before = fs::read_to_string(&file).unwrap();
    let link = dir.join("link.onopen");
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&file, &link);
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(&file, &link);
    if made.is_err() {
        eprintln!("symbolic links are not allowed here; skipped");
        return;
    }
    for command in ["show", "key"] {
        let out = onopen(&dir, &home, &[command, link.to_str().unwrap()]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{command}: {}",
            text(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        assert!(text(&out.stderr).contains("link"), "{}", text(&out.stderr));
    }
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), before);
}

// ---------------------------------------------------------------------------
// 3. No terminal, no menu, no question

/// Run with stdin a pipe that stays open and already holds answers. A
/// process that read it would act on them or wait forever; one that does not
/// finishes on its own.
fn run_with_open_stdin(cwd: &Path, home: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = base(cwd, home, args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let _ = stdin.write_all(b"s\ni\n1\ny\nk\nq\n");
    let _ = stdin.flush();
    let started = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if started.elapsed() > Duration::from_secs(90) {
            let _ = child.kill();
            panic!("{args:?} waited on stdin without a terminal");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[test]
fn without_a_terminal_nothing_asks_whatever_the_flags() {
    let dir = scratch("no-tty");
    let repo = simple_repo(&dir);
    let (home, file, _) = save(&dir, &repo);
    let r = repo.to_str().unwrap();
    let f = file.to_str().unwrap();
    type Case<'a> = (Vec<&'a str>, Vec<(&'a str, &'a str)>);
    let cases: Vec<Case> = vec![
        (vec![r], vec![]),
        (vec![r, "--json"], vec![]),
        (vec![r, "--sarif"], vec![]),
        (vec![r, "--explain"], vec![]),
        (vec![r], vec![("CI", "1")]),
        (vec![r], vec![("TERM", "dumb")]),
        (vec!["show", f], vec![]),
        (vec!["show", f, "--no-menu"], vec![]),
        (vec!["show", f], vec![("CI", "1")]),
        (vec!["why", "1", r], vec![]),
        (vec!["key", f], vec![]),
        (vec!["rules"], vec![]),
        (vec!["web"], vec![]),
    ];
    for (args, env) in cases {
        let out = run_with_open_stdin(&dir, &home, &args, &env);
        let stdout = text(&out.stdout);
        let stderr = text(&out.stderr);
        for menu in ["see one", "[q] quit", "What now", "(y/N)", "Silence which"] {
            assert!(
                !stdout.contains(menu) && !stderr.contains(menu),
                "{args:?} {env:?}: {menu:?} appeared\n{stdout}\n{stderr}"
            );
        }
        assert!(
            !stdout.contains('\u{1b}'),
            "{args:?}: no colour without a terminal"
        );
        assert!(
            !stderr.contains('\u{1b}'),
            "{args:?}: no bar without a terminal"
        );
    }
    assert!(!repo.join(".onopenignore").exists(), "nothing was silenced");
}

#[test]
fn writes_without_a_terminal_need_yes() {
    let dir = scratch("need-yes");
    let repo = simple_repo(&dir);
    let home = dir.join("home");
    let r = repo.to_str().unwrap();

    // `save`: answering "y" on a pipe is not consent.
    let out = run_with_open_stdin(&dir, &home, &["save", r, "--no-progress"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("--yes"));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "only the repo");
    assert!(!home.exists());

    // `key export`: same.
    let (home, _, _) = save(&dir, &repo);
    let backup = dir.join("backup.key");
    let out = run_with_open_stdin(
        &dir,
        &home,
        &["key", "export", backup.to_str().unwrap()],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("--yes"));
    assert!(!backup.exists());
}

// ---------------------------------------------------------------------------
// 4. Exit codes

#[test]
fn the_new_commands_keep_the_1_0_exit_codes() {
    let dir = scratch("exit-codes");
    let home = dir.join("home");
    let clean = dir.join("clean");
    put(&clean, "README.md", "nothing runs here\n");
    let trapped = simple_repo(&dir);
    let broken = dir.join("broken");
    put(&broken, ".vscode/tasks.json", "{ this is not json");

    for (repo, scan, name) in [
        (&clean, 0, "clean"),
        (&trapped, 1, "trapped"),
        (&broken, 2, "broken"),
    ] {
        let r = repo.to_str().unwrap();
        let out = onopen(&dir, &home, &[r]);
        assert_eq!(out.status.code(), Some(scan), "{name}: scan");
        let out = onopen(&dir, &home, &[r, "--no-fail"]);
        assert_eq!(
            out.status.code(),
            Some(if scan == 1 { 0 } else { scan }),
            "{name}: --no-fail"
        );

        let file = dir.join(format!("{name}.onopen"));
        let f = file.to_str().unwrap();
        let out = onopen(&dir, &home, &["save", r, "-o", f, "--yes", "--no-progress"]);
        assert_eq!(
            out.status.code(),
            Some(scan),
            "{name}: save {}",
            text(&out.stderr)
        );
        let out = onopen(&dir, &home, &["show", f]);
        assert_eq!(
            out.status.code(),
            Some(scan),
            "{name}: show {}",
            text(&out.stderr)
        );
        let out = onopen(&dir, &home, &["key", f]);
        assert_eq!(out.status.code(), Some(0), "{name}: key");
    }

    // `why` past the last finding is a usage error, not a scan result.
    let out = onopen(&dir, &home, &["why", "1", clean.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let out = onopen(&dir, &home, &["why", "1", trapped.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));

    // Unknown commands and flags stay clap usage errors.
    for args in [
        &["show"][..],
        &["key", "export"],
        &["why", "x"],
        &["--nope"],
    ] {
        let out = onopen(&dir, &home, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

// ---------------------------------------------------------------------------
// .onopenignore lines written by the menu

fn finding_at(file: &str) -> Finding {
    Finding::new(
        "vscode/task-run-on-folder-open",
        file.to_string(),
        "runOn: folderOpen",
        "npm test",
        Severity::Immediate,
        "",
    )
}

#[test]
fn a_silenced_path_matches_itself_and_nothing_else() {
    let cases = [
        (".vscode/tasks.json", ".vscode/tasks.jsonx"),
        ("pkg[1]/.vscode/tasks.json", "pkg1/.vscode/tasks.json"),
        ("a*/.vscode/tasks.json", "ab/.vscode/tasks.json"),
        ("a?/.vscode/tasks.json", "ab/.vscode/tasks.json"),
        ("{a,b}/.vscode/tasks.json", "a/.vscode/tasks.json"),
        ("x#y/.vscode/tasks.json", "x/.vscode/tasks.json"),
        ("**/.vscode/tasks.json", "deep/.vscode/tasks.json"),
        (
            "ñandú/\u{202e}/.vscode/tasks.json",
            "ñandú/x/.vscode/tasks.json",
        ),
    ];
    for (path, other) in cases {
        let line = suppress::ignore_line(&finding_at(path), "silenced with onopen")
            .unwrap_or_else(|| panic!("{path} can be written"));
        let rules = Suppressions::parse(&line).unwrap_or_else(|e| panic!("{line}: {e:#}"));
        assert!(
            rules.matching_line(&finding_at(path)).is_some(),
            "{line} misses {path}"
        );
        assert!(
            rules.matching_line(&finding_at(other)).is_none(),
            "{line} also hides {other}"
        );
    }
}

#[test]
fn a_path_that_cannot_be_one_pattern_is_refused() {
    for path in [
        "with space/.vscode/tasks.json",
        "tab\there/tasks.json",
        "new\nline * #/tasks.json",
        "back\\slash/tasks.json",
        "nbsp\u{a0}here/tasks.json",
        "line\u{2028}sep/tasks.json",
        "esc\u{1b}[2K/tasks.json",
        "",
    ] {
        assert!(
            suppress::ignore_line(&finding_at(path), "x").is_none(),
            "{path:?} must not be written"
        );
    }
    // The reason cannot start a second line either.
    let line = suppress::ignore_line(&finding_at("a/b.json"), "why\n*  *").unwrap();
    assert!(!line.contains('\n'));
    assert!(Suppressions::parse(&line).is_ok());
}
