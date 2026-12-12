//! Git hooks.
//!
//! Hooks in `.git/hooks` are not carried by a clone, which is why they get
//! dismissed. But `core.hooksPath` moves the hook directory into the working
//! tree, and every "run this one setup command" README turns a checked-in
//! directory into live hooks.

use super::{Ctx, Scanner};
use crate::finding::{Finding, ScanUnit, Severity};
use crate::locate::{self, Position, Seg};
use walkdir::WalkDir;
use yaml_rust2::Yaml;

pub struct GitHooks;

/// Directories a repository ships hooks in, expecting them to be wired up.
const CHECKED_IN_HOOK_DIRS: &[&str] = &[".githooks", ".husky", ".hooks"];

impl Scanner for GitHooks {
    fn id(&self) -> &'static str {
        "githooks"
    }

    fn scan(&self, ctx: &Ctx) -> ScanUnit {
        let mut unit = ScanUnit::default();
        scan_config(ctx, &mut unit);
        scan_active_hooks(ctx, &mut unit);
        scan_checked_in(ctx, &mut unit);
        scan_pre_commit(ctx, &mut unit);
        unit
    }
}

/// `core.hooksPath` redirects hooks to a directory that can live in the repo.
fn scan_config(ctx: &Ctx, unit: &mut ScanUnit) {
    let rel = ".git/config";
    let Some(text) = ctx.read(rel, unit) else {
        return;
    };

    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("hookspath") {
            let at = locate::text(line, key.trim()).map(|p| Position {
                line: u32::try_from(index + 1).unwrap_or(u32::MAX),
                column: p.column,
            });
            unit.push(
                Finding::new(
                    "git/hooks-path-redirected",
                    rel,
                    "core.hooksPath",
                    value.trim(),
                    Severity::Immediate,
                    "Git hooks are read from this path, which can be inside the repository.",
                )
                .at(at),
            );
        }
    }
}

/// Live hooks in `.git/hooks`. Git ships `.sample` files there, which never run.
fn scan_active_hooks(ctx: &Ctx, unit: &mut ScanUnit) {
    let dir = ctx.path(".git/hooks");
    if !dir.is_dir() {
        return;
    }

    for entry in WalkDir::new(&dir)
        .max_depth(1)
        .into_iter()
        .filter_map(Result::ok)
    {
        if !super::is_file_entry(entry.path(), entry.file_type()) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".sample") {
            continue;
        }
        let rel = ctx.rel(entry.path());
        let (preview, at) = hook_preview(ctx.read_at(entry.path(), &rel, unit));
        unit.push(
            Finding::new(
                "git/active-hook",
                rel,
                format!("git hook: {name}"),
                preview,
                Severity::Immediate,
                "Runs on the matching git operation in this clone right now.",
            )
            .at(at),
        );
    }
}

/// Hook scripts committed to the working tree, waiting to be wired up.
fn scan_checked_in(ctx: &Ctx, unit: &mut ScanUnit) {
    for dir_name in CHECKED_IN_HOOK_DIRS {
        let dir = ctx.path(dir_name);
        if !dir.is_dir() {
            continue;
        }

        let mut found_any = false;
        for entry in WalkDir::new(&dir)
            .max_depth(2)
            .into_iter()
            .filter_map(Result::ok)
        {
            if !super::is_file_entry(entry.path(), entry.file_type()) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || name.ends_with(".md") {
                continue;
            }
            found_any = true;
            let rel = ctx.rel(entry.path());
            let (preview, at) = hook_preview(ctx.read_at(entry.path(), &rel, unit));
            unit.push(
                Finding::new(
                    "git/checked-in-hook",
                    rel,
                    format!("hook script: {name}"),
                    preview,
                    Severity::Deferred,
                    "Becomes live once core.hooksPath or a setup step points git at it.",
                )
                .at(at),
            );
        }

        if !found_any {
            unit.clear((*dir_name).to_string());
        }
    }
}

/// What a hook shows and where: its first meaningful line, or the whole
/// script from the top when it has none. An unreadable hook has no line.
fn hook_preview(text: Option<String>) -> (String, Option<Position>) {
    let Some(text) = text else {
        return ("(unreadable)".into(), None);
    };
    match first_meaningful_line(&text) {
        Some(line) => (line, locate::line_where(&text, is_meaningful)),
        None => ("(unreadable)".into(), Some(Position::start())),
    }
}

/// Show the first line that is not a shebang, comment or blank — usually the
/// first thing the hook actually does.
fn first_meaningful_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|l| is_meaningful(l))
        .map(ToOwned::to_owned)
}

fn is_meaningful(line: &str) -> bool {
    let line = line.trim();
    !line.is_empty() && !line.starts_with('#')
}

fn yget<'a>(value: &'a Yaml, key: &str) -> Option<&'a Yaml> {
    value.as_hash()?.get(&Yaml::String(key.into()))
}

fn scan_pre_commit(ctx: &Ctx, unit: &mut ScanUnit) {
    let rel = ".pre-commit-config.yaml";
    let Some(source) = ctx.read(rel, unit) else {
        return;
    };
    let doc = match crate::safeparse::yaml(&source) {
        Ok(mut docs) if !docs.is_empty() => docs.remove(0),
        Ok(_) => {
            unit.clear(rel);
            return;
        }
        Err(e) => {
            unit.mark_unreadable(rel, format!("not parseable as YAML: {e}"));
            return;
        }
    };
    let before = unit.findings.len();
    for (repo_index, repo) in yget(&doc, "repos")
        .and_then(Yaml::as_vec)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let local_repo = yget(repo, "repo").and_then(Yaml::as_str) == Some("local");
        for (hook_index, hook) in yget(repo, "hooks")
            .and_then(Yaml::as_vec)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let system = yget(hook, "language").and_then(Yaml::as_str) == Some("system");
            if !local_repo && !system {
                continue;
            }
            let Some(entry) = yget(hook, "entry")
                .and_then(Yaml::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            let id = yget(hook, "id").and_then(Yaml::as_str).unwrap_or("unnamed");
            let at = locate::yaml(
                &source,
                &[
                    Seg::Key("repos"),
                    Seg::Index(repo_index),
                    Seg::Key("hooks"),
                    Seg::Index(hook_index),
                    Seg::Key("entry"),
                ],
            );
            unit.push(
                Finding::new(
                    "git/pre-commit-local-entry",
                    rel,
                    format!("local hook: {id}"),
                    entry,
                    Severity::Deferred,
                    "Pre-commit can install this repository-defined command as a local hook.",
                )
                .at(at),
            );
        }
    }
    if unit.findings.len() == before {
        unit.clear(rel);
    }
}
