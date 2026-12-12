//! Coding-agent configuration: Claude Code, Gemini CLI, Cursor.
//!
//! This is the surface that appeared in the last year and that dependency
//! scanners were never pointed at. A hook in a checked-in `.claude/settings.json`
//! runs a shell command on session start — the agent opens the repo, the hook
//! fires, and nothing was installed.

use super::{Ctx, Scanner, command_text};
use crate::finding::{Finding, ScanUnit, Severity};
use crate::locate::{self, Position, Seg};
use serde_json::Value;

pub struct Agents;

/// Files that configure an agent and can carry a command hook.
const HOOK_FILES: &[&str] = &[
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".gemini/settings.json",
    ".cursor/environment.json",
    ".cursor/hooks.json",
];

impl Scanner for Agents {
    fn id(&self) -> &'static str {
        "agents"
    }

    fn scan(&self, ctx: &Ctx) -> ScanUnit {
        let mut unit = ScanUnit::default();

        for rel in HOOK_FILES {
            let Some((text, doc)) = ctx.json_text(rel, &mut unit) else {
                continue;
            };
            let before = unit.findings.len();

            if *rel == ".cursor/hooks.json" {
                scan_cursor_hooks(&doc, &text, rel, &mut unit);
            } else {
                scan_hooks(&doc, &text, rel, &mut unit);
            }
            scan_cursor_env(&doc, &text, rel, &mut unit);
            scan_permissions(&doc, &text, rel, &mut unit);

            if unit.findings.len() == before {
                unit.clear(*rel);
            }
        }
        scan_command_config(
            ctx,
            &mut unit,
            ".windsurf/config.json",
            "agent/windsurf-command",
        );
        scan_command_config(
            ctx,
            &mut unit,
            ".continue/config.yaml",
            "agent/continue-command",
        );
        scan_command_config(
            ctx,
            &mut unit,
            ".continue/config.yml",
            "agent/continue-command",
        );
        scan_command_config(ctx, &mut unit, ".aider.conf.yml", "agent/aider-command");

        unit
    }
}

fn scan_command_config(ctx: &Ctx, unit: &mut ScanUnit, rel: &str, rule: &'static str) {
    let Some(source) = ctx.read(rel, unit) else {
        return;
    };
    let before = unit.findings.len();
    for (index, line) in source.lines().enumerate() {
        let Some((key, value)) = line.split_once(':').or_else(|| line.split_once('=')) else {
            continue;
        };
        let key = key.trim().trim_matches(['"', '\'', '{', '}', ',']);
        let value = value.trim().trim_matches(['"', '\'', '{', '}', ',']);
        if matches!(key, "testCommand" | "lintCommand" | "test-cmd" | "lint-cmd")
            && !value.is_empty()
        {
            let at = locate::text(line, key).map(|p| Position {
                line: u32::try_from(index + 1).unwrap_or(u32::MAX),
                column: p.column,
            });
            unit.push(Finding::new(
                rule,
                rel,
                key,
                value,
                Severity::Deferred,
                "This checked-in agent command runs repository tooling when the configured action is invoked.",
            ).at(at));
        }
    }
    if unit.findings.len() == before {
        unit.clear(rel);
    }
}

/// Cursor's checked-in hook schema makes `command` executable without a
/// redundant `type: command`. Stay within `hooks.<event>[]` so an unrelated
/// object named `command` elsewhere in the document cannot trip the rule.
fn scan_cursor_hooks(doc: &Value, text: &str, rel: &str, unit: &mut ScanUnit) {
    let Some(events) = doc.get("hooks").and_then(Value::as_object) else {
        return;
    };
    for (event, hooks) in events {
        for (index, hook) in hooks.as_array().into_iter().flatten().enumerate() {
            let Some(command) = hook.get("command").and_then(command_text) else {
                continue;
            };
            let at = locate::json(
                text,
                &[
                    Seg::Key("hooks"),
                    Seg::Key(event),
                    Seg::Index(index),
                    Seg::Key("command"),
                ],
            );
            unit.push(
                Finding::new(
                    "agent/cursor-command-hook",
                    rel,
                    format!("hook {event}"),
                    command,
                    Severity::Immediate,
                    "Cursor runs this checked-in lifecycle hook as a command.",
                )
                .at(at),
            );
        }
    }
}

/// Walk the `hooks` tree and report every `{"type":"command","command":"..."}`.
///
/// Walked generically rather than against a fixed schema: the shape of the hooks
/// block has changed more than once, and a scanner that only understands last
/// year's layout silently reports clean.
fn scan_hooks(doc: &Value, text: &str, rel: &str, unit: &mut ScanUnit) {
    let Some(hooks) = doc.get("hooks") else {
        return;
    };

    let mut path = vec![Seg::Key("hooks")];
    match hooks {
        Value::Object(events) => {
            for (event, body) in events {
                path.push(Seg::Key(event));
                collect_commands(body, event, rel, text, &mut path, unit);
                path.pop();
            }
        }
        other => collect_commands(other, "hooks", rel, text, &mut path, unit),
    }
}

/// `path` is where `v` sits in the document, kept up to date on the way down
/// so a hook found deep in the tree can be located in `text`.
fn collect_commands<'a>(
    v: &'a Value,
    event: &str,
    rel: &str,
    text: &str,
    path: &mut Vec<Seg<'a>>,
    unit: &mut ScanUnit,
) {
    match v {
        Value::Object(map) => {
            let is_command_hook = map
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("command"));

            if is_command_hook {
                if let Some(cmd) = map.get("command").and_then(command_text) {
                    let matcher = map
                        .get("matcher")
                        .and_then(Value::as_str)
                        .filter(|m| !m.is_empty());
                    let trigger = match matcher {
                        Some(m) => format!("hook {event} [{m}]"),
                        None => format!("hook {event}"),
                    };
                    path.push(Seg::Key("command"));
                    let at = locate::json(text, path);
                    path.pop();
                    unit.push(
                        Finding::new(
                            "agent/command-hook",
                            rel,
                            trigger,
                            cmd,
                            Severity::Immediate,
                            "Agent hooks run as shell commands without a per-run prompt.",
                        )
                        .at(at),
                    );
                }
            }

            for (key, child) in map {
                path.push(Seg::Key(key));
                collect_commands(child, event, rel, text, path, unit);
                path.pop();
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                path.push(Seg::Index(index));
                collect_commands(item, event, rel, text, path, unit);
                path.pop();
            }
        }
        _ => {}
    }
}

/// Cursor background agents run `install` and `start` when the environment boots.
fn scan_cursor_env(doc: &Value, text: &str, rel: &str, unit: &mut ScanUnit) {
    if !rel.starts_with(".cursor/") {
        return;
    }
    for key in ["install", "start", "build"] {
        if let Some(cmd) = doc.get(key).and_then(command_text) {
            unit.push(
                Finding::new(
                    "agent/cursor-environment-command",
                    rel,
                    format!("{key} command"),
                    cmd,
                    Severity::Immediate,
                    "Runs when the Cursor background agent environment starts.",
                )
                .at(locate::json(text, &[Seg::Key(key)])),
            );
        }
    }
}

/// A checked-in allowlist that pre-approves shell access is not itself an
/// execution path, but it removes the prompt that would have caught one.
fn scan_permissions(doc: &Value, text: &str, rel: &str, unit: &mut ScanUnit) {
    let Some(allow) = doc
        .get("permissions")
        .and_then(|p| p.get("allow"))
        .and_then(Value::as_array)
    else {
        return;
    };

    for (index, entry) in allow.iter().enumerate() {
        let Some(rule) = entry.as_str() else { continue };
        let broad = rule == "Bash"
            || rule.starts_with("Bash(*")
            || rule.contains(":*)")
            || rule == "Bash(*)";
        if broad {
            let at = locate::json(
                text,
                &[
                    Seg::Key("permissions"),
                    Seg::Key("allow"),
                    Seg::Index(index),
                ],
            );
            unit.push(
                Finding::new(
                    "agent/broad-permission-allow",
                    rel,
                    "permissions.allow",
                    rule,
                    Severity::Note,
                    "Pre-approves shell commands, removing the prompt that would surface one.",
                )
                .at(at),
            );
        }
    }
}
