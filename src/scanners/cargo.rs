//! Cargo build scripts and executable overrides.

use super::{Ctx, Scanner};
use crate::finding::{Finding, ScanUnit, Severity};
use crate::locate::{self, Seg};

pub struct Cargo;

impl Scanner for Cargo {
    fn id(&self) -> &'static str {
        "cargo"
    }

    fn scan(&self, ctx: &Ctx) -> ScanUnit {
        let mut unit = ScanUnit::default();
        scan_manifest(ctx, &mut unit);
        for rel in [".cargo/config.toml", ".cargo/config"] {
            scan_config(ctx, &mut unit, rel);
        }
        unit
    }
}

/// The text and the parsed document, so findings can be located in the text.
fn parse(ctx: &Ctx, unit: &mut ScanUnit, rel: &str) -> Option<(String, toml::Value)> {
    let source = ctx.read(rel, unit)?;
    match toml::from_str(&source) {
        Ok(doc) => Some((source, doc)),
        Err(e) => {
            unit.mark_unreadable(rel, format!("not parseable as TOML: {e}"));
            None
        }
    }
}

fn scan_manifest(ctx: &Ctx, unit: &mut ScanUnit) {
    let rel = "Cargo.toml";
    let Some((source, doc)) = parse(ctx, unit, rel) else {
        return;
    };
    let before = unit.findings.len();
    let build = doc
        .get("package")
        .and_then(toml::Value::as_table)
        .and_then(|p| p.get("build"));
    let command = match build {
        Some(toml::Value::Boolean(false)) => None,
        Some(toml::Value::String(path)) if !path.trim().is_empty() => Some(path.clone()),
        Some(toml::Value::Boolean(true)) => Some("build.rs".into()),
        None if ctx.exists("build.rs") => Some("build.rs".into()),
        _ => None,
    };
    if let Some(command) = command {
        // The `build` key when there is one; an implicit `build.rs` is
        // switched on by the `[package]` table itself.
        let at = locate::toml(&source, &[Seg::Key("package"), Seg::Key("build")])
            .or_else(|| locate::toml(&source, &[Seg::Key("package")]));
        unit.push(
            Finding::new(
                "cargo/build-script",
                rel,
                "package build script",
                command,
                Severity::Deferred,
                "Cargo executes the package build script before a deliberate build.",
            )
            .at(at),
        );
    }
    if unit.findings.len() == before {
        unit.clear(rel);
    }
}

fn scan_config(ctx: &Ctx, unit: &mut ScanUnit, rel: &str) {
    let Some((source, doc)) = parse(ctx, unit, rel) else {
        return;
    };
    let before = unit.findings.len();
    if let Some(build) = doc.get("build").and_then(toml::Value::as_table) {
        for key in [
            "rustc",
            "rustc-wrapper",
            "rustc-workspace-wrapper",
            "rustdoc",
        ] {
            let at = locate::toml(&source, &[Seg::Key("build"), Seg::Key(key)]);
            push_value(unit, rel, &format!("build.{key}"), build.get(key), at);
        }
    }
    if let Some(targets) = doc.get("target").and_then(toml::Value::as_table) {
        for (triple, config) in targets {
            if let Some(config) = config.as_table() {
                for key in ["runner", "linker"] {
                    let at = locate::toml(
                        &source,
                        &[Seg::Key("target"), Seg::Key(triple), Seg::Key(key)],
                    );
                    push_value(
                        unit,
                        rel,
                        &format!("target.{triple}.{key}"),
                        config.get(key),
                        at,
                    );
                }
            }
        }
    }
    if unit.findings.len() == before {
        unit.clear(rel);
    }
}

fn push_value(
    unit: &mut ScanUnit,
    rel: &str,
    key: &str,
    value: Option<&toml::Value>,
    at: Option<locate::Position>,
) {
    let command = match value {
        Some(toml::Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(toml::Value::Array(a)) if !a.is_empty() => Some(
            a.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" "),
        ),
        _ => None,
    };
    if let Some(command) = command {
        unit.push(
            Finding::new(
                "cargo/compiler-wrapper",
                rel,
                key,
                command,
                Severity::Deferred,
                "Cargo spawns this configured executable during a deliberate build or run command.",
            )
            .at(at),
        );
    }
}
