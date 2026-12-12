//! Python build and interpreter startup surfaces.

use super::{Ctx, Scanner};
use crate::finding::{Finding, ScanUnit, Severity};
use crate::locate::{self, Seg};
use walkdir::WalkDir;

pub struct Python;

impl Scanner for Python {
    fn id(&self) -> &'static str {
        "python"
    }

    fn scan(&self, ctx: &Ctx) -> ScanUnit {
        let mut unit = ScanUnit::default();
        scan_code_file(
            ctx,
            &mut unit,
            "setup.py",
            "python/setup-script",
            "Python build/install script",
            Severity::Immediate,
            "A setup.py file is Python code evaluated by legacy and compatibility build paths.",
        );
        scan_pyproject(ctx, &mut unit);
        scan_code_file(
            ctx,
            &mut unit,
            "sitecustomize.py",
            "python/sitecustomize",
            "imported by Python site initialization",
            Severity::Deferred,
            "Can be imported automatically during Python site initialization when the project is on the import path.",
        );
        scan_conftest(ctx, &mut unit);
        scan_code_file(
            ctx,
            &mut unit,
            "noxfile.py",
            "python/noxfile",
            "executed by nox",
            Severity::Deferred,
            "Nox evaluates this repository Python file when a session is selected.",
        );
        scan_code_file(
            ctx,
            &mut unit,
            "usercustomize.py",
            "python/usercustomize",
            "imported by Python site initialization",
            Severity::Deferred,
            "Can be imported automatically during Python site initialization.",
        );
        scan_pth_files(ctx, &mut unit);
        unit
    }
}

fn scan_pth_files(ctx: &Ctx, unit: &mut ScanUnit) {
    let Ok(entries) = std::fs::read_dir(&ctx.root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.ends_with(".pth")
            || !entry
                .file_type()
                .is_ok_and(|t| super::is_file_entry(&entry.path(), t))
        {
            continue;
        }
        let rel = ctx.rel(&entry.path());
        let Some(source) = ctx.read_at(&entry.path(), &rel, unit) else {
            continue;
        };
        let Some(preview) = source
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.starts_with('#') && line.starts_with("import "))
        else {
            unit.clear(rel);
            continue;
        };
        let at = locate::line_where(&source, |line| line.trim().starts_with("import "));
        unit.push(
            Finding::new(
                "python/pth-import",
                rel,
                "site .pth import",
                preview,
                Severity::Deferred,
                "Python executes import lines in .pth files during site initialization.",
            )
            .at(at),
        );
    }
}

fn meaningful(source: &str) -> Option<&str> {
    source
        .lines()
        .map(str::trim)
        .find(|line| is_meaningful(line))
}

fn is_meaningful(line: &str) -> bool {
    let line = line.trim();
    !line.is_empty() && !line.starts_with('#')
}

fn scan_code_file(
    ctx: &Ctx,
    unit: &mut ScanUnit,
    rel: &str,
    rule: &'static str,
    trigger: &'static str,
    severity: Severity,
    note: &'static str,
) {
    let Some(source) = ctx.read(rel, unit) else {
        return;
    };
    if let Some(preview) = meaningful(&source) {
        unit.push(
            Finding::new(rule, rel, trigger, preview, severity, note)
                .at(locate::line_where(&source, is_meaningful)),
        );
    } else {
        unit.clear(rel);
    }
}

fn scan_pyproject(ctx: &Ctx, unit: &mut ScanUnit) {
    let rel = "pyproject.toml";
    let Some(source) = ctx.read(rel, unit) else {
        return;
    };
    let doc: toml::Value = match toml::from_str(&source) {
        Ok(doc) => doc,
        Err(e) => {
            unit.mark_unreadable(rel, format!("not parseable as TOML: {e}"));
            return;
        }
    };
    let before = unit.findings.len();
    if let Some(build) = doc.get("build-system").and_then(toml::Value::as_table) {
        let backend = build.get("build-backend").and_then(toml::Value::as_str);
        let paths = build.get("backend-path").and_then(toml::Value::as_array);
        if let (Some(backend), Some(paths)) = (backend, paths) {
            if !backend.trim().is_empty() && !paths.is_empty() {
                let paths = paths
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                let at = locate::toml(
                    &source,
                    &[Seg::Key("build-system"), Seg::Key("build-backend")],
                );
                unit.push(Finding::new("python/local-build-backend", rel, "local build backend",
                    format!("backend = {backend}; path = [{paths}]") , Severity::Immediate,
                    "The build frontend imports this repository-local backend during build or installation.").at(at));
            }
        }
    }
    if unit.findings.len() == before {
        unit.clear(rel);
    }
}

fn scan_conftest(ctx: &Ctx, unit: &mut ScanUnit) {
    const SKIP: &[&str] = &[
        ".git",
        "target",
        "node_modules",
        "vendor",
        "build",
        "dist",
        ".venv",
        "venv",
        "__pycache__",
    ];
    for entry in WalkDir::new(&ctx.root)
        .follow_links(false)
        .max_depth(12)
        .into_iter()
        .filter_entry(|e| e.file_name().to_str().is_none_or(|n| !SKIP.contains(&n)))
        .flatten()
    {
        if entry.file_name() != "conftest.py"
            || !super::is_file_entry(entry.path(), entry.file_type())
        {
            continue;
        }
        let rel = ctx.rel(entry.path());
        let Some(source) = ctx.read_at(entry.path(), &rel, unit) else {
            continue;
        };
        if let Some(preview) = meaningful(&source) {
            unit.push(
                Finding::new(
                    "python/pytest-conftest",
                    &rel,
                    "imported by pytest",
                    preview,
                    Severity::Deferred,
                    "Pytest imports conftest.py during test collection.",
                )
                .at(locate::line_where(&source, is_meaningful)),
            );
        } else {
            unit.clear(rel);
        }
    }
}
