//! onopen — see what runs when you open a repository.
//!
//! The library half. It reads and parses configuration files and returns the
//! execution paths it found. It never executes what it finds and never opens a
//! network connection.
//!
//! ```no_run
//! use onopen::{scan, ScanOptions};
//! use std::path::Path;
//!
//! let unit = scan(Path::new("."), &ScanOptions::default())?;
//! println!("{} findings", unit.findings.len());
//! # Ok::<(), anyhow::Error>(())
//! ```

pub mod discover;
pub mod explain;
pub mod finding;
pub mod gitindex;
pub mod jsonc;
pub mod locate;
pub mod machine_key;
pub mod mask;
pub mod menu;
pub mod onopen_file;
pub mod progress;
pub mod report;
pub mod safeparse;
pub mod sarif;
pub mod scanners;
pub mod seal;
pub mod suppress;
pub mod visible;

use anyhow::{Result, bail};
use finding::ScanUnit;
use scanners::Ctx;
use std::path::{Path, PathBuf};
use suppress::Suppressions;

/// How much of the tree to read and which scanners to run.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Empty means every scanner.
    pub only: Vec<String>,
    pub skip: Vec<String>,
    /// How many directories below the root to look for sub-projects.
    /// 0 inspects the root alone, which is what versions before 0.2 did.
    pub max_depth: usize,
    /// Where to read silenced findings from. `None` looks for `.onopenignore`
    /// in the scan root and carries on without one if it is not there.
    pub ignore_file: Option<PathBuf>,
}

/// Deep enough for the workspace layouts people actually use
/// (`packages/<name>`, `apps/<name>/<sub>`) without walking a whole disk.
pub const DEFAULT_MAX_DEPTH: usize = 6;

pub(crate) fn normalize_display_path(path: &str) -> Option<String> {
    let mut path = path.replace('\\', "/");
    if let Some(stripped) = path.strip_prefix("//?/") {
        path = stripped.to_string();
    }
    if path.starts_with('/') || path.get(1..2) == Some(":") {
        return None;
    }

    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            only: Vec::new(),
            skip: Vec::new(),
            max_depth: DEFAULT_MAX_DEPTH,
            ignore_file: None,
        }
    }
}

/// Ids of every registered scanner, in the order they run.
pub fn scanner_ids() -> Vec<&'static str> {
    scanners::all().iter().map(|s| s.id()).collect()
}

/// Inspect `root` and return everything the scanners found.
pub fn scan(root: &Path, opts: &ScanOptions) -> Result<ScanUnit> {
    scan_with_progress(root, opts, &mut |_| {})
}

/// [`scan`], reporting how far it has got through `progress` as it goes.
/// The callback only observes; it cannot change what the scan finds.
pub fn scan_with_progress(
    root: &Path,
    opts: &ScanOptions,
    progress: &mut dyn FnMut(progress::Progress<'_>),
) -> Result<ScanUnit> {
    if !root.is_dir() {
        bail!("{} is not a directory", root.display());
    }

    let registry = scanners::all();
    let known: Vec<&'static str> = registry.iter().map(|s| s.id()).collect();
    for requested in opts.only.iter().chain(opts.skip.iter()) {
        if !known.contains(&requested.as_str()) {
            bail!(
                "unknown scanner {requested:?}; available: {}",
                known.join(", ")
            );
        }
    }

    let selected: Vec<&Box<dyn scanners::Scanner>> = registry
        .iter()
        .filter(|s| opts.only.is_empty() || opts.only.iter().any(|o| o == s.id()))
        .filter(|s| !opts.skip.iter().any(|k| k == s.id()))
        .collect();

    let mut unit = ScanUnit::default();

    let discovery = discover::discover_with(root, opts.max_depth, &mut |folders| {
        progress(progress::Progress::Searching { folders })
    });
    // A repository whose index could not be read is one whose ignore rules
    // could not be checked against what is actually committed. Saying so is the
    // difference between a partial answer and a clean bill of health.
    if let Some(entry) = discovery.unreadable {
        unit.unreadable.push(entry);
    }

    let total = discovery.units.len() * selected.len();
    let mut done = 0usize;
    for unit_dir in discovery.units {
        let ctx = Ctx::within(&unit_dir, root);
        // Paths come back relative to the sub-project, so they get the
        // sub-project's own path put back in front of them.
        let prefix = unit_dir
            .strip_prefix(root)
            .ok()
            .and_then(|p| normalize_display_path(&p.to_string_lossy()))
            .unwrap_or_default();
        unit.projects.push(if prefix.is_empty() {
            ".".to_string()
        } else {
            prefix.clone()
        });

        let shown = if prefix.is_empty() {
            "."
        } else {
            prefix.as_str()
        };
        for scanner in &selected {
            progress(progress::Progress::Checking {
                done,
                total,
                project: shown,
            });
            let mut found = scanner.scan(&ctx);
            done += 1;
            found.prefix_paths(&prefix);
            unit.merge(found);
        }
    }

    progress(progress::Progress::Checking {
        done,
        total,
        project: "",
    });

    // Silencing happens once, at the end, against paths that already read from
    // the top of the scan — so an ignore pattern means the same thing whether
    // the finding came from the root or from a workspace six levels down.
    let suppressions = Suppressions::load(root, opts.ignore_file.as_deref())?;
    if !suppressions.is_empty() {
        let (kept, silenced): (Vec<_>, Vec<_>) = unit
            .findings
            .drain(..)
            .partition(|f| suppressions.matching_line(f).is_none());
        unit.findings = kept;
        unit.suppressed = silenced;
        // Asked after every finding has been offered, so this is the set of
        // lines that protected nothing.
        unit.stale_ignore_lines = suppressions.unused_lines();
    }

    Ok(unit)
}

#[cfg(test)]
mod path_tests {
    use super::normalize_display_path;

    #[test]
    fn normalizes_cross_platform_display_paths() {
        assert_eq!(
            normalize_display_path(r"Packages\API\tasks.json"),
            Some("Packages/API/tasks.json".into())
        );
        assert_eq!(
            normalize_display_path(r"\\?\Packages\API\tasks.json"),
            Some("Packages/API/tasks.json".into())
        );
        assert_eq!(normalize_display_path("a/../b"), Some("b".into()));
        assert_eq!(normalize_display_path("../outside"), None);
    }
}
