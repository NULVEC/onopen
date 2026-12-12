//! The `.onopen` report: what `onopen save` writes and `onopen show` reads.
//!
//! This module is the document inside the file, in the clear. It is the
//! `--json` report reshaped for someone who does not have the repository: each
//! finding carries the lines around it (`excerpt`), with anything that looks
//! like a secret masked, and the scan root is reduced to its folder name so no
//! absolute path (`C:\Users\…`) leaves the machine.
//!
//! The plaintext is the stamp line [`MAGIC`], a newline, and the document as
//! compact JSON. `docs/ONOPEN-FORMAT.md` describes the whole file, including
//! the encryption that wraps this plaintext.

use crate::explain;
use crate::finding::Finding;
use crate::mask;
use crate::report::Report;
use crate::scanners::{Source, read_config};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// First line of every `.onopen` plaintext.
pub const MAGIC: &str = "ONOPEN-REPORT/1";

/// Version of the document's shape. Bumped only when a field is removed,
/// renamed or retyped, as with `--json`.
pub const FORMAT_VERSION: u32 = 1;

/// Lines of context kept on each side of a finding's line.
pub const EXCERPT_CONTEXT: u32 = 2;

/// Longest excerpt line kept, in characters. A minified file is one line.
pub const MAX_EXCERPT_CHARS: usize = 240;

/// The report a `.onopen` file carries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Document {
    /// Shape version, [`FORMAT_VERSION`].
    pub format: u32,
    /// Version of onopen that wrote it.
    pub onopen: String,
    /// When the scan ran, RFC 3339 in UTC (`2026-12-06T04:05:06Z`).
    pub scanned_at: String,
    /// Name of the scanned folder only, never its path.
    pub root: String,
    /// Sub-projects looked in; `.` is the root.
    pub projects: Vec<String>,
    /// One entry per section, in presentation order, with its counts.
    pub sections: Vec<SectionTally>,
    pub findings: Vec<DocFinding>,
    pub unreadable: Vec<DocUnreadable>,
    pub summary: DocSummary,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionTally {
    /// `editor`, `agents`, `packages`, `git`, `environment` (or `other`).
    pub id: String,
    pub label: String,
    pub immediate: usize,
    pub deferred: usize,
    pub note: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocFinding {
    pub rule: String,
    /// `immediate`, `deferred` or `note`.
    pub severity: String,
    /// When it runs: `open`, `install`, `commit` or `use`.
    pub moment: String,
    pub section: String,
    pub project: String,
    /// The program that would run it, in words (`VS Code`, `npm`).
    pub tool: String,
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    /// Secrets masked.
    pub trigger: String,
    /// Secrets masked.
    pub command: String,
    pub plain: String,
    #[serde(default)]
    pub command_does: Vec<String>,
    pub note: String,
    /// The finding's line and up to [`EXCERPT_CONTEXT`] lines either side,
    /// secrets masked. Empty when the finding has no line or the file could
    /// not be read again.
    #[serde(default)]
    pub excerpt: Vec<ExcerptLine>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExcerptLine {
    pub line: u32,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocUnreadable {
    pub file: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DocSummary {
    pub immediate: usize,
    pub deferred: usize,
    pub note: usize,
    pub files_cleared: usize,
    pub suppressed: usize,
    pub unreadable: usize,
}

impl Document {
    /// Build the document for a finished scan of `root`. Files are read again
    /// (through the same guarded reader the scanners use) for the excerpts.
    pub fn build(report: &Report, root: &Path, projects: &[String], scanned_at: String) -> Self {
        let root_name = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "repository".to_string());

        let scan_root = root.canonicalize().ok();
        let mut files: HashMap<String, Option<Vec<String>>> = HashMap::new();
        let findings = report
            .findings
            .iter()
            .map(|f| {
                let lines = files
                    .entry(f.file.clone())
                    .or_insert_with(|| masked_file(root, scan_root.as_deref(), &f.file));
                doc_finding(f, lines.as_deref())
            })
            .collect();

        let mut ids: Vec<&str> = explain::SECTIONS.to_vec();
        if report.findings.iter().any(|f| !ids.contains(&f.section)) {
            ids.push("other");
        }
        let sections = ids
            .into_iter()
            .map(|id| {
                let mut tally = SectionTally {
                    id: id.to_string(),
                    label: explain::section_label(id).to_string(),
                    immediate: 0,
                    deferred: 0,
                    note: 0,
                };
                for f in report.findings.iter().filter(|f| {
                    f.section == id || (id == "other" && !explain::SECTIONS.contains(&f.section))
                }) {
                    match f.severity {
                        crate::finding::Severity::Immediate => tally.immediate += 1,
                        crate::finding::Severity::Deferred => tally.deferred += 1,
                        crate::finding::Severity::Note => tally.note += 1,
                    }
                }
                tally
            })
            .collect();

        let s = &report.summary;
        Self {
            format: FORMAT_VERSION,
            onopen: env!("CARGO_PKG_VERSION").to_string(),
            scanned_at,
            root: root_name,
            projects: if projects.is_empty() {
                vec![".".to_string()]
            } else {
                projects.to_vec()
            },
            sections,
            findings,
            unreadable: report
                .unreadable
                .iter()
                .map(|u| DocUnreadable {
                    file: u.file.clone(),
                    reason: u.reason_masked.clone(),
                })
                .collect(),
            summary: DocSummary {
                immediate: s.immediate,
                deferred: s.deferred,
                note: s.note,
                files_cleared: s.files_cleared,
                suppressed: s.suppressed,
                unreadable: s.unreadable,
            },
        }
    }

    /// The plaintext: [`MAGIC`], a newline, the document as compact JSON.
    pub fn to_plaintext(&self) -> String {
        let json = serde_json::to_string(self).expect("a document always serializes");
        format!("{MAGIC}\n{json}")
    }

    /// Read a plaintext back. Anything not starting with [`MAGIC`] and a
    /// newline, or of another format version, is refused.
    pub fn from_plaintext(text: &str) -> Result<Self> {
        let Some(json) = text.strip_prefix(MAGIC).and_then(|r| r.strip_prefix('\n')) else {
            bail!("not an onopen report: it does not start with {MAGIC}");
        };
        let doc: Document = serde_json::from_str(json)?;
        if doc.format != FORMAT_VERSION {
            bail!(
                "onopen report format {} is not one this version reads ({FORMAT_VERSION})",
                doc.format
            );
        }
        Ok(doc)
    }

    /// `<root>-<YYYY-MM-DD>.onopen`, the name `onopen save` uses by default.
    pub fn default_file_name(&self) -> String {
        let date = self.scanned_at.get(..10).unwrap_or("undated");
        let safe: String = self
            .root
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let safe = safe.trim_start_matches('.');
        let safe = if safe.is_empty() { "repository" } else { safe };
        format!("{safe}-{date}.onopen")
    }
}

/// Seal a document under the machine secret: the whole `.onopen` file.
pub fn seal_document(doc: &Document, master: &crate::seal::MasterSecret) -> Result<String> {
    crate::seal::seal(&doc.to_plaintext(), master)
}

/// Open a `.onopen` file with the key of that file. A wrong key, an altered
/// file or a foreign one is an error carrying a [`crate::seal::OpenError`];
/// nothing is returned half-read.
pub fn open_document(text: &str, key: &crate::seal::FileKey) -> Result<Document> {
    let plain = crate::seal::open_with_key(text, key)?;
    Document::from_plaintext(&plain)
}

/// Open a `.onopen` file written on this computer.
pub fn open_document_with_master(
    text: &str,
    master: &crate::seal::MasterSecret,
) -> Result<Document> {
    let plain = crate::seal::open_with_master(text, master)?;
    Document::from_plaintext(&plain)
}

fn doc_finding(f: &Finding, lines: Option<&[String]>) -> DocFinding {
    DocFinding {
        rule: f.rule.to_string(),
        severity: f.severity.to_string(),
        moment: explain::moment_of(f.rule).to_string(),
        section: f.section.to_string(),
        project: f.project.clone(),
        tool: explain::tool_of(f.rule, &f.file).to_string(),
        file: f.file.clone(),
        line: f.line,
        column: f.column,
        trigger: f.trigger_masked.clone(),
        command: f.command_masked.clone(),
        plain: f.plain.to_string(),
        command_does: f.command_does.clone(),
        note: f.note.to_string(),
        excerpt: match (f.line, lines) {
            (Some(line), Some(lines)) => excerpt(lines, line),
            _ => Vec::new(),
        },
    }
}

/// Lines `line - 2 ..= line + 2` of an already masked file, 1-based.
pub fn excerpt(lines: &[String], line: u32) -> Vec<ExcerptLine> {
    if line == 0 || line as usize > lines.len() {
        return Vec::new();
    }
    let first = line.saturating_sub(EXCERPT_CONTEXT).max(1);
    let last = (line + EXCERPT_CONTEXT).min(lines.len() as u32);
    (first..=last)
        .map(|n| ExcerptLine {
            line: n,
            text: lines[n as usize - 1].clone(),
        })
        .collect()
}

/// A file split into lines, secrets masked, long lines cut. `None` when the
/// file cannot be read again (it changed, or is no longer a regular file).
fn masked_file(root: &Path, scan_root: Option<&Path>, rel: &str) -> Option<Vec<String>> {
    let text = match read_config(&root.join(rel), scan_root) {
        Source::Text(text) => text,
        Source::Absent | Source::Unreadable(_) => return None,
    };
    Some(mask_text(&text))
}

/// Split into lines the way line numbers count them (`\n`, with a `\r`
/// before it dropped), mask, then cut each line to [`MAX_EXCERPT_CHARS`].
/// Masking comes first so a cut can never leave half a secret showing.
pub fn mask_text(text: &str) -> Vec<String> {
    let raw: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    mask::mask_lines(&raw)
        .into_iter()
        .map(|l| cut(&l, MAX_EXCERPT_CHARS))
        .collect()
}

fn cut(line: &str, max: usize) -> String {
    if line.chars().count() <= max {
        return line.to_string();
    }
    let head: String = line.chars().take(max - 1).collect();
    format!("{head}…")
}

/// Now as RFC 3339 in UTC, to the second.
pub fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    rfc3339(secs)
}

/// Seconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Howard Hinnant's days-to-civil.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_796_529_906), "2026-12-06T04:05:06Z");
    }

    #[test]
    fn excerpt_is_clipped_to_the_file() {
        let lines: Vec<String> = (1..=4).map(|n| format!("l{n}")).collect();
        let e = excerpt(&lines, 1);
        assert_eq!(e.iter().map(|l| l.line).collect::<Vec<_>>(), [1, 2, 3]);
        let e = excerpt(&lines, 4);
        assert_eq!(e.iter().map(|l| l.line).collect::<Vec<_>>(), [2, 3, 4]);
        assert!(excerpt(&lines, 5).is_empty());
        assert!(excerpt(&lines, 0).is_empty());
    }

    /// The report cuts commands and reasons short; a cut made before masking
    /// could drop the `@` or the key that gives a secret away.
    #[test]
    fn what_the_report_cuts_short_was_masked_whole() {
        use crate::finding::{Finding, ScanUnit, Severity};
        let pad = "a ".repeat(45);
        let command = format!("{pad}https://bob:{}@host.example/x", "hunter2".repeat(9));
        let label = format!("{pad} x {}", "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC2fG4".repeat(2));
        let mut unit = ScanUnit::default();
        unit.push(Finding::new(
            "a/b",
            "x.json",
            label,
            command,
            Severity::Note,
            "n",
        ));
        unit.mark_unreadable(
            "x.toml",
            format!("bad value\n2 | password = \"{}hunter2\n", "z".repeat(600)),
        );
        let report = Report::build(".".into(), unit);
        let doc = Document::build(&report, Path::new("."), &[], now_rfc3339());
        let plain = doc.to_plaintext();
        assert!(!plain.contains("hunter2"), "{plain}");
        assert!(!plain.contains("aB3dE5"), "{plain}");
        assert!(doc.findings[0].command.contains(mask::MASK));
        // The report itself is as it was in 1.0.
        assert!(report.findings[0].command.contains("hunter2"));
        assert!(report.findings[0].command.chars().count() <= 120);
    }

    #[test]
    fn mask_text_cuts_after_masking() {
        let long = format!("token={}", "a".repeat(400));
        let out = mask_text(&format!("x\r\n{long}"));
        assert_eq!(out[0], "x");
        assert_eq!(out[1], format!("token={}", mask::MASK));
        let out = mask_text(&"b".repeat(500));
        assert_eq!(out[0].chars().count(), MAX_EXCERPT_CHARS);
    }

    #[test]
    fn plaintext_needs_the_stamp() {
        assert!(Document::from_plaintext("{}").is_err());
        assert!(Document::from_plaintext("ONOPEN-REPORT/1 test\n{}").is_err());
    }
}
