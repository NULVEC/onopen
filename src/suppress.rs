//! Silencing findings a team has already looked at.
//!
//! Every scanner that gets adopted needs this. A repository has its own
//! `postinstall` that builds a native module, someone reads it once, decides it
//! is fine, and then needs the tool to stop reporting it — otherwise the first
//! false positive is also the last run, and the scanner comes out of CI.
//!
//! The rule this file exists to enforce is that suppression is never silent.
//! A scanner that can be told to look away without saying so is worse than no
//! scanner, because it reports clean with authority. Suppressed findings are
//! counted, reported, and listable; they are hidden, never forgotten.

use crate::finding::Finding;
use crate::scanners::{Source, read_config};
use anyhow::{Context, Result};
use globset::{Glob, GlobMatcher};
use std::cell::Cell;
use std::path::Path;

/// The file read from the scan root unless another path is given.
pub const DEFAULT_IGNORE_FILE: &str = ".onopenignore";

/// Paths reach here already canonicalised, which on Windows means the verbatim
/// `\?\` prefix. That belongs in an API, not in a message someone reads.
fn display(path: &Path) -> String {
    path.to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string()
}

/// One line of the ignore file: a rule to silence, and where to silence it.
#[derive(Debug)]
struct Rule {
    /// Rule id, or `None` for `*` — any rule.
    rule: Option<String>,
    /// Path glob, or `None` for `*` — any file.
    path: Option<GlobMatcher>,
    /// The line it came from, for `--show-suppressed`.
    source_line: usize,
    /// Whether this line ever silenced anything.
    ///
    /// A line that never matches is the quiet failure of an ignore file: a rule
    /// id that got renamed, or a path that moved. The team believes a finding is
    /// silenced deliberately, and it is silenced by accident — or, worse, not
    /// silenced at all and simply never read again.
    used: Cell<bool>,
}

impl Rule {
    fn matches(&self, finding: &Finding) -> bool {
        if let Some(rule) = &self.rule {
            if rule != finding.rule {
                return false;
            }
        }
        match &self.path {
            Some(glob) => glob.is_match(&finding.file),
            None => true,
        }
    }
}

/// A path pattern that matches `file` and nothing else, for a line of
/// `.onopenignore`. Glob characters are put in a class of one (`[*]`) rather
/// than escaped with a backslash, which globset reads differently per
/// platform. `None` for a path a line cannot carry: whitespace splits the
/// fields, ` #` starts the comment, a backslash means something different to
/// globset on each platform, and control characters have no place in a file
/// someone reads.
pub fn glob_for(file: &str) -> Option<String> {
    let unwritable = |c: char| c.is_whitespace() || c.is_control() || c == '\\';
    if file.is_empty() || file.chars().any(unwritable) {
        return None;
    }
    let mut out = String::with_capacity(file.len());
    for c in file.chars() {
        match c {
            '*' | '?' | '[' | ']' | '{' | '}' => {
                out.push('[');
                out.push(c);
                out.push(']');
            }
            c => out.push(c),
        }
    }
    Some(out)
}

/// The `.onopenignore` line that silences one finding: its rule, its exact
/// path and why. `None` when the path cannot be written as a pattern.
pub fn ignore_line(finding: &Finding, why: &str) -> Option<String> {
    let path = glob_for(&finding.file)?;
    let why: String = why.chars().filter(|c| !c.is_control()).collect();
    Some(format!("{}  {path}  # {why}", finding.rule))
}

#[derive(Debug, Default)]
pub struct Suppressions {
    rules: Vec<Rule>,
}

impl Suppressions {
    /// Read the ignore file if there is one. A missing file is not an error:
    /// most repositories will never need one.
    pub fn load(root: &Path, explicit: Option<&Path>) -> Result<Self> {
        let path = match explicit {
            Some(p) => p.to_path_buf(),
            None => root.join(DEFAULT_IGNORE_FILE),
        };

        let shown = display(&path);

        // The default file comes from the repository being scanned, so it is
        // held to the same rules as any config in it: a regular file, of a
        // sane size, resolving inside the root. Read with `read_to_string`, a
        // `.onopenignore` that was a FIFO hung the scan, one that was a link
        // to `/dev/zero` never finished, and one linked out of the repository
        // had whatever file it named parsed — and quoted back in the error.
        // A path the user typed may live anywhere; it still has to be a file.
        let scan_root = match explicit {
            Some(_) => None,
            None => Some(root.canonicalize().unwrap_or_else(|_| root.to_path_buf())),
        };

        let text = match read_config(&path, scan_root.as_deref()) {
            Source::Text(text) => text,
            // An explicitly requested file that is not there is a mistake worth
            // reporting; the default one simply does not exist yet.
            Source::Absent if explicit.is_some() => {
                anyhow::bail!("ignore file not found: {shown}")
            }
            Source::Absent => return Ok(Self::default()),
            Source::Unreadable(reason) => anyhow::bail!("cannot read {shown}: {reason}"),
        };
        Self::parse(&text).with_context(|| format!("in {shown}"))
    }

    /// ```text
    /// # comment
    /// <rule-id|*>  <path-glob|*>   # why it is silenced
    /// ```
    pub fn parse(text: &str) -> Result<Self> {
        let mut rules = Vec::new();

        for (index, raw) in text.lines().enumerate() {
            let line_number = index + 1;
            // A `#` only starts a comment at the beginning of a field, so a
            // glob is free to contain one.
            let line = match raw.split_once(" #") {
                Some((before, _)) => before,
                None => raw.strip_prefix('#').map(|_| "").unwrap_or(raw),
            }
            .trim();

            if line.is_empty() {
                continue;
            }

            let mut fields = line.split_whitespace();
            let rule_field = fields.next().unwrap_or("*");
            let path_field = fields.next().unwrap_or("*");

            if fields.next().is_some() {
                anyhow::bail!(
                    "line {line_number}: expected `<rule> <path>`, found extra fields. \
                     Put the reason after ` #`."
                );
            }

            let path = if path_field == "*" {
                None
            } else {
                Some(
                    Glob::new(path_field)
                        .with_context(|| format!("line {line_number}: bad path pattern"))?
                        .compile_matcher(),
                )
            };

            let rule = if rule_field == "*" {
                None
            } else {
                Some(rule_field.to_string())
            };

            if rule.is_none() && path.is_none() {
                anyhow::bail!(
                    "line {line_number}: `* *` would silence every finding, which is the \
                     same as not running the scanner"
                );
            }

            rules.push(Rule {
                rule,
                path,
                source_line: line_number,
                used: Cell::new(false),
            });
        }

        Ok(Self { rules })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The ignore-file line that silences this finding, if any.
    pub fn matching_line(&self, finding: &Finding) -> Option<usize> {
        let rule = self.rules.iter().find(|r| r.matches(finding))?;
        rule.used.set(true);
        Some(rule.source_line)
    }

    /// Lines that silenced nothing in this scan, in file order.
    ///
    /// Only meaningful once every finding has been offered to `matching_line`.
    pub fn unused_lines(&self) -> Vec<usize> {
        self.rules
            .iter()
            .filter(|r| !r.used.get())
            .map(|r| r.source_line)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Severity;

    fn finding(rule: &'static str, file: &str) -> Finding {
        Finding::new(
            rule,
            file,
            "trigger",
            "command",
            Severity::Immediate,
            "note",
        )
    }

    #[test]
    fn an_ignore_line_silences_exactly_its_own_file() {
        for file in [
            "a/.vscode/tasks.json",
            "we*rd/[x]/{a,b}?.json",
            "odd!/name.json",
        ] {
            let target = finding("vscode/task-run-on-folder-open", file);
            let line = ignore_line(&target, "silenced with onopen").unwrap();
            let s = Suppressions::parse(&line).unwrap();
            assert!(s.matching_line(&target).is_some(), "{line}");
            let other = finding("vscode/task-run-on-folder-open", "we-rd/x/a.json");
            assert!(s.matching_line(&other).is_none(), "{line}");
        }
        assert!(glob_for("has space/tasks.json").is_none());
        assert!(glob_for("tab\there").is_none());
        assert!(glob_for("back\\slash.json").is_none());
    }

    #[test]
    fn silences_one_rule_in_one_file() {
        let s = Suppressions::parse("npm/install-lifecycle-script  packages/legacy/package.json")
            .unwrap();
        assert!(
            s.matching_line(&finding(
                "npm/install-lifecycle-script",
                "packages/legacy/package.json"
            ))
            .is_some()
        );
        // Same rule, different file: still reported.
        assert!(
            s.matching_line(&finding("npm/install-lifecycle-script", "package.json"))
                .is_none()
        );
        // Same file, different rule: still reported.
        assert!(
            s.matching_line(&finding(
                "npm/other-lifecycle-script",
                "packages/legacy/package.json"
            ))
            .is_none()
        );
    }

    #[test]
    fn a_star_widens_one_axis_at_a_time() {
        let by_rule = Suppressions::parse("agent/command-hook  *").unwrap();
        assert!(
            by_rule
                .matching_line(&finding(
                    "agent/command-hook",
                    "anywhere/.claude/settings.json"
                ))
                .is_some()
        );

        let by_path = Suppressions::parse("*  vendor/**").unwrap();
        assert!(
            by_path
                .matching_line(&finding(
                    "npm/install-lifecycle-script",
                    "vendor/x/package.json"
                ))
                .is_some()
        );
        assert!(
            by_path
                .matching_line(&finding("npm/install-lifecycle-script", "src/package.json"))
                .is_none()
        );
    }

    #[test]
    fn refuses_to_silence_everything() {
        let err = Suppressions::parse("*  *").unwrap_err();
        assert!(err.to_string().contains("every finding"));
    }

    #[test]
    fn keeps_comments_and_blank_lines_out_of_the_way() {
        let s = Suppressions::parse(
            "# our own build step\n\
             \n\
             npm/install-lifecycle-script  package.json  # reviewed 2026-08, builds a native module\n",
        )
        .unwrap();
        assert_eq!(
            s.matching_line(&finding("npm/install-lifecycle-script", "package.json")),
            Some(3)
        );
    }

    #[test]
    fn a_bad_pattern_is_an_error_rather_than_a_silent_no_op() {
        let err = Suppressions::parse("*  [unclosed").unwrap_err();
        assert!(err.to_string().contains("line 1"));
    }
}
