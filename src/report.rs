//! Output rendering: a human view built for skimming, and JSON for machines.

use crate::explain::{self, MOMENTS};
use crate::finding::{Finding, ScanUnit, Severity, Unreadable};
use crate::visible::visible;
use serde::Serialize;
use std::borrow::Cow;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

const RESET: &str = "\x1b[0m";
const DIM: &str = "\x1b[90m";
const BOLD: &str = "\x1b[1m";
/// The verdict when something runs by itself: white on red.
const DANGER: &str = "\x1b[1;97;41m";
const DANGER_TEXT: &str = "\x1b[31m";
const DEFER: &str = "\x1b[33m";
const SAFE: &str = "\x1b[1;32m";
const UNSURE: &str = "\x1b[1;35m";
/// Unreadable rows get their own colour: they are neither a finding nor clean.
const UNREAD: &str = "\x1b[35m";

/// Version of the `--json` document's shape, independent of the tool version.
///
/// It changes only when a change would break a consumer written against the
/// previous shape — a field removed, renamed or retyped. New fields do not
/// bump it. `docs/CONTRACT.md` has the full rule and `docs/schema/` the schema.
pub const JSON_SCHEMA_VERSION: u32 = 1;

#[derive(Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub tool: &'static str,
    pub version: &'static str,
    pub root: String,
    pub findings: Vec<Finding>,
    pub suppressed: Vec<Finding>,
    /// Files that exist and could not be read. Carried in every output format,
    /// because a report that hides how much of the repository it failed to
    /// read is a report that overstates what it knows.
    pub unreadable: Vec<Unreadable>,
    /// Ignore-file lines that silenced nothing this run.
    pub stale_ignore_lines: Vec<usize>,
    pub summary: Summary,
}

#[derive(Serialize, Default)]
pub struct Summary {
    pub immediate: usize,
    pub deferred: usize,
    pub note: usize,
    pub files_cleared: usize,
    /// Reported even when nothing else is, so a repository cannot be made to
    /// look clean by an ignore file without saying so.
    pub suppressed: usize,
    /// Same promise for files the scan could not read at all.
    pub unreadable: usize,
}

impl Report {
    pub fn build(root: String, mut unit: ScanUnit) -> Self {
        // Loudest first; within a severity keep file order stable so repeated
        // runs on the same tree produce identical output.
        unit.findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.file.cmp(&b.file))
                .then_with(|| a.line.cmp(&b.line))
        });

        unit.unreadable.sort_by(|a, b| a.file.cmp(&b.file));

        let mut summary = Summary {
            files_cleared: unit.cleared.len(),
            suppressed: unit.suppressed.len(),
            unreadable: unit.unreadable.len(),
            ..Default::default()
        };
        for f in &unit.findings {
            match f.severity {
                Severity::Immediate => summary.immediate += 1,
                Severity::Deferred => summary.deferred += 1,
                Severity::Note => summary.note += 1,
            }
        }

        Self {
            schema_version: JSON_SCHEMA_VERSION,
            tool: "onopen",
            version: env!("CARGO_PKG_VERSION"),
            root,
            findings: unit.findings,
            suppressed: unit.suppressed,
            unreadable: unit.unreadable,
            stale_ignore_lines: unit.stale_ignore_lines,
            summary,
        }
    }

    /// Exit non-zero only for things that run on their own.
    pub fn should_fail(&self) -> bool {
        self.summary.immediate > 0
    }

    /// Whether part of what the scan was asked to read came back unreadable.
    ///
    /// The answer to "what runs when I open this" is then a partial one, and a
    /// partial answer must not be able to pass for a clean bill of health.
    pub fn is_incomplete(&self) -> bool {
        self.summary.unreadable > 0
    }
}

pub fn render_json(report: &Report) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
}

pub struct HumanOptions {
    /// The detailed view: the raw command, its trigger and why it is an
    /// execution path, under every finding.
    pub explain: bool,
    pub quiet: bool,
    pub cleared: Vec<String>,
    pub show_suppressed: bool,
    /// Sub-projects that were scanned, `.` for the root.
    pub projects: Vec<String>,
    /// Absolute scan root. When set, `file:line` is printed as an OSC 8
    /// hyperlink to the file; set it only when stdout is a terminal.
    pub link_root: Option<PathBuf>,
    /// Columns to wrap to.
    pub width: usize,
}

/// Narrowest and widest the view lays itself out for.
const MIN_WIDTH: usize = 40;
const MAX_WIDTH: usize = 100;
/// Where the text of a finding starts: two spaces, marker, number in three
/// columns, two spaces.
const INDENT: usize = 8;
/// Cells in a full bar of the section summary.
const BAR: usize = 12;

/// Width of the terminal from `COLUMNS`, or 80. Never asks the terminal
/// itself: that would need a dependency, and a wrong guess only wraps early.
pub fn terminal_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(80)
}

/// Whether paths may be printed as hyperlinks: stdout is a terminal that is
/// not `TERM=dumb`.
pub fn links_allowed() -> bool {
    std::io::stdout().is_terminal() && std::env::var("TERM").map_or(true, |t| t != "dumb")
}

pub fn render_human(report: &Report, opts: &HumanOptions) -> String {
    let color = use_color();
    let c = |code: &'static str| -> &'static str { if color { code } else { "" } };
    let width = opts.width.clamp(MIN_WIDTH, MAX_WIDTH);

    let mut out = String::new();
    out.push('\n');
    out.push_str(&format!(
        "  {}onopen {}{}  {}{}{}\n\n",
        c(BOLD),
        report.version,
        c(RESET),
        c(DIM),
        visible(&report.root),
        c(RESET)
    ));
    out.push_str(&verdict(report, &c));
    out.push('\n');

    let groups = display_groups(report);

    let mut n = 0;
    for (title, list) in groups.iter().filter(|(_, l)| !l.is_empty()) {
        out.push_str(&format!(
            "  {}{}{}\n",
            c(BOLD),
            title.to_uppercase(),
            c(RESET)
        ));
        for &i in list {
            n += 1;
            out.push_str(&finding_block(n, &report.findings[i], opts, width, &c));
        }
        out.push('\n');
    }

    if !report.unreadable.is_empty() {
        out.push_str(&format!(
            "  {}{}COULD NOT READ{}\n",
            c(BOLD),
            c(UNREAD),
            c(RESET)
        ));
        for entry in &report.unreadable {
            out.push_str(&format!(
                "  {}?{}     {}\n",
                c(UNREAD),
                c(RESET),
                visible(&entry.file)
            ));
            for line in wrap(&visible(&entry.reason), width - INDENT) {
                out.push_str(&format!("{:INDENT$}{}{}{}\n", "", c(DIM), line, c(RESET)));
            }
        }
        out.push('\n');
    }

    if !report.findings.is_empty() {
        out.push_str(&section_summary(report, opts.quiet, &c));
        out.push('\n');
    }

    if !opts.quiet {
        let clean = clean_lines(report, opts, width, &c);
        if !clean.is_empty() {
            out.push_str(&clean);
            out.push('\n');
        }
    }

    let mut notes = String::new();
    if report.summary.unreadable > 0 {
        notes.push_str(&incomplete_note(report, &c));
    }
    if report.summary.suppressed > 0 {
        notes.push_str(&suppressed_note(report, &c));
    }
    notes.push_str(&stale_note(report, &c));
    if !notes.is_empty() {
        out.push_str(&notes);
        out.push('\n');
    }
    if opts.show_suppressed {
        out.push_str(&suppressed_list(report, &c));
    }
    out
}

/// Findings as the terminal lists them, grouped by when they would run, as
/// indices into `report.findings`. Grouped by when it would run, which is what
/// matters to the person about to open the folder. Notes run nothing on their
/// own, so they go last whatever their rule.
fn display_groups(report: &Report) -> Vec<(&'static str, Vec<usize>)> {
    let pick = |keep: &dyn Fn(&Finding) -> bool| -> Vec<usize> {
        report
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| keep(f))
            .map(|(i, _)| i)
            .collect()
    };
    let mut groups: Vec<(&'static str, Vec<usize>)> = MOMENTS
        .iter()
        .map(|(id, title)| {
            (
                *title,
                pick(&|f| f.severity != Severity::Note && explain::moment_of(f.rule) == *id),
            )
        })
        .collect();
    groups.push(("Good to know", pick(&|f| f.severity == Severity::Note)));
    groups
}

/// Index into `report.findings` of every finding, in the order the terminal
/// numbers them: entry `n - 1` is finding number `n` on screen.
pub fn numbered(report: &Report) -> Vec<usize> {
    display_groups(report)
        .into_iter()
        .flat_map(|(_, list)| list)
        .collect()
}

/// The answer first, in one line.
///
/// Only something that runs by itself makes it "don't open"; a scan that
/// could not read everything must not be able to say "safe".
fn verdict(report: &Report, c: &impl Fn(&'static str) -> &'static str) -> String {
    let s = &report.summary;
    if s.immediate > 0 {
        let what = if s.immediate == 1 {
            "thing runs by itself"
        } else {
            "things run by themselves"
        };
        return format!(
            "  {}⚠ DON'T OPEN THIS YET — {} {what}{}
",
            c(DANGER),
            s.immediate,
            c(RESET)
        );
    }
    if s.unreadable > 0 {
        let noun = if s.unreadable == 1 { "file" } else { "files" };
        return format!(
            "  {}? NOT SURE — {} {noun} could not be read{}\n",
            c(UNSURE),
            s.unreadable,
            c(RESET)
        );
    }
    let later = s.deferred + s.note;
    let tail = if s.deferred > 0 {
        let noun = if s.deferred == 1 {
            "thing runs"
        } else {
            "things run"
        };
        format!(
            "{}  · {} {noun} later, only if you act{}",
            c(DIM),
            s.deferred,
            c(RESET)
        )
    } else if later > 0 {
        format!("{}  · {} to know{}", c(DIM), later, c(RESET))
    } else {
        String::new()
    };
    format!(
        "  {}✓ Safe to open — nothing runs by itself{}{}\n",
        c(SAFE),
        c(RESET),
        tail
    )
}

/// The first line of a finding: what the command visibly does when a known
/// pattern says more than "Connects to …", the rule's plain sentence
/// otherwise. The flag says whether the command's own words were used.
fn what_it_does(plain: &str, note: &str, command_does: &[String]) -> (String, bool) {
    let does = command_does.join(" ");
    let telling = command_does.iter().any(|d| !d.starts_with("Connects to "));
    let base = if !plain.is_empty() { plain } else { note };
    let what = if telling {
        does
    } else if does.is_empty() {
        base.to_string()
    } else {
        format!("{base} {does}")
    };
    (what, telling)
}

/// One finding in full, for `onopen why N`: what it does, where, the raw
/// command and trigger, why it is an execution path, the lines around it
/// (already masked) and how to stop it.
pub fn render_why(
    n: usize,
    f: &crate::onopen_file::DocFinding,
    link_root: Option<&Path>,
    width: usize,
) -> String {
    let color = use_color();
    let c = |code: &'static str| -> &'static str { if color { code } else { "" } };
    let width = width.clamp(MIN_WIDTH, MAX_WIDTH);
    let text_w = width - INDENT;
    let pad = " ".repeat(INDENT);
    let severity = Severity::parse(&f.severity).unwrap_or(Severity::Note);

    let mut out = String::from("\n");
    let (what, telling) = what_it_does(&f.plain, &f.note, &f.command_does);
    for (i, line) in wrap(&visible(&what), text_w).iter().enumerate() {
        if i == 0 {
            out.push_str(&format!(
                "  {}{}{n:>3}{}  {}{line}{}\n",
                c(severity.ansi()),
                severity.marker(),
                c(RESET),
                c(BOLD),
                c(RESET)
            ));
        } else {
            out.push_str(&format!("{pad}{}{line}{}\n", c(BOLD), c(RESET)));
        }
    }
    let location = match f.line {
        Some(line) => format!("{}:{line}", visible(&f.file)),
        None => visible(&f.file).into_owned(),
    };
    let location = match link_root {
        Some(root) => hyperlink(&file_url(root, &f.file), &location),
        None => location,
    };
    let tool = if f.tool.is_empty() {
        String::new()
    } else {
        format!("{} · ", visible(&f.tool))
    };
    out.push_str(&format!("{pad}{}{tool}{}{location}\n\n", c(DIM), c(RESET)));

    if telling && !f.plain.is_empty() {
        for line in wrap(&visible(&f.plain), text_w) {
            out.push_str(&format!("{pad}{line}\n"));
        }
    }
    let when = MOMENTS
        .iter()
        .find(|(id, _)| *id == f.moment)
        .map(|(_, title)| *title);
    if let Some(when) = when.filter(|_| severity != Severity::Note) {
        out.push_str(&format!("{pad}{}when:{} {when}\n", c(DIM), c(RESET)));
    }
    out.push_str(&format!(
        "{pad}{}runs on:{} {}\n",
        c(DIM),
        c(RESET),
        visible(&f.trigger)
    ));
    out.push_str(&format!(
        "{pad}{}${} {}\n",
        c(DIM),
        c(RESET),
        visible(&f.command)
    ));
    for line in wrap(&format!("why: {}", visible(&f.note)), text_w) {
        out.push_str(&format!("{pad}{}{line}{}\n", c(DIM), c(RESET)));
    }

    if !f.excerpt.is_empty() {
        out.push('\n');
        let digits = f
            .excerpt
            .iter()
            .map(|l| l.line.to_string().len())
            .max()
            .unwrap_or(1);
        for l in &f.excerpt {
            let here = Some(l.line) == f.line;
            let text = visible(&l.text);
            let (mark, tone) = if here {
                ("›", severity.ansi())
            } else {
                (" ", DIM)
            };
            out.push_str(&format!(
                "{:6}{}{mark} {:>digits$} │{} {text}\n",
                "",
                c(tone),
                l.line,
                c(RESET)
            ));
        }
    }

    out.push('\n');
    let at = match f.line {
        Some(line) => format!("line {line} of {}", visible(&f.file)),
        None => visible(&f.file).into_owned(),
    };
    for line in wrap(
        &format!(
            "To stop it: remove or change {at}. If you trust it, silence it with this line in .onopenignore: {} {}",
            visible(&f.rule),
            crate::suppress::glob_for(&f.file).unwrap_or_else(|| "<path>".into())
        ),
        width - 2,
    ) {
        out.push_str(&format!("  {}{line}{}\n", c(DIM), c(RESET)));
    }
    out
}

/// One finding: what it does in plain words, then where it is. The detailed
/// view adds the raw command, its trigger and why it is an execution path.
fn finding_block(
    n: usize,
    f: &Finding,
    opts: &HumanOptions,
    width: usize,
    c: &impl Fn(&'static str) -> &'static str,
) -> String {
    let text_w = width - INDENT;
    let pad = " ".repeat(INDENT);
    let mut out = String::new();

    // What the command visibly does says more than the rule's sentence, which
    // the heading above already half says. A bare "Connects to …" says too
    // little on its own, so it follows the rule's sentence instead of
    // replacing it. With neither, fall back to why it is an execution path.
    let (what, telling) = what_it_does(f.plain, f.note, &f.command_does);
    for (i, line) in wrap(&what, text_w).iter().enumerate() {
        if i == 0 {
            out.push_str(&format!(
                "  {}{}{n:>3}{}  {line}\n",
                c(f.severity.ansi()),
                f.severity.marker(),
                c(RESET)
            ));
        } else {
            out.push_str(&format!("{pad}{line}\n"));
        }
    }

    // The path stays whole, from the scan root, so it can be copied and opened
    // from where onopen was run; the sub-project is its first part.
    let place = format!("{} · ", explain::tool_of(f.rule, &f.file));
    let location = match f.line {
        Some(line) => format!("{}:{line}", visible(&f.file)),
        None => visible(&f.file).into_owned(),
    };
    let location = match &opts.link_root {
        Some(root) => hyperlink(&file_url(root, &f.file), &location),
        None => location,
    };
    out.push_str(&format!("{pad}{}{place}{}{location}\n", c(DIM), c(RESET)));

    // A command or trigger that hides characters is shown even in the short
    // view: the trick itself is the finding a reader most needs to see.
    let command = visible(&f.command);
    let trigger = visible(&f.trigger);
    let hides = matches!(command, Cow::Owned(_)) || matches!(trigger, Cow::Owned(_));
    if hides && !opts.explain {
        out.push_str(&format!(
            "{pad}{}! hides characters:{} {trigger} {}$ {command}{}\n",
            c(DANGER_TEXT),
            c(RESET),
            c(DIM),
            c(RESET)
        ));
    }

    if opts.explain {
        if telling && !f.plain.is_empty() {
            for line in wrap(f.plain, text_w) {
                out.push_str(&format!("{pad}{line}\n"));
            }
        }
        out.push_str(&format!("{pad}{}runs on:{} {trigger}\n", c(DIM), c(RESET)));
        out.push_str(&format!("{pad}{}${} {command}\n", c(DIM), c(RESET)));
        for line in wrap(&format!("why: {}", f.note), text_w) {
            out.push_str(&format!("{pad}{}{line}{}\n", c(DIM), c(RESET)));
        }
    }
    out
}

/// Where the findings are, one bar per section, the loudest first.
fn section_summary(
    report: &Report,
    quiet: bool,
    c: &impl Fn(&'static str) -> &'static str,
) -> String {
    let mut rows: Vec<(usize, &str, usize, usize)> = explain::SECTIONS
        .iter()
        .enumerate()
        .map(|(i, id)| {
            let in_section = report.findings.iter().filter(|f| f.section == *id);
            let total = in_section.clone().count();
            let immediate = in_section
                .filter(|f| f.severity == Severity::Immediate)
                .count();
            (i, *id, total, immediate)
        })
        .collect();
    rows.sort_by(|a, b| b.3.cmp(&a.3).then(b.2.cmp(&a.2)).then(a.0.cmp(&b.0)));
    let max = rows.iter().map(|r| r.2).max().unwrap_or(0).max(1);

    let mut out = format!("  {}WHERE IT IS{}\n", c(BOLD), c(RESET));
    for (_, id, total, immediate) in rows {
        let label = explain::section_label(id);
        if total == 0 {
            if !quiet {
                // With unreadable files the section may hold what could
                // not be read, so it is not called clean.
                let empty = if report.unreadable.is_empty() {
                    "✓ nothing"
                } else {
                    "nothing found"
                };
                out.push_str(&format!("  {}{label:<13}{empty}{}\n", c(DIM), c(RESET)));
            }
            continue;
        }
        let filled = (total * BAR).div_ceil(max);
        let tone = if immediate > 0 { DANGER_TEXT } else { DEFER };
        let tail = if immediate > 0 {
            let what = if immediate == 1 {
                "runs by itself"
            } else {
                "run by themselves"
            };
            format!("{}  · {immediate} {what}{}", c(DIM), c(RESET))
        } else {
            String::new()
        };
        out.push_str(&format!(
            "  {label:<13}{}{}{}{}{}{} {total:>3}{tail}\n",
            c(tone),
            "█".repeat(filled),
            c(RESET),
            c(DIM),
            "░".repeat(BAR - filled),
            c(RESET)
        ));
    }
    out
}

/// Sub-projects and files that came back with nothing, so "clean" is said
/// rather than left to be inferred from silence.
fn clean_lines(
    report: &Report,
    opts: &HumanOptions,
    width: usize,
    c: &impl Fn(&'static str) -> &'static str,
) -> String {
    let mut out = String::new();
    if opts.projects.len() > 1 {
        for project in &opts.projects {
            let touched = report.findings.iter().any(|f| &f.project == project)
                || report.unreadable.iter().any(|u| {
                    project == "."
                        || u.file
                            .strip_prefix(project.as_str())
                            .is_some_and(|r| r.starts_with('/'))
                });
            if !touched {
                let name = if project == "." { "the root" } else { project };
                out.push_str(&format!(
                    "  {}✓ {} is clean{}\n",
                    c(SAFE),
                    visible(name),
                    c(RESET)
                ));
            }
        }
    }
    let n = opts.cleared.len();
    if n > 0 {
        let (noun, pronoun) = if n == 1 {
            ("file", "it")
        } else {
            ("files", "them")
        };
        let other = if report.findings.is_empty() && report.unreadable.is_empty() {
            ""
        } else {
            "other "
        };
        out.push_str(&format!(
            "  {}✓ {n} {other}{noun} checked: nothing runs from {pronoun}{}\n",
            c(DIM),
            c(RESET)
        ));
        if opts.explain {
            let list: Vec<String> = opts
                .cleared
                .iter()
                .map(|p| visible(p).into_owned())
                .collect();
            for line in wrap(&list.join(", "), width - 4) {
                out.push_str(&format!("    {}{line}{}\n", c(DIM), c(RESET)));
            }
        }
    }
    out
}

/// Break `text` into lines of at most `width` characters at spaces. A word
/// longer than the line gets a line of its own rather than being cut.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        let fits = line.chars().count() + 1 + word.chars().count() <= width;
        if !line.is_empty() && !fits {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// `text` as an OSC 8 hyperlink to `url`. `url` must already be percent-
/// encoded: nothing from the repository may reach the escape sequence raw.
fn hyperlink(url: &str, text: &str) -> String {
    format!("\x1b]8;;{url}\x1b\\{text}\x1b]8;;\x1b\\")
}

/// A `file://` URL for `rel` under `root`, with every byte outside a small
/// safe set percent-encoded, so a hostile file name cannot end the escape
/// sequence the URL is carried in.
fn file_url(root: &Path, rel: &str) -> String {
    let full = root.join(rel);
    let mut path = full.to_string_lossy().replace('\\', "/");
    if let Some(rest) = path.strip_prefix("//?/") {
        path = rest.to_string();
    }
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    let mut url = String::from("file://");
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~:".contains(&b) {
            url.push(b as char);
        } else {
            url.push_str(&format!("%{b:02X}"));
        }
    }
    url
}

/// One line naming what the scan could not read.
///
/// Printed for the same reason the suppression note is printed: the summary
/// above it counts execution paths, and a reader who sees a low number needs to
/// know in the same breath how much of the repository never got read.
fn incomplete_note(report: &Report, c: &impl Fn(&'static str) -> &'static str) -> String {
    let n = report.summary.unreadable;
    let (noun, pronoun) = if n == 1 {
        ("file", "it")
    } else {
        ("files", "them")
    };
    format!(
        "  {}{n} {noun} could not be read — onopen cannot tell you what is in {pronoun}{}\n",
        c(BOLD),
        c(RESET)
    )
}

/// Names the ignore-file lines that silenced nothing.
///
/// A dead ignore line reads as protection to whoever finds it in the file, and
/// is none: the rule id was renamed, or the path moved. Saying so is the same
/// promise the rest of this file keeps — an ignore file may hide a finding, but
/// never quietly stop doing its job.
fn stale_note(report: &Report, c: &impl Fn(&'static str) -> &'static str) -> String {
    if report.stale_ignore_lines.is_empty() {
        return String::new();
    }
    let lines: Vec<String> = report
        .stale_ignore_lines
        .iter()
        .map(|n| n.to_string())
        .collect();
    let (noun, verb) = if lines.len() == 1 {
        ("line", "silenced")
    } else {
        ("lines", "silenced")
    };
    format!(
        "  {}ignore file {noun} {} {verb} nothing — the rule id or the path may have moved{}\n",
        c(DIM),
        lines.join(", "),
        c(RESET)
    )
}

/// One line naming how much an ignore file silenced. Printed whenever
/// anything was silenced, including on an otherwise clean report.
fn suppressed_note(report: &Report, c: &impl Fn(&'static str) -> &'static str) -> String {
    let n = report.summary.suppressed;
    let noun = if n == 1 { "finding" } else { "findings" };
    format!(
        "  {}{n} {noun} silenced by an ignore file — run with --show-suppressed to read them{}\n",
        c(DIM),
        c(RESET)
    )
}

fn suppressed_list(report: &Report, c: &impl Fn(&'static str) -> &'static str) -> String {
    if report.suppressed.is_empty() {
        return String::new();
    }
    let mut out = format!("  {}silenced:{}\n", c(DIM), c(RESET));
    for f in &report.suppressed {
        out.push_str(&format!(
            "  {}- {}  {}  {}{}\n",
            c(DIM),
            visible(&f.file),
            visible(&f.trigger),
            visible(&f.command),
            c(RESET)
        ));
    }
    out.push('\n');
    out
}

/// Colour when we are talking to a terminal and NO_COLOR is unset.
pub fn use_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stdout().is_terminal()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_breaks_at_spaces_and_never_inside_a_word() {
        assert_eq!(wrap("one two three", 7), vec!["one two", "three"]);
        assert_eq!(wrap("a verylongword b", 5), vec!["a", "verylongword", "b"]);
        assert_eq!(wrap("", 10), vec![""]);
    }

    #[test]
    fn a_file_url_cannot_end_the_escape_sequence_it_travels_in() {
        let url = file_url(Path::new("/repo"), "a b/\u{1b}]8;;x\u{7}\u{202e}.json");
        assert!(url.starts_with("file:///repo/a%20b/"), "{url}");
        assert!(url.chars().all(|c| c.is_ascii_graphic()), "{url}");
        assert!(!url.contains(';') && !url.contains(']'), "{url}");
    }
}
