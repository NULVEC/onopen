//! The loading bar shown while a scan runs.
//!
//! It goes to stderr, and only when stderr is a terminal: a report piped to a
//! file, a CI log or `--json`/`--sarif` output never sees it. It is drawn by
//! hand on one line that is rewritten in place and wiped when the scan ends,
//! so the report that follows starts on a clean line.
//!
//! Two phases, because the amount of work is not known until the search for
//! projects is over:
//!
//! ```text
//! ⠋ Looking for projects…  214 folders checked
//! [██████████░░░░░░░░░░]  52%   26/50 checks · packages/api
//! ```

use crate::visible::visible;
use std::io::{IsTerminal, Write};
use std::time::{Duration, Instant};

/// What the scan is doing right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress<'a> {
    /// Still walking the tree for sub-projects; `folders` seen so far.
    Searching { folders: usize },
    /// Running scanners. `done` of `total` scanner runs (projects × scanners)
    /// have finished; `project` is the one being read, relative to the root.
    Checking {
        done: usize,
        total: usize,
        project: &'a str,
    },
}

/// Spinner frames for the search phase.
const SPIN: &[char] = &['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
const SPIN_PLAIN: &[char] = &['|', '/', '-', '\\'];
/// Cells in the bar.
const CELLS: usize = 20;
/// No more redraws than this: a fast scan should not spend its time drawing.
const FRAME: Duration = Duration::from_millis(60);

/// Draws [`Progress`] on stderr. Does nothing at all when disabled.
pub struct Bar {
    enabled: bool,
    plain: bool,
    width: usize,
    started: Instant,
    last: Option<Instant>,
    drawn: bool,
}

impl Bar {
    /// A bar that draws only if stderr is a terminal and `wanted` is true
    /// (false for `--json`, `--sarif` and `--no-progress`). `NO_COLOR` or
    /// `TERM=dumb` make it plain ASCII with no escape sequences.
    pub fn for_stderr(wanted: bool, width: usize) -> Self {
        let dumb = std::env::var("TERM").is_ok_and(|t| t == "dumb");
        let plain = dumb || std::env::var_os("NO_COLOR").is_some();
        Self::new(wanted && std::io::stderr().is_terminal(), plain, width)
    }

    pub fn new(enabled: bool, plain: bool, width: usize) -> Self {
        Self {
            enabled,
            plain,
            width: width.clamp(40, 200),
            started: Instant::now(),
            last: None,
            drawn: false,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Show `event`, unless the last frame was drawn a moment ago. The last
    /// step of the check phase is always drawn.
    pub fn update(&mut self, event: Progress<'_>) {
        if !self.enabled {
            return;
        }
        let now = Instant::now();
        let finished = matches!(event, Progress::Checking { done, total, .. } if done >= total);
        if !finished && self.last.is_some_and(|last| now - last < FRAME) {
            return;
        }
        self.last = Some(now);
        let frame = (now - self.started).as_millis() as usize / 80;
        let line = render(event, frame, self.width, self.plain);
        self.write(&line);
    }

    /// Wipe the bar so the report starts on a clean line.
    pub fn finish(&mut self) {
        if self.enabled && self.drawn {
            let blank = if self.plain {
                format!("\r{}\r", " ".repeat(self.width - 1))
            } else {
                "\r\x1b[2K".to_string()
            };
            let mut err = std::io::stderr().lock();
            let _ = err.write_all(blank.as_bytes());
            let _ = err.flush();
            self.drawn = false;
        }
    }

    fn write(&mut self, line: &str) {
        let mut err = std::io::stderr().lock();
        let out = if self.plain {
            // No erase-line on a dumb terminal: pad over what was there.
            let pad = (self.width - 1).saturating_sub(line.chars().count());
            format!("\r{line}{}", " ".repeat(pad))
        } else {
            format!("\r\x1b[2K{line}")
        };
        let _ = err.write_all(out.as_bytes());
        let _ = err.flush();
        self.drawn = true;
    }
}

impl Drop for Bar {
    fn drop(&mut self) {
        self.finish();
    }
}

/// One frame of the bar, never wider than `width - 1` characters so the
/// terminal never wraps it (a wrapped line cannot be rewritten in place).
pub fn render(event: Progress<'_>, frame: usize, width: usize, plain: bool) -> String {
    let max = width.saturating_sub(1);
    let line = match event {
        Progress::Searching { folders } => {
            let spin = if plain { SPIN_PLAIN } else { SPIN };
            let dots = if plain { "..." } else { "…" };
            let noun = if folders == 1 { "folder" } else { "folders" };
            format!(
                "{} Looking for projects{dots}  {folders} {noun} checked",
                spin[frame % spin.len()]
            )
        }
        Progress::Checking {
            done,
            total,
            project,
        } => {
            let total = total.max(1);
            let done = done.min(total);
            let filled = done * CELLS / total;
            let (full, empty) = if plain { ('#', '-') } else { ('█', '░') };
            let head = format!(
                "[{}{}] {:>3}%   {done}/{total} checks",
                full.to_string().repeat(filled),
                empty.to_string().repeat(CELLS - filled),
                done * 100 / total,
            );
            // The project path comes from the repository: escape anything a
            // terminal would act on, and cut it from the left if it is long.
            let project = visible(project);
            let room = max.saturating_sub(head.chars().count() + 3);
            if room < 4 || project.is_empty() {
                head
            } else {
                let sep = if plain { "-" } else { "·" };
                format!("{head} {sep} {}", shorten_left(&project, room, plain))
            }
        }
    };
    line.chars().take(max).collect()
}

/// `s` cut to `room` characters, keeping its end, which is where the name of
/// the project is.
fn shorten_left(s: &str, room: usize, plain: bool) -> String {
    let n = s.chars().count();
    if n <= room {
        return s.to_string();
    }
    let dots = if plain { "..." } else { "…" };
    let keep = room.saturating_sub(dots.chars().count());
    let tail: String = s.chars().skip(n - keep).collect();
    format!("{dots}{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_phase_counts_folders() {
        let line = render(Progress::Searching { folders: 214 }, 0, 80, false);
        assert_eq!(line, "⠋ Looking for projects…  214 folders checked");
        let plain = render(Progress::Searching { folders: 1 }, 1, 80, true);
        assert_eq!(plain, "/ Looking for projects...  1 folder checked");
    }

    #[test]
    fn check_phase_draws_a_bar_and_the_project() {
        let event = Progress::Checking {
            done: 26,
            total: 50,
            project: "packages/api",
        };
        let line = render(event, 0, 80, false);
        assert_eq!(
            line,
            "[██████████░░░░░░░░░░]  52%   26/50 checks · packages/api"
        );
        let plain = render(event, 0, 80, true);
        assert!(plain.starts_with("[##########----------]  52%"), "{plain}");
        assert!(plain.is_ascii());
    }

    #[test]
    fn never_wider_than_the_terminal_and_never_hostile() {
        let long = format!("a/{}/\u{1b}]0;pwned\u{7}", "x".repeat(300));
        for width in [40, 60, 80, 120] {
            let line = render(
                Progress::Checking {
                    done: 3,
                    total: 7,
                    project: &long,
                },
                0,
                width,
                false,
            );
            assert!(line.chars().count() < width, "{width}: {line}");
            assert!(!line.chars().any(|c| c.is_control()), "{line:?}");
        }
    }

    #[test]
    fn a_disabled_bar_writes_nothing() {
        let mut bar = Bar::new(false, false, 80);
        bar.update(Progress::Searching { folders: 1 });
        bar.finish();
        assert!(!bar.drawn);
    }
}
