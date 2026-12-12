//! The pieces of the interactive front end that do not touch a terminal: the
//! one-line "what now?" menu, what each key means, the rule list and the
//! text `onopen web` prints. `main.rs` does the reading and writing.

use crate::explain;
use std::io::IsTerminal;

/// Where the web viewer lives. `onopen web` prints it; nothing opens it.
pub const VIEWER_URL: &str = "https://veltron.cc/onopen-viewer";

/// What the menu is offered after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// A scan of a folder that is here: saving and silencing make sense.
    Scan,
    /// A `.onopen` opened with `onopen show`: the folder may be anywhere.
    Show,
}

/// One answer to the menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// Finding number `n`, as the report numbers them (from 1).
    See(usize),
    All,
    Save,
    Silence,
    Key,
    Web,
    Quit,
    /// Anything else, including a number past the last finding.
    Unknown,
}

/// Whether the menu may appear: stdin and stdout are a terminal, this is not
/// CI, and the person did not turn it off. Automation never sees it.
pub fn allowed(no_menu: bool) -> bool {
    !no_menu
        && std::env::var_os("CI").is_none()
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
}

/// Read one answer. Case and surrounding space do not matter; an empty line
/// or end of input quits.
pub fn parse_choice(input: &str, count: usize, mode: Mode) -> Choice {
    let answer = input.trim().to_ascii_lowercase();
    if let Ok(n) = answer.parse::<usize>() {
        return if (1..=count).contains(&n) {
            Choice::See(n)
        } else {
            Choice::Unknown
        };
    }
    match (answer.as_str(), mode) {
        ("" | "q" | "quit" | "exit", _) => Choice::Quit,
        ("a" | "all", _) if count > 0 => Choice::All,
        ("w" | "web", _) => Choice::Web,
        ("s" | "save", Mode::Scan) => Choice::Save,
        ("i" | "silence", Mode::Scan) if count > 0 => Choice::Silence,
        ("k" | "key", Mode::Show) => Choice::Key,
        _ => Choice::Unknown,
    }
}

/// The menu: one line of keys and one grey line saying what happens.
pub fn menu_lines(count: usize, mode: Mode) -> (String, String) {
    let mut keys = Vec::new();
    match count {
        0 => {}
        1 => keys.push("[1] see it".to_string()),
        n => keys.push(format!("[1-{n}] see one")),
    }
    if count > 0 {
        keys.push("[a] see all".into());
    }
    match mode {
        Mode::Scan => {
            keys.push("[s] save".into());
            if count > 0 {
                keys.push("[i] silence".into());
            }
        }
        Mode::Show => keys.push("[k] key".into()),
    }
    keys.push("[w] web".into());
    keys.push("[q] quit".into());

    let hint = match mode {
        Mode::Scan if count > 0 => {
            "a number shows the finding in full · s saves an encrypted .onopen · \
             i adds a line to .onopenignore · both ask first"
        }
        Mode::Scan => "s saves an encrypted .onopen of this report (asks first) · Enter quits",
        Mode::Show => {
            "a number shows the finding in full · k prints the key the web viewer asks for"
        }
    };
    (keys.join("  "), hint.to_string())
}

/// `onopen rules`: every rule with what it means for you and when it runs,
/// grouped by section.
pub fn render_rules() -> String {
    let mut out = String::from("\n");
    let mut sections: Vec<&str> = explain::SECTIONS.to_vec();
    if explain::RULES
        .iter()
        .any(|r| !sections.contains(&explain::section_of(r)))
    {
        sections.push("other");
    }
    for section in sections {
        let rules: Vec<&str> = explain::RULES
            .iter()
            .copied()
            .filter(|r| explain::section_of(r) == section)
            .collect();
        if rules.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "  {}\n",
            explain::section_label(section).to_uppercase()
        ));
        for rule in rules {
            let when = explain::MOMENTS
                .iter()
                .find(|(id, _)| *id == explain::moment_of(rule))
                .map(|(_, title)| *title)
                .unwrap_or("");
            out.push_str(&format!("    {rule}\n"));
            out.push_str(&format!("        {}\n", explain::plain_of(rule)));
            if !when.is_empty() {
                out.push_str(&format!("        {when}\n"));
            }
        }
        out.push('\n');
    }
    out.push_str(&format!(
        "  {} rules. Silence one in .onopenignore with `<rule> <path>`.\n",
        explain::RULES.len()
    ));
    out
}

/// `onopen web`: the link, where the file goes and which file. `report` is
/// the `.onopen` to suggest, when there is one. With `links`, the URL is an
/// OSC 8 hyperlink so Ctrl + click opens it.
pub fn render_web(report: Option<&str>, links: bool) -> String {
    let url = if links {
        format!("\x1b]8;;{VIEWER_URL}\x1b\\{VIEWER_URL}\x1b]8;;\x1b\\")
    } else {
        VIEWER_URL.to_string()
    };
    let which = match report {
        Some(file) => format!(
            "  2. Drag {file} onto the page, or press \"Choose file\".\n  3. Paste the key from `onopen key {file}`.\n"
        ),
        None => "  2. Drag the .onopen file `onopen save` wrote onto the page, or press \"Choose file\".\n     (No .onopen here yet: run `onopen save` first.)\n  3. Paste the key from `onopen key <file>`.\n".to_string(),
    };
    format!(
        "\n  1. Open {url}  (Ctrl + click)\n{which}\n  The file never leaves your browser: it is opened there, and nothing is sent.\n  onopen does not open the browser itself.\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_past_the_last_finding_are_not_a_choice() {
        assert_eq!(parse_choice("3", 3, Mode::Scan), Choice::See(3));
        assert_eq!(parse_choice(" 1 \n", 3, Mode::Scan), Choice::See(1));
        assert_eq!(parse_choice("4", 3, Mode::Scan), Choice::Unknown);
        assert_eq!(parse_choice("0", 3, Mode::Scan), Choice::Unknown);
    }

    #[test]
    fn writing_keys_only_where_they_make_sense() {
        assert_eq!(parse_choice("S", 2, Mode::Scan), Choice::Save);
        assert_eq!(parse_choice("s", 2, Mode::Show), Choice::Unknown);
        assert_eq!(parse_choice("i", 2, Mode::Scan), Choice::Silence);
        assert_eq!(parse_choice("i", 0, Mode::Scan), Choice::Unknown);
        assert_eq!(parse_choice("i", 2, Mode::Show), Choice::Unknown);
        assert_eq!(parse_choice("k", 2, Mode::Show), Choice::Key);
        assert_eq!(parse_choice("k", 2, Mode::Scan), Choice::Unknown);
        assert_eq!(parse_choice("", 2, Mode::Scan), Choice::Quit);
        assert_eq!(parse_choice("q", 2, Mode::Show), Choice::Quit);
    }

    #[test]
    fn the_menu_offers_only_what_it_accepts() {
        let (keys, _) = menu_lines(0, Mode::Scan);
        assert!(!keys.contains("[a]") && !keys.contains("[i]"), "{keys}");
        let (keys, _) = menu_lines(5, Mode::Scan);
        assert!(keys.starts_with("[1-5] see one"), "{keys}");
        let (keys, _) = menu_lines(5, Mode::Show);
        assert!(keys.contains("[k] key") && !keys.contains("[s]"), "{keys}");
    }

    #[test]
    fn every_rule_is_listed_once() {
        let text = render_rules();
        for rule in explain::RULES {
            assert_eq!(text.matches(&format!("    {rule}\n")).count(), 1, "{rule}");
        }
    }

    #[test]
    fn the_web_text_carries_the_link_and_no_escape_without_links() {
        let plain = render_web(Some("x-2026-12-07.onopen"), false);
        assert!(plain.contains(VIEWER_URL));
        assert!(plain.contains("onopen key x-2026-12-07.onopen"));
        assert!(!plain.contains('\x1b'));
        assert!(render_web(None, true).contains("\x1b]8;;"));
    }
}
