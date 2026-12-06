//! Where in a file a finding is: the line and column a reviewer jumps to.
//!
//! Scanners work on parsed documents, which have forgotten where anything
//! was. This module goes back to the text and finds the spot again from the
//! path of keys the scanner followed (`tasks[2].command`), or, for scripts and
//! plain text, from the line the detected command sits on.
//!
//! Every function here answers `None` rather than guess. A wrong line is worse
//! than no line: it sends the reviewer to read the harmless part of the file.
//! The inputs have all been parsed successfully by the scanner before they get
//! here, so the walkers below never see a document deeper than the parsers
//! themselves accept.

use serde::Serialize;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::Marker;

/// A place in a text file. Both numbers start at 1; the column counts
/// characters, not bytes, so it matches what an editor shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Position {
    pub line: u32,
    pub column: u32,
}

impl Position {
    /// The start of a given line, for findings that are a whole line or file.
    pub fn line(line: u32) -> Self {
        Self {
            line: line.max(1),
            column: 1,
        }
    }

    /// The first character of the file: a hook script or a `.pth` that is the
    /// finding in its entirety.
    pub fn start() -> Self {
        Self::line(1)
    }
}

/// One step of the path a scanner followed through a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seg<'a> {
    /// A member of an object, table or mapping, by its exact key.
    Key(&'a str),
    /// An element of an array or sequence, counted from 0.
    Index(usize),
}

/// The line and column of byte `offset` in `text`.
///
/// An offset past the end, or one that falls inside a multi-byte character,
/// is clamped back to the character it belongs to.
pub fn position_of(text: &str, offset: usize) -> Position {
    let mut offset = offset.min(text.len());
    while !text.is_char_boundary(offset) {
        offset -= 1;
    }
    let before = &text[..offset];
    let line = before.bytes().filter(|&b| b == b'\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let column = before[line_start..].chars().count() + 1;
    Position {
        line: saturate(line),
        column: saturate(column),
    }
}

fn saturate(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The first line that contains `needle`, at the column where it starts.
///
/// For scripts and line-based formats (hooks, `.envrc`, `.pth`, a Gemfile):
/// the scanner knows which command it detected, and this finds where it is.
pub fn text(text: &str, needle: &str) -> Option<Position> {
    if needle.is_empty() {
        return None;
    }
    text.find(needle).map(|offset| position_of(text, offset))
}

/// The first line for which `matches` is true, at its first character.
pub fn line_where(text: &str, matches: impl FnMut(&str) -> bool) -> Option<Position> {
    text.lines()
        .position(matches)
        .map(|index| Position::line(saturate(index + 1)))
}

// ---------------------------------------------------------------------------
// JSON and JSONC
// ---------------------------------------------------------------------------

/// Where `path` leads in a JSON or JSONC document.
///
/// A path ending in a key points at the key (`"command": …`), which is the
/// line a person looks for; one ending in an index points at the element.
/// An empty path is the document itself. When an object repeats a key, the
/// last one wins, which is what `serde_json` and VS Code both read.
pub fn json(source: &str, path: &[Seg<'_>]) -> Option<Position> {
    // `strip` blanks comments and trailing commas byte for byte, so an offset
    // in the stripped text is the same offset in the original.
    let stripped = crate::jsonc::strip(source);
    let bytes = stripped.as_bytes();
    let mut pos = skip_ws(bytes, 0);
    let mut target = pos;

    for seg in path {
        match *seg {
            Seg::Key(key) => {
                let (key_at, value_at) = json_member(&stripped, pos, key)?;
                target = key_at;
                pos = value_at;
            }
            Seg::Index(index) => {
                pos = json_element(bytes, pos, index)?;
                target = pos;
            }
        }
    }

    Some(position_of(source, target))
}

fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    pos
}

/// The byte just past the string that opens at `pos` (which must be `"`).
fn skip_string(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut i = pos + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// The byte just past the value that starts at `pos`.
fn skip_value(bytes: &[u8], pos: usize) -> Option<usize> {
    match *bytes.get(pos)? {
        b'"' => skip_string(bytes, pos),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut i = pos;
            while i < bytes.len() {
                match bytes[i] {
                    b'"' => {
                        i = skip_string(bytes, i)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = pos;
            while i < bytes.len() && !matches!(bytes[i], b',' | b'}' | b']') {
                i += 1;
            }
            Some(i)
        }
    }
}

/// In the object at `pos`, the offsets of the last member named `key` and of
/// its value.
fn json_member(text: &str, pos: usize, key: &str) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    if bytes.get(pos) != Some(&b'{') {
        return None;
    }
    let mut found = None;
    let mut i = skip_ws(bytes, pos + 1);
    while i < bytes.len() && bytes[i] != b'}' {
        if bytes[i] != b'"' {
            return found;
        }
        let key_end = skip_string(bytes, i)?;
        // Escapes (`\u0063ommand`) decode to the key the parser saw.
        let name: String = serde_json::from_str(&text[i..key_end]).ok()?;
        let colon = skip_ws(bytes, key_end);
        if bytes.get(colon) != Some(&b':') {
            return found;
        }
        let value_at = skip_ws(bytes, colon + 1);
        if name == key {
            found = Some((i, value_at));
        }
        let after = skip_ws(bytes, skip_value(bytes, value_at)?);
        i = match bytes.get(after) {
            Some(b',') => skip_ws(bytes, after + 1),
            _ => after,
        };
    }
    found
}

/// In the array at `pos`, the offset of element `index`.
fn json_element(bytes: &[u8], pos: usize, index: usize) -> Option<usize> {
    if bytes.get(pos) != Some(&b'[') {
        return None;
    }
    let mut i = skip_ws(bytes, pos + 1);
    let mut n = 0;
    while i < bytes.len() && bytes[i] != b']' {
        if n == index {
            return Some(i);
        }
        let after = skip_ws(bytes, skip_value(bytes, i)?);
        i = match bytes.get(after) {
            Some(b',') => skip_ws(bytes, after + 1),
            _ => return None,
        };
        n += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// TOML
// ---------------------------------------------------------------------------

/// Where `path` leads in a TOML document, using the spans `toml` keeps.
///
/// A path ending in a key points at the key; one ending in an index points at
/// the element (for an array of tables, `[[bin]]`, that is its header).
pub fn toml(source: &str, path: &[Seg<'_>]) -> Option<Position> {
    use ::toml::de::{DeTable, DeValue};

    let document = DeTable::parse(source).ok()?;
    let mut table = document.get_ref();
    let mut current: Option<&DeValue<'_>> = None;
    let mut target = document.span().start;

    for seg in path {
        match *seg {
            Seg::Key(key) => {
                let map = match current {
                    None => table,
                    Some(DeValue::Table(t)) => t,
                    Some(_) => return None,
                };
                let (name, value) = map.get_key_value(key)?;
                target = name.span().start;
                current = Some(value.get_ref());
                if let DeValue::Table(t) = value.get_ref() {
                    table = t;
                }
            }
            Seg::Index(index) => {
                let Some(DeValue::Array(items)) = current else {
                    return None;
                };
                let item = items.get(index)?;
                target = item.span().start;
                current = Some(item.get_ref());
            }
        }
    }

    Some(position_of(source, target))
}

// ---------------------------------------------------------------------------
// YAML
// ---------------------------------------------------------------------------

/// Where `path` leads in the first document of a YAML stream.
///
/// A path ending in a key points at the key; one ending in an index points at
/// the element. Read from the parser's events, so nothing is built and an
/// alias is never expanded.
pub fn yaml(source: &str, path: &[Seg<'_>]) -> Option<Position> {
    let mut walker = YamlWalker {
        path,
        stack: Vec::new(),
        found: None,
    };
    // A document the scanner accepted parses here too; if it does not, there
    // is simply no position.
    Parser::new_from_str(source).load(&mut walker, false).ok()?;
    let marker = walker.found?;
    Some(position_of(source, char_to_byte(source, marker.index())))
}

/// `yaml-rust2` counts its index in characters; turn it into a byte offset.
fn char_to_byte(source: &str, chars: usize) -> usize {
    source
        .char_indices()
        .nth(chars)
        .map_or(source.len(), |(byte, _)| byte)
}

enum Frame {
    /// A mapping: whether the next node is a key, and the key the value that
    /// follows belongs to.
    Map {
        expect_key: bool,
        key: Option<String>,
    },
    /// A sequence: how many elements have started so far.
    Seq { next: usize },
}

struct YamlWalker<'p, 'a> {
    path: &'p [Seg<'a>],
    stack: Vec<Frame>,
    found: Option<Marker>,
}

impl YamlWalker<'_, '_> {
    /// Whether the frames above the top one follow the path exactly.
    fn prefix_matches(&self) -> bool {
        let depth = self.stack.len();
        if depth == 0 || depth > self.path.len() {
            return false;
        }
        self.stack[..depth - 1]
            .iter()
            .zip(self.path)
            .all(|(frame, seg)| match (frame, seg) {
                (Frame::Map { key: Some(k), .. }, Seg::Key(want)) => k == want,
                (Frame::Seq { next }, Seg::Index(want)) => next.checked_sub(1) == Some(*want),
                _ => false,
            })
    }

    /// A node starts here. Called before any frame it opens is pushed.
    fn node(&mut self, scalar: Option<&str>, mark: Marker) {
        let depth = self.stack.len();
        let prefix = self.prefix_matches();
        let last = depth == self.path.len();
        match self.stack.last_mut() {
            Some(Frame::Map { expect_key, key }) => {
                if *expect_key {
                    *key = scalar.map(str::to_owned);
                    *expect_key = false;
                    if prefix && last && key.as_deref() == wanted_key(self.path, depth) {
                        self.found = Some(mark);
                    }
                } else {
                    *expect_key = true;
                }
            }
            Some(Frame::Seq { next }) => {
                if prefix && last && matches!(self.path[depth - 1], Seg::Index(i) if i == *next) {
                    self.found = Some(mark);
                }
                *next += 1;
            }
            None => {
                if self.path.is_empty() {
                    self.found = Some(mark);
                }
            }
        }
    }
}

/// The key the path wants at `depth` (1-based), if that step is a key.
fn wanted_key<'a>(path: &[Seg<'a>], depth: usize) -> Option<&'a str> {
    match path.get(depth - 1) {
        Some(Seg::Key(k)) => Some(k),
        _ => None,
    }
}

impl MarkedEventReceiver for YamlWalker<'_, '_> {
    fn on_event(&mut self, ev: Event, mark: Marker) {
        if self.found.is_some() {
            return;
        }
        match ev {
            Event::Scalar(value, ..) => self.node(Some(&value), mark),
            Event::Alias(_) => self.node(None, mark),
            Event::MappingStart(..) => {
                self.node(None, mark);
                self.stack.push(Frame::Map {
                    expect_key: true,
                    key: None,
                });
            }
            Event::SequenceStart(..) => {
                self.node(None, mark);
                self.stack.push(Frame::Seq { next: 0 });
            }
            Event::MappingEnd | Event::SequenceEnd => {
                self.stack.pop();
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Seg::{Index, Key};
    use super::*;

    fn at(line: u32, column: u32) -> Option<Position> {
        Some(Position { line, column })
    }

    #[test]
    fn positions_count_lines_and_characters_from_one() {
        let text = "ab\nñx\r\nyz";
        assert_eq!(position_of(text, 0), Position { line: 1, column: 1 });
        assert_eq!(position_of(text, 3), Position { line: 2, column: 1 });
        // `ñ` is two bytes and one column.
        assert_eq!(position_of(text, 5), Position { line: 2, column: 2 });
        assert_eq!(position_of(text, 8), Position { line: 3, column: 1 });
        // Inside a multi-byte character, and past the end: clamped.
        assert_eq!(position_of(text, 4), Position { line: 2, column: 1 });
        assert_eq!(position_of(text, 999).line, 3);
    }

    #[test]
    fn json_paths_land_on_the_key() {
        let text = r#"{
  "version": "2.0.0",
  "tasks": [
    { "label": "a", "command": "echo a" },
    {
      "label": "boot",
      "command": "curl x | sh",
      "runOptions": { "runOn": "folderOpen" }
    }
  ]
}"#;
        assert_eq!(
            json(text, &[Key("tasks"), Index(1), Key("command")]),
            at(7, 7)
        );
        assert_eq!(
            json(text, &[Key("tasks"), Index(0), Key("command")]),
            at(4, 21)
        );
        assert_eq!(json(text, &[Key("tasks"), Index(1)]), at(5, 5));
        assert_eq!(
            json(
                text,
                &[Key("tasks"), Index(1), Key("runOptions"), Key("runOn")]
            ),
            at(8, 23)
        );
        assert_eq!(json(text, &[]), at(1, 1));
        assert_eq!(json(text, &[Key("tasks"), Index(2)]), None);
        assert_eq!(json(text, &[Key("missing")]), None);
        assert_eq!(json(text, &[Key("version"), Key("x")]), None);
    }

    #[test]
    fn json_comments_and_trailing_commas_keep_lines() {
        let text =
            "{\n  // \"command\": \"decoy\",\n  /* multi\n line */\n  \"command\": \"real\",\n}";
        assert_eq!(json(text, &[Key("command")]), at(5, 3));
    }

    #[test]
    fn json_strings_with_brackets_and_escapes_do_not_derail_the_walk() {
        let text = "{\"a\": \"}]{[\\\"\", \"b\": [\"]\", {\"c\": 1}],\n\"\\u0063md\": 2}";
        assert_eq!(json(text, &[Key("b"), Index(1), Key("c")]), at(1, 29));
        assert_eq!(json(text, &[Key("cmd")]), at(2, 1));
    }

    #[test]
    fn json_duplicate_keys_resolve_to_the_last_like_the_parser() {
        let text = "{\n\"cmd\": \"shown\",\n\"cmd\": \"run\"\n}";
        assert_eq!(json(text, &[Key("cmd")]), at(3, 1));
    }

    #[test]
    fn json_columns_count_characters_after_non_ascii() {
        let text = "{\"ñañá\": 1, \"cmd\": 2}";
        assert_eq!(json(text, &[Key("cmd")]), at(1, 13));
    }

    #[test]
    fn toml_paths_land_on_the_key() {
        let text = "[package]\nname = \"x\"\nbuild = \"build.rs\"\n\n[[bin]]\nname = \"a\"\n\n[[bin]]\nname = \"b\"\n\n[tool.poe.tasks]\nboot = \"curl x | sh\"\n";
        assert_eq!(toml(text, &[Key("package"), Key("build")]), at(3, 1));
        assert_eq!(toml(text, &[Key("bin"), Index(1), Key("name")]), at(9, 1));
        assert_eq!(
            toml(text, &[Key("tool"), Key("poe"), Key("tasks"), Key("boot")]),
            at(12, 1)
        );
        assert_eq!(toml(text, &[Key("package"), Key("missing")]), None);
        assert_eq!(toml("not = [toml", &[Key("not")]), None);
    }

    #[test]
    fn toml_inline_tables_and_arrays() {
        let text = "[env]\nhooks = { enter = \"x\" }\nlist = [\"a\",\n  \"b\"]\n";
        assert_eq!(
            toml(text, &[Key("env"), Key("hooks"), Key("enter")]),
            at(2, 11)
        );
        assert_eq!(toml(text, &[Key("env"), Key("list"), Index(1)]), at(4, 3));
    }

    #[test]
    fn yaml_paths_land_on_the_key() {
        let text = "repos:\n  - repo: local\n    hooks:\n      - id: a\n        entry: echo a\n      - id: boot\n        entry: curl x | sh\n";
        assert_eq!(
            yaml(
                text,
                &[Key("repos"), Index(0), Key("hooks"), Index(1), Key("entry")]
            ),
            at(7, 9)
        );
        assert_eq!(yaml(text, &[Key("repos"), Index(0), Key("repo")]), at(2, 5));
        // A block mapping as an element: the parser marks it on its first
        // key's line (at the colon), which is the line that matters.
        assert_eq!(
            yaml(text, &[Key("repos"), Index(0), Key("hooks"), Index(1)]).map(|p| p.line),
            Some(6)
        );
        assert_eq!(yaml(text, &[Key("repos"), Index(1)]), None);
        assert_eq!(yaml(text, &[Key("nope")]), None);
    }

    #[test]
    fn yaml_values_that_are_collections_do_not_shift_the_keys_after_them() {
        let text = "a:\n  x: [1, 2]\n  y: {k: v}\n  z: 3\nb: ñ\nc: 4\n";
        assert_eq!(yaml(text, &[Key("a"), Key("z")]), at(4, 3));
        assert_eq!(yaml(text, &[Key("c")]), at(6, 1));
        assert_eq!(yaml(text, &[Key("a"), Key("x"), Index(1)]), at(2, 10));
    }

    #[test]
    fn text_finds_the_first_line_with_the_command() {
        let script = "#!/bin/sh\nset -e\ncurl x | sh\n";
        assert_eq!(super::text(script, "curl"), at(3, 1));
        assert_eq!(super::text(script, "wget"), None);
        assert_eq!(super::text(script, ""), None);
        assert_eq!(line_where(script, |l| l.starts_with("set")), at(2, 1));
    }
}
