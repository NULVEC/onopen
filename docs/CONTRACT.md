# The 1.x contract

Onopen ends up inside other people's automation: a CI job that fails a pull
request on exit `1`, a script that reads `--json`, a code-scanning upload that
reads `--sarif`, the GitHub Action. This page is what those consumers can rely
on for every 1.x release, and what counts as breaking it. A breaking change
means 2.0.0; nothing on this page changes in a minor or patch release.

Every sentence below that a machine could check is checked by a test in
`tests/contract.rs`, `tests/sarif_schema.rs`, `tests/hostile_output.rs`,
`tests/commands.rs` or `tests/red_team_1_1.rs`.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The scan completed and nothing runs on its own. Deferred findings and notes do not change this. |
| `1` | The scan completed and found at least one **immediate** execution path. |
| `2` | The answer is incomplete or there is no answer: a configuration file exists and could not be read, the path cannot be scanned, the ignore file is invalid, or the command line is wrong. |

- `2` outranks `1`. Findings plus an unreadable file is `2`: the report is
  partial, and what the unread file would do is unknown.
- `--no-fail` turns `1` into `0`. It never hides `2`. A scan that could not
  read part of a repository has not passed, whatever flag was given.
- The exit code does not depend on the output format. `--json`, `--sarif`,
  `--quiet` and the default view exit the same way on the same tree.
- Findings silenced by an ignore file do not count towards `1`.
- The menu that follows a report on a terminal does not change the exit code.

The commands added in 1.1 use the same three codes:

| Command | Exit code |
|---|---|
| `why`, `save` | The scan's. `2` also when there is no finding with that number, or the report cannot be written. |
| `show` | The one the saved scan stands for. `2` when the file is altered, was written on another computer or is not a report; nothing goes to stdout then. |
| `key`, `key export` | `0`, or `2` when there is no key or the file does not open. |
| `rules`, `web`, `help` | `0` |

## Without a terminal

- A scan never asks, never waits for stdin, never shows the menu or the loading
  bar, and writes no file. With stdin or stdout redirected, or `CI` set, there is
  no menu; with stderr redirected, no loading bar.
- `save` and `key export` need `--yes` when there is no terminal to ask on.
  Without it they exit `2` and write nothing.

## Commands and folder names

`why`, `save`, `show`, `key`, `rules`, `web` and `help` are commands when they
are the first argument. In 1.0, which had no commands, `onopen web` scanned a
folder called `web`; since 1.1 it is the command. If that folder exists, a
terminal gets a note on stderr, and a script with no terminal gets exit `2` and
no scan, so it cannot pass by accident. **A script that scans a folder with one of those names must write
`onopen ./web`**, which works in every version. This is the one case where a 1.0
command line means something else in 1.1. After an option
(`onopen --json web`) or after `--`, the word is still a path.

## `--json`

The document is described by [`docs/schema/report-v1.json`](schema/report-v1.json)
(JSON Schema draft-07). Its top-level `schema_version` field is `1` for the
whole of 1.x; `version` is the version of onopen that wrote it.

What a consumer can rely on:

- Every field the schema marks as required is present in every document,
  including on a clean scan (empty arrays, zero counts).
- Added in 1.1.0, on each finding: `line` and `column` (from 1, together, absent
  when the finding has no line), `section`, `project` (`.` for the root),
  `plain`, and `command_does` (absent when no known pattern matched).
- `severity` is one of `immediate`, `deferred`, `note`.
- `rule` is a stable identifier such as `vscode/task-run-on-folder-open`.
- `file` is relative to the scanned root, uses `/` separators, and is the
  exact name on disk. It is not escaped.
- `summary` counts what the arrays carry: `summary.suppressed` is the length of
  `suppressed`, `summary.unreadable` of `unreadable`, and the three severity
  counts partition `findings`. `files_cleared` counts files read that
  contained no execution path.
- `trigger` and `command` have their whitespace collapsed to single spaces and
  are cut to 120 characters (the cut ends in `…`). `reason` is cut to about
  400 characters, keeping the start and the end.
- **Text is data, not display.** Strings carry exactly what the repository
  wrote. JSON itself escapes control characters (`\u001b`), but DEL, C1
  controls and bidirectional overrides travel as ordinary UTF-8. Anything that
  shows a `--json` string to a person has to escape it for its own medium, as
  onopen's own terminal view does. This is deliberate: a consumer that matches
  a command against a list needs the real bytes.

## `--sarif`

SARIF 2.1.0, validated in the test suite against the unedited OASIS schema
(`tests/schema/sarif-2.1.0.json`).

- One run, `tool.driver.name` = `onopen`, `tool.driver.version` = the onopen
  version.
- One `result` per finding, with `ruleId` = the finding's `rule` and `level`
  mapped from severity: `immediate` → `error`, `deferred` → `warning`,
  `note` → `note`.
- Since 1.1.0 a result whose finding has a line carries
  `physicalLocation.region` with `startLine` and `startColumn`,
  counted in Unicode code points (`columnKind`).
- Silenced findings are **included**, carrying
  `suppressions: [{ "kind": "external" }]`. They are never dropped.
- A file that could not be read is a result under the rule
  `onopen/unreadable-config`, level `error`.
- Every `ruleId` used by a result is declared in `tool.driver.rules`; only
  the rules this run used are declared.
- `message.text` is what a reviewer reads in code scanning, so repository
  text in it is escaped the way the terminal view escapes it (`\x1b`,
  `\u{202e}`). No escape sequence or bidi override reaches a reviewer raw.
- `artifactLocation.uri` is the path relative to the scanned root, with `/`
  separators, **percent-encoded**: every byte that RFC 3986 does not allow raw
  in a path is written as `%XX`. Kept as they are: `A-Z a-z 0-9 - . _ ~`,
  `! $ & ' ( ) * + , ; =`, `@` and `/`; `:` is always encoded. Decoding it
  gives back the exact name on disk, and a path made only of the kept
  characters is byte for byte what 0.5.x wrote, so existing code scanning
  alerts keep their file. Until 1.0.0 it was written raw, which let a `#`,
  `?`, `:`, space or non-ASCII name produce an invalid or misleading URI.

## `.onopen` reports

The file `onopen save` writes is described by
[`docs/ONOPEN-FORMAT.md`](ONOPEN-FORMAT.md), and the document inside it by
[`docs/schema/onopen-report-v1.json`](schema/onopen-report-v1.json).

- A report written by any 1.x release opens in every later 1.x release, on the
  computer that wrote it or with its key.
- The document only gains fields within format version 1. A change that an
  existing reader could not follow gets a new version number, which older
  readers refuse by name instead of misreading.
- A report that was changed is never shown, in whole or in part.

## Terminal output

The default view is for people and is **not** part of the contract: layout,
wording, colours and ordering may change in any release. Two properties of it
are guaranteed, because they are security properties rather than layout:

- Text from the repository is shown with control characters, escape
  sequences, bidirectional controls and invisible characters made visible
  (`\x1b`, `\u{202e}`, `\u{200b}`), never interpreted by the terminal. The same
  applies to error messages on stderr.
- Silenced findings are always counted, and unreadable files are always
  listed.

Colour is off when stdout is not a terminal or `NO_COLOR` is set.

## What is and is not a breaking change in 1.x

Breaking — only in 2.0.0:

- Removing or renaming a JSON field, or changing its type.
- Changing what an exit code means, or which situations produce it.
- Renaming or removing a rule id, or changing a SARIF level mapping.
- Dropping silenced findings or unreadable files from any machine format.
- Removing or renaming a command-line flag, or changing what it does.
- Changing `schema_version`.

Not breaking — may happen in any 1.x release:

- New JSON fields, new SARIF properties, new top-level sections. Consumers
  must ignore what they do not recognise; the published schema is open to
  added fields for exactly this reason.
- New rules and new scanners. A repository that was clean may produce a
  finding after an upgrade: finding more is the tool's job. Pin a version if
  a pipeline needs identical results.
- Moving an existing finding to a different severity when the old one was
  wrong. This is a fix, and it is always listed in the CHANGELOG.
- The wording of `note`, `plain`, `command_does`, `reason`, `message.text`, rule descriptions and
  everything in the terminal view.
- The order of findings, of results and of object keys.
- New command-line flags and new commands. `onopen ./name` always means the
  folder.
