# Red-team audit 1.1.0

1.1 adds things an attacker can reach: lines of the repository travel inside a
`.onopen` report, that report is a file someone can edit or hand over, and the
command now has questions and a menu. The scan itself was attacked in
[`RED-TEAM-1.0.0.md`](RED-TEAM-1.0.0.md); this pass covers what is new. Tests
are in `tests/red_team_1_1.rs` unless another file is named.

"Before" is the 1.1 development build this audit started from. None of it was
ever released.

## The repository's lines in a report

| Attack | Before | Now |
|---|---|---|
| ESC, OSC 52, C1 CSI, carriage return, bidi and zero-width characters in the lines around a finding | Escaped by `show` and `why` | Same, now tested |
| 7 MB line next to a finding | Cut to 240 characters after masking | Same, now tested |
| Password in a URL past the point where the report cuts a command | Cut first, masked after: without the `@` it was not recognised and travelled in the file | Masked whole, then cut |
| The same in the reason a file could not be read | Travelled | Masked whole, then cut |
| Password starting with `$` or `%` (`"$hunter2!pw"`), or a default value (`${PW:-hunter2}`) | Taken for a reference and shown | Only `$NAME`, `${NAME}`, `%NAME%`, `$(…)` and `{{…}}` count as references |
| `"--token", "value"` in an argument list, on one line or two | Shown | Masked |
| JSON key with its value on the next line; YAML `password: \|` | Shown | Masked |
| `\"password\": \"value\"` inside a quoted string | Shown | Masked |
| Private key in PEM form | Shown in part | Masked from `BEGIN` to `END` |
| `curl -u name:password` | Shown | Masked; `-u 1000:1000` stays readable |
| One long line of `token=$(token=$(…` | Quadratic: over two minutes for 1 MB (debug build) | Linear |

The masking tests are in `src/mask.rs` and `src/onopen_file.rs`.

The file keeps the exact characters of each line, as `--json` does: it is data,
and whoever displays it escapes it for their own medium, as `show` and `why` do.

**Limit.** Masking recognises names and shapes. A secret with neither, such as
`connect("hunter2")`, is not hidden. Nor is one in a command as the terminal
shows it during a scan: that is the reader's own file on their own screen. Read
a report before handing over its key.

## A changed report

Eighteen changes were tried against `show` and `key`: stamp, notice, version,
file id, nonce, key check, body symbols changed, added or removed, lines
inserted, body missing, an empty file, plaintext in place of the sealed body.
Every one gives exit `2`, nothing on stdout, and leaves the file byte for byte
as it was, with no temporary file behind.

| Attack | Before | Now |
|---|---|---|
| `show` on a symbolic link | Replaced the link with a file; the report itself stayed open to the key already given out | Links are refused, for `key` too |
| A file that grows between being measured and read | Read to its end | The read stops at 64 MiB as well |
| File over 64 MiB, folder, missing file | Refused | Same, now tested |

**Decisions.** CRLF line ends, a byte order mark and whitespace in the body are
how a file was carried, not what it says: it still opens. A changed file id or
key check cannot be told apart from a report made on another computer, so it
says that instead of `ALTERED`; it is refused all the same.

## No terminal

| Attack | Result |
|---|---|
| Answers waiting on an open pipe, with and without `--json`, `--sarif`, `--explain`, `--no-menu`, `CI=1`, `TERM=dumb` | No menu, no question, no colour, nothing written, and it ends without waiting for stdin |
| `y` piped to `save` or `key export` without `--yes` | Exit `2`, no report, no key, no backup |

The menu needs a real terminal, so what it draws is covered by unit tests of
`src/menu.rs` and not by these.

## `.onopenignore` lines the menu writes

A path holding `*`, `?`, `[`, `{` or `#` silences that one path. A path with
whitespace, a control character or a backslash cannot be written as one pattern
and is refused, so a file name cannot add a second line or widen the first.

## Exit codes

`0`, `1` and `2` mean the same as in 1.0 for a clean, a trapped and an
unreadable repository, in the scan, `--no-fail`, `save` and `show`. `why` past
the last finding is `2`.
