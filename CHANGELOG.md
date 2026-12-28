# Changelog

## 1.1.1

A hardening fix for the one thing onopen does most: read a repository it does
not trust. A crafted `.git` split-index could name an EWAH run so long that
decoding it tried to allocate a bitmap of hundreds of gigabytes, aborting the
scan before any size check ran — a denial of service, and worse inside CI. The
decoder now bounds the bitmap against its declared size before expanding any
run or literal, and a regression test exercises the split-index path the fuzzer
never reached. No flags, JSON fields, SARIF mappings or exit codes change.

## 1.1.0

1.0 answered "what runs?" in a form that suited people who already knew the
answer. 1.1 is about everyone else: the report says first whether to open the
folder, says what each thing does in plain words, and points at the exact line.
Every 1.0 flag, JSON field, SARIF mapping and exit code is unchanged.

**Check this if you script onopen:** `why`, `save`, `show`, `key`, `rules`, `web`
and `help` are now commands. A script that scans a folder with exactly one of
those names must write `onopen ./web` instead of `onopen web`. Without a
terminal, `onopen web` next to a folder called `web` exits `2` and says so, so a
CI job fails instead of passing unscanned. The GitHub Action already does the
equivalent.

### The report starts with the answer

The first line is the verdict: `DON'T OPEN THIS YET`, with how many things run by
themselves, or `Safe to open`. If nothing was found but a file could not be read,
it says `NOT SURE` rather than safe. Findings are grouped by when they run (when
you open the folder, when you install, later if you commit) instead of by tool,
and each one is a sentence and a place. A summary at the end shows which part of
the repository they come from.

When the command matches a known pattern the sentence comes from the command
itself: that it downloads a program and runs it, runs encoded code, deletes
files, touches private files, or which host it connects to. When nothing matches,
only the rule's own sentence is shown; onopen does not guess.

### Every finding has a line

Findings carry `line` and `column` in `--json` and a `region` in SARIF, so code
scanning can mark the line instead of the file. `--json` also gains `section`,
`project`, `plain` and `command_does`. On terminals that support links, the
location in the report is one.

### Commands, and a menu on a terminal

- `onopen why <N>` explains one finding: the lines around it, why it runs, how to
  stop it and how to silence it.
- `onopen save`, `onopen show` and `onopen key` work with saved reports, below.
- `onopen rules` lists all 53 rules in plain words; `onopen web` prints the link
  to the web viewer.
- `onopen help` now fits on a screen. `onopen help --all` has everything.

On a terminal a one-line menu follows the report, and a loading bar is drawn on
stderr during the scan. Neither appears in CI or when output is redirected;
`--no-menu` and `--no-progress` turn them off.

### A report you can keep: `.onopen`

`onopen save` writes the findings and the lines around them to a file encrypted
with XChaCha20-Poly1305, under a 256-bit key used for that file only. Values that
look like secrets are masked before anything is written, and the folder's full
path is not included. The computer that wrote the file opens it with
`onopen show`; the web viewer opens it in the browser with the key from
`onopen key`. A file that was changed is refused whole.

A scan still writes nothing. `docs/ONOPEN-FORMAT.md` describes the format well
enough to write another reader, and `docs/CONTRACT.md` covers it for 1.x.

### Attacked before release

`docs/RED-TEAM-1.1.0.md` records the attacks on what is new. The most serious
one found a password in a long URL surviving in the saved report, because the
command was cut before it was masked; it is now masked first. The same document
states what masking cannot recognise.

### Also

- `serde_json` is updated past RUSTSEC-2026-0649 and RUSTSEC-2026-0650. `serde` moves to
  1.0.230 because 1.0.229 was withdrawn from crates.io.
- The GitHub Action passes its `path` after `--`, so a directory named like a
  command is scanned as a directory.

## 1.0.0

1.0 is a promise about the outside of the tool rather than a new scanner: the
exit codes, `--json` and `--sarif` are now a contract for all of 1.x, written
down in `docs/CONTRACT.md` and pinned by tests. Before making it, the tool was
attacked again, this time from the direction 0.3.0 and 0.5.0 did not look: at
the person reading the report, at the filesystem, at the parsers' appetite and
at the release itself. `docs/RED-TEAM-1.0.0.md` records every attack, what it
did before and what it does now.

### A task command could write to your clipboard

Every path, trigger and command in the report was written by the author of the
repository being inspected, and the report printed them as they came. A task
command containing OSC 52 wrote the reader's clipboard the moment the finding
was shown; an erase-line sequence could paint over the finding itself; a
right-to-left override could reorder the command the reader thought they were
approving, the "Trojan Source" trick applied to a security report.

Repository text in the terminal view, in error messages and in SARIF messages
now comes out escaped and visible: control characters, escape sequences,
bidirectional controls, zero-width and tag characters appear as `\x1b`,
`\u{202e}` and so on. JSON keeps the exact data, because a consumer matching a
command needs the real bytes; showing it to a person is that consumer's job.

### A linked `.vscode` directory was read from outside the repository

The symlink check looked only at the last component of a path. A `.vscode`
that was itself a symlink, or on Windows a junction any user can create, led
out of the repository while `tasks.json` beneath it was an ordinary file, so
the file outside was read and reported as the repository's. The ignore file had
it worse: it was read without any check, so a FIFO hung the scan and a link to
`/dev/zero` never finished.

Every configuration read now resolves the full path, refuses anything outside
the scanned root, reads regular files only and stops at 8 MiB while reading.
A default `.onopenignore` that leads out of the repository is an error (exit
`2`), never silently skipped. The other direction was wrong too: hook scripts,
`conftest.py` and `.pth` files that were symlinks inside the repository were
skipped by the walkers, and are now reported.

### A few hundred bytes of YAML could exhaust memory

YAML anchors copied on every alias turn a few hundred bytes into billions of
nodes, and the scan ran out of memory before reporting anything. YAML is now
counted event by event first, each alias weighing what it expands to, and a
document past 100,000 nodes is refused and reported unreadable.

### A thousand nested XML elements crashed the scan

On the 1 MiB stack Windows gives a program's main thread, a thousand nested
elements overflowed the XML parser's recursion: an abort with no report and no
exit code `2`, which to a pipeline looks like a tool failure rather than a
hostile file. Depth is now measured by a cheap pass first and anything past 256
levels is refused and reported unreadable. JSON and TOML already had limits,
now covered by tests.

Related: a parser error that quotes the offending line could carry a 200 KB
line into the report, and a 7 MiB task label was printed whole. Reasons are cut
to 400 characters keeping both ends, and triggers to 120 like commands. A new
fuzz target covers the JSONC, YAML, XML and ignore-file parsers.

### "No network" was a sentence in the README

Onopen has never opened a connection, but nothing would have noticed a
dependency that brought an HTTP or TLS stack with it. `deny.toml` now bans the
HTTP, WebSocket, TLS, DNS, socket, async-runtime and telemetry crates by name,
so CI fails the moment one appears, directly or transitively. A new Privacy
section in the README says exactly what onopen reads and writes, and a test
holds the binary to it: a scan in every output mode leaves the scanned tree and
the working directory unchanged, down to modification times.

### The checksum sat next to the file it checked

The Action verified each download against `SHA256SUMS`, but both came from the
same release: whoever could replace one could replace the other. It now also
runs `gh attestation verify`, requiring the Sigstore attestation to name this
repository's release workflow and the exact tag being installed.

Releases also ship a CycloneDX SBOM, attested against each archive, and are
built reproducibly: `--locked`, the commit's timestamp as `SOURCE_DATE_EPOCH`,
local paths remapped out of the binary, normalised archive metadata. An OpenSSF
Scorecard workflow publishes how the repository itself is run, and every
workflow token is down to the permissions it uses.

### What a script can rely on, written down

`docs/CONTRACT.md` states the 1.x contract and what counts as breaking it.
`--json` gains a `schema_version` field (`1`) and a published JSON Schema in
`docs/schema/report-v1.json`, which the test suite checks real output against
so the schema cannot fall behind the tool.

The SARIF `artifactLocation.uri` is now percent-encoded. Written raw, a `#`,
`?` or `:` in a file name changed what the URI meant, and a right-to-left
override in a directory name reordered the path shown to a reviewer. Decoding
it gives back the exact name. Only what RFC 3986 forbids raw in a path is
encoded, so a plain path such as `.vscode/tasks.json` or
`node_modules/@scope/x/package.json` is written exactly as 0.5.x wrote it and
existing code scanning alerts stay on their files.

`--no-fail` claimed to always exit `0`; it never did for an incomplete scan,
and the help now says so. The GitHub Action is pinned as `NULVEC/onopen@v1`
from this release on.

## 0.5.2

### The GitHub Action is on the Marketplace as Onopen Repository Scan

GitHub rejected the name "Onopen" for a Marketplace listing, so the action is
now named Onopen Repository Scan. Only the display name changed: workflows that
use `NULVEC/onopen@v0` or a pinned tag keep working, and nothing about what the
scanner reports is different from 0.5.1.

## 0.5.1

### A tracked build directory could make onopen report clean

An ignored `build/`, `out/`, `dist/` or `target/` directory could contain a
tracked project configuration and still be skipped by the filesystem walk. A
single word in `.gitignore` was enough to turn committed content into a clean
report. Onopen now reads the Git index and restores tracked project paths, while
leaving untracked `node_modules/` and build output ignored.

The index reader understands Git split indexes, including shared-index overlays,
deletions, additions and EWAH bitmaps, as well as sparse directory entries.
Symlinked index paths and gitdir indirections outside the scan root are rejected
rather than read. The depth fix also makes `--depth N` reach exactly N levels
below the scan root, so the default depth of 6 is one level less than 0.5.0 did.

This release also detects npm `preprepare`/`postprepare`, Bun preload modules,
`.npmrc` Node startup options, `gems.rb`, nox and Python startup imports, plus
checked-in command configuration from Windsurf, Continue, Aider and Zed.
The new `RED-TEAM-0.5.0.md` audit documents the decisions, limits and the
libFuzzer target for the index parser.

## 0.5.0

### Two lines of git turned a repository clean

`.gitignore` does not describe what a repository contains. Git consults it for
files it does not already track and for nothing else — once a file is in the
index, a pattern added later changes nothing about it. It stays committed, it
ships in every clone, and it runs on the machine of whoever opens the folder.

The walk read those rules as if they were the truth about the clone, so the
evasion was two lines long:

```sh
git add -f packages/api/.vscode/tasks.json
echo 'packages/' >> .gitignore
```

One immediate finding and exit `1` became `nothing executes on open` and exit
`0`, with the tool's full authority behind it. This was the last item on the
0.3.0 red-team backlog to be carried as a known limit rather than fixed, and it
was the worst one to leave open: unlike a missing scanner family, it turned
findings the scanners already produced back into silence.

Onopen now reads `.git/index` and puts back the directories an ignore rule was
hiding from a clone. Only what is committed comes back — an ignored directory
that nobody tracked is still ignored, because nothing in it is in the clone
either, and walking build output was never the point.

### Reading the index, not running git

The index is parsed as a file. Shelling out to a `git` resolved from `PATH`
inside a repository nobody has read yet would be a peculiar thing for a tool
whose promise is that it reads and parses and never executes — and it would make
the result depend on whichever version happened to be installed.

Index versions 2, 3 and 4 are read, with SHA-1 or SHA-256 object names. Nothing
in the format records which hash a repository uses, so both lengths are tried
and the one that parses wins; two invariants git maintains — the flags repeat
the length of the name that follows them, and entries are sorted — are what
distinguish a correct reading from a plausible-looking misreading. A `.git` file
pointing elsewhere, as a linked worktree or a submodule leaves, is followed to
the index it names.

An index that exists and does not parse is reported like any other unreadable
file: the scan is incomplete and exits `2`. It also stops the ignore rules being
trusted for that run. Honouring them with nothing left to check them against is
the failure this release exists to close, and a damaged index would otherwise be
a second way to ask for it.

## 0.4.0

### Three editors decided what runs, and nobody was looking

`vscode` covered one editor. JetBrains launches shared startup tasks the moment
a project is opened, and runs File Watchers whenever a matching file changes.
Emacs evaluates Lisp from `.dir-locals.el` when a file in the directory is
visited. Vim reads a project-local rc from the working directory.

Four rules cover them. `jetbrains/startup-task` follows the task to the run
configuration it names, so the report shows the script that runs rather than
only what somebody called it. `jetbrains/file-watcher` is deferred: it needs a
file to change, which is a deliberate act, and one nobody thinks of as running
anything. `emacs/directory-local-eval` reports only the `eval` entry, because
setting `fill-column` is what that file is for and reporting it would fire on
the ordinary use. `vim/project-rc` is a note: Vim reads it only with `exrc`
enabled, which is off by default and is not something the repository controls.

`.idea` files are XML, so they get the same promise the JSON ones already had —
one that does not parse is reported, never passed over. That is one new
dependency, `roxmltree`, which brings nothing of its own.

### What is still not covered, and why that is a decision

Gradle, CMake, Make and Docker build commands, hosted CI workflows, and
instructions in prose stay out. They are real execution paths, and leaving them
out is deliberate.

A `Makefile` runs commands because that is what a `Makefile` is for. Reporting
them would fire on nearly every repository, and a scanner that fires on the
ordinary case teaches people to skip its output — at which point it detects
nothing at all. This project has already narrowed one rule for exactly that:
`vscode/launch-workspace-binary` used to report the `program` of every
`launch.json` ever written.

Prose is harder still. There is no reliable way to tell a `CLAUDE.md` that says
"run the tests" from one that says something worse, without understanding the
text. A keyword rule would fire on almost every repository that works with an
agent, which today is most of them.

The four editor rules are narrow for the same reason they exist: those files
have no purpose other than making something run.

## 0.3.0

### A file it could not read was reported as nothing at all

`Ctx::json` discarded the parse error, and every scanner treated the result the
same way it treated a missing file. Those are not the same thing. A
`.vscode/tasks.json` that opened with a UTF-8 byte order mark — which editors on
Windows write routinely and VS Code reads without complaint — parsed nowhere,
was skipped in silence, and left a repository with a `folderOpen` task fetching
a shell script reporting `nothing executes on open`, exit `0`.

Three bytes were enough. So were UTF-16, a single quote, a binary file, and
JSON nested past the parser's depth limit.

Reading now splits on a different question: does the tool that will actually
open this repository read the file? Where it does, so does onopen — BOM and
UTF-16 are decoded and their contents scanned. Where nobody can, the file is
reported as `unreadable`, with the reason, in the human report, in `--json` and
in SARIF. It is never counted as clean and never omitted. `--quiet` does not
hide it, and neither does an otherwise clean report.

An incomplete scan exits `2`. `--no-fail` still turns findings into `0`,
because that is what it is for; it does not turn an unread configuration file
into `0`, because that is a different claim.

Reading is bounded as well: 8 MiB, regular files only, and a symbolic link that
leaves the repository is reported rather than followed. Following it would let a
repository decide which files on your machine this scanner opens.

### Six scanner families became nine

The rules covered the surfaces that were obvious a year ago. Sixteen new ones
cover the rest: Cursor command hooks and multi-root `*.code-workspace`
automatic tasks, pnpm and Yarn startup code, Python's build and import
surfaces, Cargo build scripts and compiler overrides, direnv, mise and Nix
hooks that fire on entering a directory, and local `pre-commit` entries.

The research behind them, including the vectors deliberately not implemented
and why, is in `docs/RED-TEAM-0.3.0.md`.

### Half the rule set had no test

Eleven of twenty-two rules had no assertion behind them. A rule with no test can
stop firing without anything going red, and a detection that silently stops
firing is indistinguishable from a repository that is clean — the same failure
as the one above, arriving by a slower route.

Every rule now has one, including `git/active-hook` and
`git/hooks-path-redirected`, which had gone untested since the first commit for
a mechanical reason: git will not store a nested `.git`, so their fixtures
cannot be committed and are built at run time instead.

Two more contracts got tests rather than good intentions: the CLI exit codes,
asserted by running the binary, and `--sarif`, checked against the unedited
OASIS schema. That checker deliberately refuses to pass on any schema
construct it cannot evaluate, because a validator that ignores what it does not
understand is this project's own bug wearing a different hat.

### One rule was firing on nearly every repository

`vscode/launch-workspace-binary` reported `"program": "${workspaceFolder}/src/index.js"`
— which is what debugging is, and what almost every `launch.json` ever written
contains. It now reports `runtimeExecutable`, where a repository substitutes the
interpreter itself, and leaves the file being debugged alone. Noise is a defect
here: a scanner that fires on the ordinary case teaches people to skip its
output, and then it detects nothing at all.

An ignore-file line that silences nothing is now reported too. That is how an
ignore file stops working quietly: a rule is renamed or a directory moves, and
what remains reads to the next person as a deliberate decision, covering
something it no longer covers.

### The build checks what the tool argues for

CI compiles against the declared minimum Rust version instead of trusting the
manifest, audits the dependency tree for advisories and licences, and pins every
third-party action by commit digest rather than by a tag that can move. The
README already made this argument about the binary the action downloads; it
applies to the action itself.

A scan of a large real repository runs on every push, with a ceiling, so a
change that makes the walk quadratic fails the build rather than being noticed
later by whoever waits for it.

### Installing no longer means building

`cargo install onopen --locked` works, release archives carry `cargo-binstall`
metadata so the already-built binary can be fetched instead of compiled, and
tagging publishes to crates.io through trusted publishing.

## 0.2.0

The release that makes onopen usable on a repository someone actually has.

### Sub-projects are scanned, not just the root

A monorepo keeps a `package.json` and a `.vscode/` in every workspace, so a
task set to `runOn: folderOpen` one directory down fired the moment somebody
opened that workspace — and onopen called the repository clean. A silent false
negative is the worst failure a scanner has, because it is the outcome the tool
exists to prevent.

Findings now carry the path from the top of the scan, so a workspace hit reads
as `packages/api/.vscode/tasks.json`. Dependency directories — `node_modules`,
`vendor`, `target` and their kin — are never entered, and `.gitignore` is
honoured. `--depth 0` restores the old behaviour.

### Findings can be silenced, but never invisibly

Without this the first false positive is also the last run. An `.onopenignore`
takes `<rule|*>  <path glob|*>` lines with the reason after a `#`.

Silenced findings are kept rather than dropped, counted in the summary, printed
even on a report that is otherwise clean, and readable with
`--show-suppressed`. A scanner that can be told to look away without saying so
is worse than no scanner, because it reports clean with authority. `*  *` is
refused for the same reason: that is not configuration, it is turning the tool
off.

### SARIF, releases and a GitHub Action

`--sarif` emits SARIF 2.1.0, so findings land on the diff in GitHub's Security
tab rather than in log output nobody opens. Silenced findings appear there too,
carrying SARIF's own suppression marker.

Tagging now builds binaries for Linux, macOS on both architectures, and
Windows, with checksums and build provenance attestation. The action downloads
the one matching the runner and verifies its digest before running it.

```yaml
- uses: NULVEC/onopen@v0
```

`fail-on-findings` defaults to true but exists to be turned off: on a
repository that already has findings, a gate that blocks on day one gets the
action deleted, while a report that does not block gets read.

## 0.1.0

First cut. Six scanners — VS Code tasks and settings, agent hooks, MCP server
declarations, package manifests, dev containers, git hooks — reading
configuration and reporting what executes, ranked by whether it runs on its own
or waits for a deliberate act.
