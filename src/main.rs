//! Command-line front end for the `onopen` library.

use anyhow::{Context, Result, anyhow, bail};
use clap::builder::Resettable;
use clap::{Args, CommandFactory, Parser, Subcommand};
use onopen::finding::{Finding, Severity, Unreadable};
use onopen::locate::Position;
use onopen::menu::{self, Choice, Mode};
use onopen::onopen_file::{self, Document};
use onopen::progress::Bar;
use onopen::report::{self, HumanOptions, Report, Summary};
use onopen::seal::{self, MasterSecret, OpenError};
use onopen::visible::visible;
use onopen::{ScanOptions, machine_key, scan_with_progress, scanner_ids, suppress};
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// What `-h`, `--help` and `onopen help` print: the five things most people
/// need. `onopen help --all` prints everything clap knows.
const SHORT_HELP: &str = "\
See what runs when you open a repository. It only reads; it never runs what it finds.

  onopen [PATH]            Scan a folder (this one if you give none)
  onopen why <N> [PATH]    Explain finding N: where it is, what it does, how to stop it
  onopen save [PATH]       Scan and save the report as an encrypted .onopen file
  onopen show <FILE>       Open a .onopen file saved on this computer
  onopen web               Print the link to the web viewer and how to use it

Exit code: 0 nothing runs by itself, 1 something does, 2 the scan is incomplete or failed.

More: `onopen help <COMMAND>` for one command, `onopen help --all` for every command and option.
";

#[derive(Parser, Debug)]
#[command(
    name = "onopen",
    version,
    about = "See what runs when you open a repository.",
    long_about = "onopen inspects the configuration files in a repository and reports \
every path that would execute a command — a VS Code task set to run on folder open, \
an agent hook, an MCP server, an install script, a git hook.\n\n\
It only reads and parses. It never executes what it finds.",
    args_conflicts_with_subcommands = true,
    override_help = SHORT_HELP,
    disable_help_subcommand = true,
    after_help = "Run `onopen` in a folder, or `onopen <PATH>`. On a terminal a short menu \
follows the report; scripts and CI never see it."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// Repository to inspect
    #[arg(default_value = ".", value_name = "PATH")]
    path: PathBuf,

    /// Emit machine-readable JSON
    #[arg(long)]
    json: bool,

    /// Emit SARIF 2.1.0, for GitHub code scanning and other SARIF consumers
    #[arg(long, conflicts_with = "json")]
    sarif: bool,

    /// Print why each finding is an execution path
    #[arg(short, long)]
    explain: bool,

    /// Hide files that were inspected and came back clean
    #[arg(short, long)]
    quiet: bool,

    /// Exit 0 even when execution paths are found (an incomplete scan still exits 2)
    #[arg(long)]
    no_fail: bool,

    #[command(flatten)]
    filters: Filters,

    /// List the findings an ignore file silenced, and the line that did it
    #[arg(long)]
    show_suppressed: bool,

    /// Do not draw the loading bar on stderr (it only appears on a terminal anyway)
    #[arg(long)]
    no_progress: bool,

    /// Do not offer the "what now?" menu after the report (it only appears on a terminal anyway)
    #[arg(long)]
    no_menu: bool,

    /// List the available scanners and exit
    #[arg(long)]
    list_scanners: bool,
}

/// Which part of the repository to read, shared by every command that scans.
#[derive(Args, Debug, Clone)]
struct Filters {
    /// Run only these scanners (comma-separated)
    #[arg(long, value_delimiter = ',', value_name = "ID")]
    only: Vec<String>,

    /// Skip these scanners (comma-separated)
    #[arg(long, value_delimiter = ',', value_name = "ID")]
    skip: Vec<String>,

    /// How deep to look for sub-projects. 0 inspects the root alone
    #[arg(long, value_name = "N", default_value_t = onopen::DEFAULT_MAX_DEPTH)]
    depth: usize,

    /// Read silenced findings from here instead of PATH/.onopenignore
    #[arg(long, value_name = "FILE")]
    ignore_file: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Explain finding N in full: where it is, the lines around it, how to stop it
    #[command(
        long_about = "Explain finding N in full: where it is, the lines around it, \
what it does and how to stop it. N is the number the report shows.\n\n\
What happens: PATH is scanned again (read only) and finding N is printed. \
Nothing is written. Exits like the scan: 0, 1 or 2."
    )]
    Why {
        /// The finding's number in the report
        #[arg(value_name = "N")]
        number: usize,

        /// Repository to inspect
        #[arg(default_value = ".", value_name = "PATH")]
        path: PathBuf,

        #[command(flatten)]
        filters: Filters,

        /// Do not draw the loading bar on stderr
        #[arg(long)]
        no_progress: bool,
    },

    /// Scan and save the report as an encrypted .onopen file
    #[command(
        long_about = "Scan and save the report as an encrypted .onopen file.\n\n\
What happens: PATH is scanned and the report is printed. Then, after you confirm, \
<folder>-<date>.onopen is written in the current directory (or FILE with -o): the \
findings with the lines around each, secrets masked, sealed with a key that never \
leaves this computer. The first save creates that key. Without a terminal to ask \
on, --yes is required. Exits like the scan: 0, 1 or 2."
    )]
    Save {
        /// Repository to inspect
        #[arg(default_value = ".", value_name = "PATH")]
        path: PathBuf,

        /// Write the report here instead of <folder>-<date>.onopen
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,

        /// Write without asking (required when there is no terminal to ask on)
        #[arg(short, long)]
        yes: bool,

        #[command(flatten)]
        filters: Filters,

        /// Do not draw the loading bar on stderr
        #[arg(long)]
        no_progress: bool,
    },

    /// Open a .onopen file written on this computer and show it
    #[command(
        long_about = "Open a .onopen file written on this computer and show it \
with the same view as a scan.\n\n\
What happens: the file is checked and decrypted with this computer's key. A file \
changed by anyone is refused as ALTERED and nothing in it is shown (exit 2). \
After opening, the file is sealed again with a new key, so a key printed earlier \
by `onopen key` stops opening it. Exits like the scan that wrote it: 0, 1 or 2."
    )]
    Show {
        /// The .onopen file
        #[arg(value_name = "FILE")]
        file: PathBuf,

        /// Do not offer the "what now?" menu after the report
        #[arg(long)]
        no_menu: bool,
    },

    /// Print the key the web viewer asks for to open a .onopen file
    #[command(
        args_conflicts_with_subcommands = true,
        long_about = "Print the key the web viewer asks for to open FILE.\n\n\
What happens: FILE is checked with this computer's key and its own key is printed. \
That key opens FILE only, and only until `onopen show` seals it again. Nothing is \
written.\n\n`onopen key export FILE` writes a backup of this computer's key instead."
    )]
    Key {
        #[command(subcommand)]
        action: Option<KeyAction>,

        /// The .onopen file
        #[arg(value_name = "FILE")]
        file: Option<PathBuf>,
    },

    /// List every rule with what it means for you, in plain words
    #[command(
        long_about = "List every rule with what it means for you and when it runs.\n\n\
What happens: nothing is read or written; the list is printed."
    )]
    Rules,

    /// Print the link to the web viewer and how to use it
    #[command(
        long_about = "Print the link to the web viewer, where to put the .onopen \
file and which one.\n\n\
What happens: the link is printed (Ctrl + click opens it). onopen does not open \
the browser and never connects to the network."
    )]
    Web,

    /// Print the short help, the help of one command, or everything with --all
    #[command(long_about = "Print the short help, the help of one command, or \
every command and option with --all.\n\n\
What happens: nothing is read or written; the help is printed.")]
    Help {
        /// Every command and option
        #[arg(long, conflicts_with = "command")]
        all: bool,

        /// The command to explain, such as `save` or `key export`
        #[arg(value_name = "COMMAND")]
        command: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum KeyAction {
    /// Write a backup of this computer's key, to keep somewhere safe
    #[command(long_about = "Write a backup of this computer's key to FILE.\n\n\
What happens: after you confirm, FILE is created (never replaced) holding the secret \
behind every .onopen made on this computer, unprotected. Anyone with it can open \
those reports; without it, a reinstalled computer cannot. Without a terminal to ask \
on, --yes is required.")]
    Export {
        /// Where to write the backup
        #[arg(value_name = "FILE")]
        file: PathBuf,

        /// Write without asking (required when there is no terminal to ask on)
        #[arg(short, long)]
        yes: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    if cli.list_scanners {
        for id in scanner_ids() {
            println!("{id}");
        }
        return ExitCode::SUCCESS;
    }

    if let Some(command) = &cli.command {
        if folder_shadowed(command) {
            return ExitCode::from(2);
        }
    }

    let outcome = match &cli.command {
        None => run_scan(&cli),
        Some(Command::Why {
            number,
            path,
            filters,
            no_progress,
        }) => run_why(*number, path, filters, *no_progress),
        Some(Command::Save {
            path,
            output,
            yes,
            filters,
            no_progress,
        }) => run_save(path, output.as_deref(), *yes, filters, *no_progress),
        Some(Command::Show { file, no_menu }) => run_show(file, *no_menu),
        Some(Command::Key { action, file }) => match (action, file) {
            (Some(KeyAction::Export { file, yes }), _) => run_key_export(file, *yes),
            (None, Some(file)) => run_key(file),
            (None, None) => Err(anyhow!(
                "which report? `onopen key <FILE>` prints the key of a .onopen file"
            )),
        },
        Some(Command::Rules) => {
            print!("{}", menu::render_rules());
            Ok(0)
        }
        Some(Command::Web) => {
            print!("{}", web_text(None));
            Ok(0)
        }
        Some(Command::Help { all, command }) => run_help(*all, command),
    };

    match outcome {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            // Error text can quote paths and ignore-file lines from the
            // repository; it reaches the same terminal the report does.
            eprintln!("onopen: {}", visible(&format!("{e:#}")));
            ExitCode::from(2)
        }
    }
}

fn run_help(all: bool, path: &[String]) -> Result<u8> {
    let mut root = Cli::command();
    if all {
        root = root.override_help(Resettable::Reset);
    }
    root.build();
    let mut command = &mut root;
    for name in path {
        command = command
            .find_subcommand_mut(name)
            .ok_or_else(|| anyhow!("there is no `{name}` command; `onopen help` lists them"))?;
    }
    command.print_long_help()?;
    Ok(0)
}

/// `onopen save` with a folder named `save` here means the command, as in git.
/// Say how to reach the folder instead.
///
/// True when the run must stop. A lone `onopen web` was a scan in 1.0, so in a
/// script with nobody watching, exiting 0 here would pass a folder that was
/// never scanned.
fn folder_shadowed(command: &Command) -> bool {
    let verb = match command {
        Command::Why { .. } => "why",
        Command::Save { .. } => "save",
        Command::Show { .. } => "show",
        Command::Key { .. } => "key",
        Command::Rules => "rules",
        Command::Web => "web",
        Command::Help { .. } => "help",
    };
    if !Path::new(verb).is_dir() {
        return false;
    }
    let alone = std::env::args_os().count() == 2;
    if alone && !can_ask() {
        eprintln!(
            "onopen: `{verb}` is a command, and there is also a folder named {verb} here. Nothing was scanned. To scan the folder, use `onopen ./{verb}`."
        );
        return true;
    }
    eprintln!(
        "onopen: running the `{verb}` command. To scan the folder named {verb}, use `onopen ./{verb}`."
    );
    false
}

/// The exit code a report stands for: 2 when part of it could not be read, 1
/// when something runs by itself (unless `no_fail`), 0 otherwise.
fn exit_code(summary: &Summary, no_fail: bool) -> u8 {
    if summary.unreadable > 0 {
        // A scan that could not read part of the repository has not answered
        // the question it was asked. Reporting that as either clean or as an
        // ordinary finding would overstate what it knows.
        2
    } else if summary.immediate > 0 && !no_fail {
        1
    } else {
        0
    }
}

/// A finished scan and what the views need from it.
struct Scanned {
    root: PathBuf,
    report: Report,
    cleared: Vec<String>,
    projects: Vec<String>,
}

fn scan_path(path: &Path, filters: &Filters, bar_wanted: bool) -> Result<Scanned> {
    let root = path
        .canonicalize()
        .with_context(|| format!("cannot read {}", path.display()))?;

    let opts = ScanOptions {
        only: filters.only.clone(),
        skip: filters.skip.clone(),
        max_depth: filters.depth,
        ignore_file: filters.ignore_file.clone(),
    };
    // Only for the human view, and only on a terminal: machine output and
    // redirected stderr never see it.
    let mut bar = Bar::for_stderr(bar_wanted, report::terminal_width());
    let scanned = scan_with_progress(&root, &opts, &mut |event| bar.update(event));
    bar.finish();
    let mut unit = scanned?;

    let cleared = std::mem::take(&mut unit.cleared);
    let projects = std::mem::take(&mut unit.projects);
    let report = Report::build(display_path(path, &root), unit);
    Ok(Scanned {
        root,
        report,
        cleared,
        projects,
    })
}

fn human_options(scanned: &Scanned, explain: bool, quiet: bool, suppressed: bool) -> HumanOptions {
    HumanOptions {
        explain,
        quiet,
        cleared: scanned.cleared.clone(),
        show_suppressed: suppressed,
        projects: scanned.projects.clone(),
        link_root: report::links_allowed().then(|| scanned.root.clone()),
        width: report::terminal_width(),
    }
}

/// `onopen [PATH]`: exactly what 1.0 did, plus the menu on a terminal.
fn run_scan(cli: &Cli) -> Result<u8> {
    let scanned = scan_path(
        &cli.path,
        &cli.filters,
        !(cli.json || cli.sarif || cli.no_progress),
    )?;
    let report = &scanned.report;

    if cli.sarif {
        println!("{}", onopen::sarif::render(report));
    } else if cli.json {
        println!("{}", report::render_json(report));
    } else {
        let opts = human_options(&scanned, cli.explain, cli.quiet, cli.show_suppressed);
        print!("{}", report::render_human(report, &opts));
        if menu::allowed(cli.no_menu) {
            let mut session = Session::scan(&scanned, cli.filters.ignore_file.as_deref());
            session.run()?;
        }
    }

    Ok(exit_code(&report.summary, cli.no_fail))
}

fn run_why(number: usize, path: &Path, filters: &Filters, no_progress: bool) -> Result<u8> {
    let scanned = scan_path(path, filters, !no_progress)?;
    let doc = document_of(&scanned);
    print!(
        "{}",
        why_text(number, &scanned.report, &doc, Some(&scanned.root))?
    );
    Ok(exit_code(&scanned.report.summary, false))
}

fn run_save(
    path: &Path,
    output: Option<&Path>,
    yes: bool,
    filters: &Filters,
    no_progress: bool,
) -> Result<u8> {
    // Refuse before scanning, not after: nothing is gained by a scan whose
    // result cannot be written.
    if !yes && !can_ask() {
        bail!(
            "`onopen save` writes a file and there is no terminal to ask on first; \
             run it again with --yes"
        );
    }
    let scanned = scan_path(path, filters, !no_progress)?;
    let opts = human_options(&scanned, false, false, false);
    print!("{}", report::render_human(&scanned.report, &opts));
    let doc = document_of(&scanned);
    save_document(&doc, output, yes)?;
    Ok(exit_code(&scanned.report.summary, false))
}

fn run_show(file: &Path, no_menu: bool) -> Result<u8> {
    let text = read_report_file(file)?;
    // A file that is not a report at all says so before any talk of keys.
    if let Err(e) = seal::header_of(&text) {
        return Ok(explain_open_error(file, &e));
    }
    let master = match machine_key::load()? {
        Some(master) => master,
        None => return Ok(explain_open_error(file, &OpenError::WrongKey)),
    };
    let doc = match onopen_file::open_document_with_master(&text, &master) {
        Ok(doc) => doc,
        Err(e) => match e.downcast_ref::<OpenError>() {
            Some(open) => return Ok(explain_open_error(file, open)),
            None => return Err(e),
        },
    };

    // H.1: a key handed out for this file stops working once its owner has
    // opened it here.
    let sealed = match reseal(file, &doc, &master) {
        Ok(sealed) => {
            hint(&format!(
                "{} was sealed again with a new key: a key printed before by `onopen key` no longer opens it.",
                visible(&file.display().to_string())
            ));
            sealed
        }
        Err(e) => {
            hint(&format!(
                "could not seal {} again ({}); it still opens with its old key.",
                visible(&file.display().to_string()),
                visible(&format!("{e:#}"))
            ));
            text
        }
    };

    let report = report_of(&doc);
    println!(
        "\n  report {} · saved {}",
        visible(&file.display().to_string()),
        visible(&doc.scanned_at.replace('T', " ").replace('Z', " UTC"))
    );
    print!(
        "{}",
        report::render_human(&report, &show_options(&doc, false))
    );

    if menu::allowed(no_menu) {
        let mut session = Session::show(file, &doc, &report, &master, &sealed);
        session.run()?;
    }
    Ok(exit_code(&report.summary, false))
}

fn run_key(file: &Path) -> Result<u8> {
    let text = read_report_file(file)?;
    // A file that is not a report at all says so before any talk of keys.
    if let Err(e) = seal::header_of(&text) {
        return Ok(explain_open_error(file, &e));
    }
    let Some(master) = machine_key::load()? else {
        return Ok(explain_open_error(file, &OpenError::WrongKey));
    };
    if let Err(e) = seal::open_with_master(&text, &master) {
        return Ok(explain_open_error(file, &e));
    }
    println!("{}", file_key_text(&text, &master)?);
    hint(&format!(
        "Paste this key in the web viewer (`onopen web`) together with {}. It opens that file only, \
         and only until `onopen show` seals it again.",
        visible(&file.display().to_string())
    ));
    Ok(0)
}

fn run_key_export(file: &Path, yes: bool) -> Result<u8> {
    let Some(master) = machine_key::load()? else {
        bail!("there is no onopen key on this computer yet; `onopen save` creates it");
    };
    if file.exists() {
        bail!("{} already exists; pick a new file name", file.display());
    }
    let home = machine_key::key_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "the onopen key file".into());
    let what = format!(
        "Export key → writes {} with the secret behind every .onopen made on this computer, \
         unprotected. Anyone with it can open those reports, so keep it somewhere only you reach. \
         To restore it, copy it to {home}.",
        visible(&file.display().to_string())
    );
    if !confirm(&what, "Write the backup?", yes, "`onopen key export`")? {
        eprintln!("  Nothing written.");
        return Ok(0);
    }
    machine_key::export_to(file, &master)?;
    println!(
        "  ✓ Key written to {}",
        visible(&file.display().to_string())
    );
    Ok(0)
}

// ---------------------------------------------------------------------------
// .onopen files

/// The biggest `.onopen` file worth reading. A real report is a few hundred
/// kilobytes; anything far past that is not one.
const MAX_REPORT_BYTES: u64 = 64 * 1024 * 1024;

fn read_report_file(file: &Path) -> Result<String> {
    let cannot = || format!("cannot read {}", file.display());
    let meta = std::fs::symlink_metadata(file).with_context(cannot)?;
    // `show` seals the file again in place. Through a link that would swap the
    // link for a file and leave the report itself on the key already given out.
    if meta.file_type().is_symlink() {
        bail!(
            "{} is a link; give the path of the report itself",
            file.display()
        );
    }
    if !meta.is_file() {
        bail!("{} is not a file", file.display());
    }
    if meta.len() > MAX_REPORT_BYTES {
        bail!("{} is too large to be an onopen report", file.display());
    }
    // Bounded in the read as well: the file can grow after it was measured.
    let mut bytes = Vec::new();
    std::fs::File::open(file)
        .and_then(|f| f.take(MAX_REPORT_BYTES + 1).read_to_end(&mut bytes))
        .with_context(cannot)?;
    if bytes.len() as u64 > MAX_REPORT_BYTES {
        bail!("{} is too large to be an onopen report", file.display());
    }
    if bytes.starts_with(b"ONOPEN-REPORT/") {
        // Broken bytes in a stamped report are damage, not another kind of
        // file. The replacement character is no symbol of the alphabet, so the
        // seal refuses it as altered.
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    String::from_utf8(bytes).map_err(|_| anyhow!("{} is not an onopen report", file.display()))
}

/// Tell the person why a report did not open, and return exit code 2.
fn explain_open_error(file: &Path, error: &OpenError) -> u8 {
    let name = visible(&file.display().to_string()).into_owned();
    let color = std::env::var_os("NO_COLOR").is_none() && std::io::stderr().is_terminal();
    let (on, off) = if color {
        ("\x1b[1;97;41m", "\x1b[0m")
    } else {
        ("", "")
    };
    match error {
        OpenError::Altered => eprintln!(
            "\n  {on}⚠ ALTERED{off} — {name} was changed after onopen wrote it.\n  \
             Nothing in it can be trusted, so nothing is shown.\n"
        ),
        OpenError::WrongKey => eprintln!(
            "\n  {name} was not written on this computer: this computer's key does not open it.\n  \
             Open it where it was saved, or in the web viewer with the key `onopen key` printed there.\n"
        ),
        OpenError::NotOnopen => eprintln!("\n  {name} is not an onopen report.\n"),
        OpenError::Unsupported(version) => eprintln!(
            "\n  {name} uses report version {version}, which this onopen cannot read. Update onopen.\n"
        ),
    }
    2
}

/// Seal `doc` again under a fresh file key and replace `file` with it in one
/// step: a temporary file next to it, then a rename. Returns the new text.
fn reseal(file: &Path, doc: &Document, master: &MasterSecret) -> Result<String> {
    let sealed = onopen_file::seal_document(doc, master)?;
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "report.onopen".into());
    let temp = file.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let written = write_new_file(&temp, sealed.as_bytes()).and_then(|()| {
        std::fs::rename(&temp, file).with_context(|| format!("cannot replace {}", file.display()))
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written.map(|()| sealed)
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot write {}", path.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .with_context(|| format!("cannot write {}", path.display()))
}

fn file_key_text(text: &str, master: &MasterSecret) -> Result<String> {
    let header = seal::header_of(text).map_err(|e| anyhow!("{e}"))?;
    Ok(master.file_key(&header.file_id).to_text())
}

fn document_of(scanned: &Scanned) -> Document {
    Document::build(
        &scanned.report,
        &scanned.root,
        &scanned.projects,
        onopen_file::now_rfc3339(),
    )
}

/// Where `onopen save` writes when not told: `<folder>-<date>.onopen` in the
/// current directory, or `-2`, `-3`… after it when that name is taken.
fn default_target(doc: &Document) -> PathBuf {
    let name = doc.default_file_name();
    let first = PathBuf::from(&name);
    if !first.exists() {
        return first;
    }
    let stem = name.trim_end_matches(".onopen");
    (2..)
        .map(|n| PathBuf::from(format!("{stem}-{n}.onopen")))
        .find(|p| !p.exists())
        .expect("some suffix is free")
}

/// Hint, confirm, seal and write. Returns where the file went, or `None` when
/// the person said no.
fn save_document(doc: &Document, output: Option<&Path>, yes: bool) -> Result<Option<PathBuf>> {
    let target = match output {
        Some(path) => {
            if path.exists() {
                bail!("{} already exists; pick a new file name", path.display());
            }
            path.to_path_buf()
        }
        None => default_target(doc),
    };
    let first_key = machine_key::load()?.is_none();
    let shown = visible(&target.display().to_string()).into_owned();
    let mut what = format!(
        "Save → writes {shown}: this report with the lines around each finding, secrets masked, \
         encrypted. Only this computer opens it (`onopen show {shown}`); the web viewer needs the \
         key from `onopen key {shown}`."
    );
    if first_key {
        let home = machine_key::key_path()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        what.push_str(&format!(
            " This first save also creates this computer's key in {home}; `onopen key export` backs it up."
        ));
    }
    if !confirm(&what, "Save it?", yes, "`onopen save`")? {
        eprintln!("  Nothing written.");
        return Ok(None);
    }
    let master = machine_key::load_or_create()?;
    let sealed = onopen_file::seal_document(doc, &master)?;
    write_new_file(&target, sealed.as_bytes())?;
    println!("  ✓ Saved {shown}");
    Ok(Some(target))
}

/// A report view of a saved document, so `onopen show` draws exactly what a
/// scan draws. Kept in the document's order, which is already the report's.
fn report_of(doc: &Document) -> Report {
    let findings = doc
        .findings
        .iter()
        .map(|d| {
            let mut f = Finding::new(
                static_str(&d.rule),
                d.file.clone(),
                d.trigger.clone(),
                d.command.clone(),
                Severity::parse(&d.severity).unwrap_or(Severity::Note),
                static_str(&d.note),
            )
            .at(d.line.map(|line| Position {
                line,
                column: d.column.unwrap_or(1),
            }));
            f.project = d.project.clone();
            // What was read from the full command when the report was saved;
            // the saved command may be masked or cut short.
            f.command_does = d.command_does.clone();
            f
        })
        .collect();
    Report {
        schema_version: report::JSON_SCHEMA_VERSION,
        tool: "onopen",
        version: static_str(&doc.onopen),
        root: doc.root.clone(),
        findings,
        suppressed: Vec::new(),
        unreadable: doc
            .unreadable
            .iter()
            .map(|u| Unreadable::new(u.file.clone(), u.reason.clone()))
            .collect(),
        stale_ignore_lines: Vec::new(),
        summary: Summary {
            immediate: doc.summary.immediate,
            deferred: doc.summary.deferred,
            note: doc.summary.note,
            files_cleared: doc.summary.files_cleared,
            suppressed: doc.summary.suppressed,
            unreadable: doc.summary.unreadable,
        },
    }
}

fn show_options(doc: &Document, explain: bool) -> HumanOptions {
    HumanOptions {
        explain,
        quiet: false,
        // The document counts the clean files but does not name them; the
        // detailed view would list the names, so it gets none.
        cleared: if explain {
            Vec::new()
        } else {
            vec![String::new(); doc.summary.files_cleared]
        },
        show_suppressed: false,
        projects: doc.projects.clone(),
        link_root: None,
        width: report::terminal_width(),
    }
}

/// A `'static` string for a report rebuilt from a document. Known rule ids
/// come from the table; anything else is leaked, which a process that draws
/// one report and exits can afford.
fn static_str(s: &str) -> &'static str {
    if let Some(rule) = onopen::explain::RULES.iter().find(|r| **r == s) {
        return rule;
    }
    Box::leak(s.to_string().into_boxed_str())
}

/// Finding `number` in full, numbered as the report numbers it.
fn why_text(number: usize, report: &Report, doc: &Document, root: Option<&Path>) -> Result<String> {
    let order = report::numbered(report);
    let Some(&index) = number.checked_sub(1).and_then(|i| order.get(i)) else {
        let total = order.len();
        bail!("there is no finding #{number}: this report has {total} (numbered 1 to {total})");
    };
    let finding = doc
        .findings
        .get(index)
        .context("the report and its document disagree")?;
    let links = root.filter(|_| report::links_allowed());
    Ok(report::render_why(
        number,
        finding,
        links,
        report::terminal_width(),
    ))
}

fn web_text(report: Option<&Path>) -> String {
    let suggested = report
        .map(Path::to_path_buf)
        .or_else(newest_report_here)
        .map(|p| visible(&p.display().to_string()).into_owned());
    menu::render_web(suggested.as_deref(), report::links_allowed())
}

/// The most recently written `.onopen` report in the current directory. Only
/// files that start like one count, so a stray `x.onopen` is not suggested.
fn newest_report_here() -> Option<PathBuf> {
    let starts_like_a_report = |path: &Path| {
        use std::io::Read;
        let mut head = [0u8; onopen_file::MAGIC.len() + 1];
        std::fs::File::open(path)
            .and_then(|mut f| f.read_exact(&mut head))
            .is_ok_and(|()| {
                head.starts_with(onopen_file::MAGIC.as_bytes()) && head.ends_with(b"\n")
            })
    };
    std::fs::read_dir(".")
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "onopen"))
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()) && starts_like_a_report(&e.path()))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.file_name())))
        .max()
        .map(|(_, name)| PathBuf::from(name))
}

// ---------------------------------------------------------------------------
// Asking

/// Whether there is a person to ask: stdin and stderr are a terminal.
fn can_ask() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// A grey line on stderr saying what is about to happen or just happened.
fn hint(text: &str) {
    let color = std::env::var_os("NO_COLOR").is_none() && std::io::stderr().is_terminal();
    let (on, off) = if color {
        ("\x1b[90m", "\x1b[0m")
    } else {
        ("", "")
    };
    let width = if std::io::stderr().is_terminal() {
        report::terminal_width().saturating_sub(2)
    } else {
        usize::MAX
    };
    for line in text.lines() {
        // A line with its own deeper indent is there to be copied: keep it whole.
        if line.starts_with("    ") {
            eprintln!("{on}{line}{off}");
            continue;
        }
        for part in report::wrap(line, width) {
            eprintln!("  {on}{part}{off}");
        }
    }
}

/// Say what will happen, then ask y/N. `yes` answers for the person. With no
/// one to ask, refuse rather than guess: `action` names what needed `--yes`.
fn confirm(what: &str, question: &str, yes: bool, action: &str) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    if !can_ask() {
        bail!(
            "{action} writes a file and there is no terminal to ask on first; run it again with --yes"
        );
    }
    eprintln!();
    hint(what);
    eprint!("  {question} [y/N] ");
    std::io::stderr().flush().ok();
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

// ---------------------------------------------------------------------------
// The "what now?" menu

/// What the menu works on.
enum Target<'a> {
    Scan {
        scanned: &'a Scanned,
        ignore_file: Option<&'a Path>,
        /// Built the first time something needs the excerpts.
        doc: Option<Box<Document>>,
        saved: Option<PathBuf>,
    },
    Show {
        file: &'a Path,
        doc: &'a Document,
        report: &'a Report,
        master: &'a MasterSecret,
        sealed: &'a str,
    },
}

struct Session<'a> {
    target: Target<'a>,
}

impl<'a> Session<'a> {
    fn scan(scanned: &'a Scanned, ignore_file: Option<&'a Path>) -> Self {
        Self {
            target: Target::Scan {
                scanned,
                ignore_file,
                doc: None,
                saved: None,
            },
        }
    }

    fn show(
        file: &'a Path,
        doc: &'a Document,
        report: &'a Report,
        master: &'a MasterSecret,
        sealed: &'a str,
    ) -> Self {
        Self {
            target: Target::Show {
                file,
                doc,
                report,
                master,
                sealed,
            },
        }
    }

    fn report(&self) -> &Report {
        match &self.target {
            Target::Scan { scanned, .. } => &scanned.report,
            Target::Show { report, .. } => report,
        }
    }

    fn mode(&self) -> Mode {
        match self.target {
            Target::Scan { .. } => Mode::Scan,
            Target::Show { .. } => Mode::Show,
        }
    }

    /// Ask until the person quits. Errors from an action are shown and the
    /// menu carries on: they do not change what the scan found.
    fn run(&mut self) -> Result<()> {
        let stdin = std::io::stdin();
        loop {
            let count = self.report().findings.len();
            let (keys, help) = menu::menu_lines(count, self.mode());
            let color = report::use_color();
            let (dim, bold, off) = if color {
                ("\x1b[90m", "\x1b[1m", "\x1b[0m")
            } else {
                ("", "", "")
            };
            let width = report::terminal_width();
            // Two spaces part the keys; break there, never inside one.
            let mut column = "  What now?".len();
            print!("  {bold}What now?{off}");
            for key in keys.split("  ") {
                if column + 2 + key.len() > width {
                    print!("\n           ");
                    column = "           ".len();
                }
                print!("  {key}");
                column += 2 + key.len();
            }
            println!();
            for part in report::wrap(&help, width.saturating_sub(2)) {
                println!("  {dim}{part}{off}");
            }
            print!("  › ");
            std::io::stdout().flush().ok();

            let mut line = String::new();
            if stdin.lock().read_line(&mut line)? == 0 {
                println!();
                return Ok(());
            }
            let choice = menu::parse_choice(&line, count, self.mode());
            let result = match choice {
                Choice::Quit => return Ok(()),
                Choice::Unknown => {
                    println!("  {dim}Type one of the keys above, then Enter.{off}\n");
                    Ok(())
                }
                choice => self.act(choice),
            };
            if let Err(e) = result {
                eprintln!("onopen: {}", visible(&format!("{e:#}")));
            }
            println!();
        }
    }

    fn act(&mut self, choice: Choice) -> Result<()> {
        match choice {
            Choice::See(n) => {
                let text = self.why(n)?;
                print!("{text}");
            }
            Choice::All => match &self.target {
                Target::Scan { scanned, .. } => {
                    let opts = human_options(scanned, true, false, false);
                    print!("{}", report::render_human(&scanned.report, &opts));
                }
                Target::Show { doc, report, .. } => {
                    print!("{}", report::render_human(report, &show_options(doc, true)));
                }
            },
            Choice::Save => {
                if let Target::Scan {
                    scanned,
                    doc,
                    saved,
                    ..
                } = &mut self.target
                {
                    let doc = doc.get_or_insert_with(|| Box::new(document_of(scanned)));
                    if let Some(path) = save_document(doc, None, false)? {
                        *saved = Some(path);
                    }
                }
            }
            Choice::Silence => self.silence()?,
            Choice::Key => {
                if let Target::Show {
                    master,
                    sealed,
                    file,
                    ..
                } = &self.target
                {
                    println!("\n  {}", file_key_text(sealed, master)?);
                    hint(&format!(
                        "Paste it in the web viewer with {}. It opens that file only.",
                        visible(&file.display().to_string())
                    ));
                }
            }
            Choice::Web => {
                let file = match &self.target {
                    Target::Scan { saved, .. } => saved.clone(),
                    Target::Show { file, .. } => Some(file.to_path_buf()),
                };
                print!("{}", web_text(file.as_deref()));
            }
            Choice::Quit | Choice::Unknown => {}
        }
        Ok(())
    }

    fn why(&mut self, n: usize) -> Result<String> {
        match &mut self.target {
            Target::Scan { scanned, doc, .. } => {
                let doc = doc.get_or_insert_with(|| Box::new(document_of(scanned)));
                why_text(n, &scanned.report, doc, Some(&scanned.root))
            }
            Target::Show { doc, report, .. } => why_text(n, report, doc, None),
        }
    }

    /// Ask which finding, say exactly which line goes where, confirm, append.
    fn silence(&mut self) -> Result<()> {
        let Target::Scan {
            scanned,
            ignore_file,
            ..
        } = &self.target
        else {
            return Ok(());
        };
        let report = &scanned.report;
        let order = report::numbered(report);
        print!("  Silence which number? (1-{}) ", order.len());
        std::io::stdout().flush().ok();
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer)?;
        let Some(&index) = answer
            .trim()
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|i| order.get(i))
        else {
            println!("  Nothing silenced.");
            return Ok(());
        };
        let finding = &report.findings[index];
        let Some(line) = suppress::ignore_line(finding, "silenced with onopen") else {
            bail!(
                "{} cannot be written as an .onopenignore pattern; add the line by hand",
                visible(&finding.file)
            );
        };
        let path = match ignore_file {
            Some(p) => p.to_path_buf(),
            None => scanned.root.join(suppress::DEFAULT_IGNORE_FILE),
        };
        // Appending through a link would write wherever the repository
        // pointed it; only a plain file, or none yet, is written to.
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if !meta.file_type().is_file() => {
                bail!("{} is not a plain file; not writing to it", path.display())
            }
            _ => {}
        }
        let plain = path.display().to_string();
        let shown = visible(plain.trim_start_matches(r"\\?\")).into_owned();
        let what = format!(
            "Silence → adds this line to {shown}:\n    {}\n  Future scans hide this finding and still count it as silenced. Nothing else changes.",
            visible(&line)
        );
        if !confirm(&what, "Add it?", false, "silencing")? {
            println!("  Nothing written.");
            return Ok(());
        }
        let existing = std::fs::read(&path).unwrap_or_default();
        let mut text = String::new();
        if !existing.is_empty() && !existing.ends_with(b"\n") {
            text.push('\n');
        }
        text.push_str(&line);
        text.push('\n');
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("cannot write {}", path.display()))?;
        f.write_all(text.as_bytes())
            .with_context(|| format!("cannot write {}", path.display()))?;
        println!("  ✓ Added to {shown}. Run onopen again to see the report without it.");
        Ok(())
    }
}

/// Prefer what the user typed; fall back to the resolved path, stripped of the
/// Windows verbatim prefix that `canonicalize` adds.
fn display_path(given: &Path, resolved: &Path) -> String {
    let given = given.to_string_lossy();
    if given != "." {
        return given.replace('\\', "/");
    }
    resolved
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('\\', "/")
}
