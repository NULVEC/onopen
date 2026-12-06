//! Command-line front end for the `onopen` library.

use anyhow::{Context, Result};
use clap::Parser;
use onopen::progress::Bar;
use onopen::report::{self, HumanOptions, Report};
use onopen::{ScanOptions, scan_with_progress, scanner_ids};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "onopen",
    version,
    about = "See what runs when you open a repository.",
    long_about = "onopen inspects the configuration files in a repository and reports \
every path that would execute a command — a VS Code task set to run on folder open, \
an agent hook, an MCP server, an install script, a git hook.\n\n\
It only reads and parses. It never executes what it finds."
)]
struct Cli {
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

    /// List the findings an ignore file silenced, and the line that did it
    #[arg(long)]
    show_suppressed: bool,

    /// Do not draw the loading bar on stderr (it only appears on a terminal anyway)
    #[arg(long)]
    no_progress: bool,

    /// List the available scanners and exit
    #[arg(long)]
    list_scanners: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    if cli.list_scanners {
        for id in scanner_ids() {
            println!("{id}");
        }
        return ExitCode::SUCCESS;
    }

    match run(&cli) {
        Ok(outcome) => {
            if outcome.incomplete {
                // A scan that could not read part of the repository has not
                // answered the question it was asked. Reporting that as either
                // clean or as an ordinary finding would overstate what it knows.
                ExitCode::from(2)
            } else if outcome.immediate && !cli.no_fail {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            // Error text can quote paths and ignore-file lines from the
            // repository; it reaches the same terminal the report does.
            eprintln!("onopen: {}", onopen::visible::visible(&format!("{e:#}")));
            ExitCode::from(2)
        }
    }
}

/// What a finished run means for the exit code.
struct Outcome {
    /// Something in the repository runs on its own.
    immediate: bool,
    /// Part of what the scan was asked to read came back unreadable, so the
    /// answer is partial.
    incomplete: bool,
}

fn run(cli: &Cli) -> Result<Outcome> {
    let root = cli
        .path
        .canonicalize()
        .with_context(|| format!("cannot read {}", cli.path.display()))?;

    let opts = ScanOptions {
        only: cli.only.clone(),
        skip: cli.skip.clone(),
        max_depth: cli.depth,
        ignore_file: cli.ignore_file.clone(),
    };
    // Only for the human view, and only on a terminal: machine output and
    // redirected stderr never see it.
    let mut bar = Bar::for_stderr(
        !(cli.json || cli.sarif || cli.no_progress),
        report::terminal_width(),
    );
    let scanned = scan_with_progress(&root, &opts, &mut |event| bar.update(event));
    bar.finish();
    let mut unit = scanned?;

    let cleared = std::mem::take(&mut unit.cleared);
    let projects = std::mem::take(&mut unit.projects);
    let report = Report::build(display_path(&cli.path, &root), unit);

    if cli.sarif {
        println!("{}", onopen::sarif::render(&report));
    } else if cli.json {
        println!("{}", report::render_json(&report));
    } else {
        let opts = HumanOptions {
            explain: cli.explain,
            quiet: cli.quiet,
            cleared,
            show_suppressed: cli.show_suppressed,
            projects,
            link_root: report::links_allowed().then(|| root.clone()),
            width: report::terminal_width(),
        };
        print!("{}", report::render_human(&report, &opts));
    }

    Ok(Outcome {
        immediate: report.should_fail(),
        incomplete: report.is_incomplete(),
    })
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
