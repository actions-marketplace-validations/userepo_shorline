//! `shorline`: finds quantum-vulnerable cryptography in code and writes a
//! CycloneDX CBOM and a SARIF file.
//!
//! This crate parses the arguments, walks the tree, runs the Java analyzer
//! over each `.java` file, reads each `pom.xml` and Gradle build file for
//! the crypto libraries it declares, hands the findings to the writers, and
//! turns the outcome into the exit code: 0 when the scan passes, 1 when the
//! build gate fails it, 2 on an error.
//!
//! The scan uses one thread per logical CPU. `RAYON_NUM_THREADS` sets
//! another number; the output is the same on any number.

mod baseline;
mod escape;
mod report;
mod sarif;

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Context;
use clap::{Args, Parser, Subcommand, ValueEnum};
use rayon::prelude::*;
use shorline_cbom::{BomOptions, write_cyclonedx_json};
use shorline_core::{Exclude, Finding, Verdict};
use shorline_java::{
    Analyzer, ClassFile, ClassFiles, DeclarationIndex, Declarations, GradleAnalyzer, GradleError,
    GradleFile, MAX_BUILD_FILE_BYTES, MavenAnalyzer, Pom, PomError, Scan, ScanError, Sought,
    is_gradle_file, is_pom,
};

use crate::baseline::{Baseline, NewUse};
use crate::escape::{printable, printable_json};
use crate::report::{NOTHING_NEW, Report, Run, counted, describe_new_use, gone_uses};
use crate::sarif::{MAX_RESULTS, path_in_repository, sarif};

#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a directory for cryptography and print a table of what needs
    /// attention.
    ///
    /// Exits with 0 when the scan passes, 1 when --fail-on or
    /// --fail-on-skipped fails it, and 2 on an error.
    Scan(ScanArgs),
}

#[derive(Args)]
struct ScanArgs {
    /// The directory to scan.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Write a CycloneDX 1.6 CBOM to this file; `-` writes it to standard
    /// output in place of the table.
    #[arg(long, value_name = "FILE")]
    cbom: Option<PathBuf>,
    /// Write the calls that need attention as SARIF 2.1.0 to this file, for
    /// GitHub code scanning; `-` writes it to standard output in place of
    /// the table. Paths in it start at the root of the git repository.
    #[arg(long, value_name = "FILE")]
    sarif: Option<PathBuf>,
    /// Write the table as Markdown to this file; `-` writes it to standard
    /// output in place of the table.
    #[arg(long, value_name = "FILE")]
    markdown: Option<PathBuf>,
    /// Leave out what is found in paths that match this pattern, written
    /// as in a .gitignore file, such as `**/src/test/`. May be repeated.
    #[arg(long, value_name = "PATTERN")]
    exclude: Vec<String>,
    /// Exit with 1 when a call has this verdict or a worse one.
    #[arg(long, value_name = "VERDICT")]
    fail_on: Option<FailOn>,
    /// Exit with 1 when a file or directory could not be read, or a Java
    /// file has syntax errors.
    #[arg(long)]
    fail_on_skipped: bool,
    /// With --fail-on, fail only on uses that this CBOM, from an earlier
    /// scan of the same directory, does not list: more calls of an
    /// algorithm through one API in one file than it has, or a call it
    /// lists with a milder verdict. Lines do not count, so code that moves
    /// within its file is not new.
    #[arg(long, value_name = "FILE", requires = "fail_on")]
    baseline: Option<PathBuf>,
}

/// The least urgent verdict that fails the build, by its name in the CBOM.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOn {
    /// RSA, elliptic curves, DH and the like, and all that is weak now
    QuantumVulnerable,
    /// MD5, SHA-1, DES, short keys, TLS 1.1 and the like
    WeakNow,
}

impl FailOn {
    /// The least urgent verdict that fails, its name as an option value,
    /// and the verdicts that fail, in words.
    fn words(self) -> (Verdict, &'static str, &'static str) {
        match self {
            Self::QuantumVulnerable => (
                Verdict::QuantumVulnerable,
                "quantum-vulnerable",
                "quantum-vulnerable or weak-now",
            ),
            Self::WeakNow => (Verdict::WeakNow, "weak-now", "weak-now"),
        }
    }
}

/// The most places with new uses the scan names on standard error.
const MAX_NEW_USES_LOGGED: usize = 100;

/// How a scan that ran to its end went.
enum Outcome {
    Passed,
    /// The build gate failed it.
    Failed,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Scan(args) => run_scan(&args),
    };
    match result {
        Ok(Outcome::Passed) => ExitCode::SUCCESS,
        Ok(Outcome::Failed) => ExitCode::from(1),
        Err(e) => {
            log(&format!("error: {e:#}"));
            ExitCode::from(2)
        }
    }
}

/// Prints a line to standard error. It may hold names from the scanned tree.
///
/// A line that cannot be written is dropped: a reader that stops early, as
/// in `2>&1 | head`, must not stop the scan or change its exit code.
fn log(line: &str) {
    let line = format!("{}\n", printable(line));
    let _ = io::stderr().write_all(line.as_bytes());
}

fn warn(message: &str) {
    log(&format!("warning: {message}"));
}

fn run_scan(args: &ScanArgs) -> anyhow::Result<Outcome> {
    let path = args.path.as_path();
    check_targets(args)?;
    let exclude = Exclude::new(&args.exclude).context("reading --exclude")?;
    // Read first, so a baseline that cannot be read stops the run before
    // the scan, and an output may replace it.
    let baseline = args.baseline.as_deref().map(read_baseline).transpose()?;
    let listing = shorline_core::walk(path)?;
    let mut skipped_entries = 0_usize;
    for entry in &listing.skipped {
        // The error does not say what the entry is. Nearly always it is a
        // directory.
        let entry_path = entry.path.as_deref();
        if !entry_path.is_some_and(|path| exclude.matches_dir(path)) {
            warn(&format!("skipped {}", entry.reason));
            skipped_entries = skipped_entries.saturating_add(1);
        }
    }
    let mut scan = scan_tree(path, &listing.files, &exclude)?;
    scan.skipped = scan.skipped.saturating_add(skipped_entries);
    if scan.scanned == 0 {
        warn(&format!(
            "no Java or build file was scanned in {}",
            path.display()
        ));
    }

    let options = BomOptions::stamped(component_name(path))?;
    let report = Report::new(&scan.findings, &options.policy);
    let (new_uses, headroom) = match (&baseline, args.fail_on) {
        (Some(baseline), Some(fail_on)) => {
            let threshold = fail_on.words().0;
            (
                baseline.new_uses(&scan.findings, &options.policy, threshold),
                Some(baseline.headroom(&scan.findings, &options.policy, threshold, &exclude)),
            )
        }
        _ => (Vec::new(), None),
    };
    let failures = failures(args, &report, &scan, &new_uses);
    let run = Run {
        scanned: scan.scanned,
        skipped: scan.skipped,
        failures: &failures,
        new_uses: &new_uses,
        headroom,
    };

    // Every document is complete before the first output is opened, so a
    // scan that cannot finish leaves the files of an earlier run as they
    // were. One the gate fails still writes them all.
    let mut outputs = Vec::new();
    if let Some(target) = &args.cbom {
        let mut document = Vec::new();
        write_cyclonedx_json(&scan.findings, &options, &mut document)?;
        let document = String::from_utf8(document).context("writing the CBOM")?;
        outputs.push((target, printable_json(&document)));
    }
    if let Some(target) = &args.sarif {
        let prefix = path_in_repository(path);
        let written = sarif(&scan.findings, &options.policy, &prefix, MAX_RESULTS)
            .context("writing the SARIF file")?;
        if written.dropped > 0 {
            warn(&format!(
                "the SARIF file holds the {MAX_RESULTS} most urgent results, the most GitHub \
                 takes; {} more are left out",
                written.dropped
            ));
        }
        outputs.push((target, printable_json(&written.document)));
    }
    if let Some(target) = &args.markdown {
        outputs.push((target, report.markdown(&run)));
    }
    for (target, document) in &outputs {
        // Once the first file exists, any other name for it can be told.
        check_targets(args)?;
        if is_stdout(target) {
            io::stdout()
                .lock()
                .write_all(document.as_bytes())
                .context("writing to standard output")?;
        } else {
            fs::write(target, document).with_context(|| format!("writing {}", target.display()))?;
        }
    }
    if !outputs.iter().any(|(target, _)| is_stdout(target)) {
        print_table(&report.table(&run))?;
    }

    log(&format!(
        "files scanned: {}, skipped: {}, findings: {}",
        scan.scanned,
        scan.skipped,
        scan.findings.len()
    ));
    log_baseline(&run);
    for failure in &failures {
        log(&format!("failed: {failure}"));
    }
    Ok(if failures.is_empty() {
        Outcome::Passed
    } else {
        Outcome::Failed
    })
}

/// Says on standard error what the baseline made of the scan: the first
/// places with new uses, or that there are none, and the uses it lists that
/// the code no longer has.
fn log_baseline(run: &Run<'_>) {
    for new_use in run.new_uses.iter().take(MAX_NEW_USES_LOGGED) {
        log(&format!(
            "new since the baseline: {}",
            describe_new_use(new_use, str::to_owned)
        ));
    }
    let hidden = run.new_uses.len().saturating_sub(MAX_NEW_USES_LOGGED);
    if hidden > 0 {
        log(&format!(
            "new since the baseline: {} not shown",
            counted(hidden, "more place", "more places")
        ));
    }
    if run.headroom.is_some() && run.new_uses.is_empty() {
        log(&NOTHING_NEW.to_lowercase());
    }
    if let Some(gone) = run.headroom.and_then(gone_uses) {
        log(&gone.to_lowercase());
    }
}

/// Reads the baseline at `path`, with a warning when another version of
/// Shorline wrote it.
fn read_baseline(path: &Path) -> anyhow::Result<Baseline> {
    let baseline = Baseline::read(path)?;
    let ours = env!("CARGO_PKG_VERSION");
    if baseline.version.as_deref() != Some(ours) {
        warn(&format!(
            "the baseline is from Shorline {}, not {ours}: a call read only now, a name that \
             changed or a verdict that got worse makes an old use new, so look at what is new, \
             then write the baseline again",
            baseline
                .version
                .as_deref()
                .unwrap_or("of an unknown version")
        ));
    }
    Ok(baseline)
}

/// Fails when two of the output options would write to the same place, by
/// the same name or, for a file that exists, by two. So does `--sarif` or
/// `--markdown` on the baseline; `--cbom` may replace it.
fn check_targets(args: &ScanArgs) -> anyhow::Result<()> {
    let targets: Vec<(&str, &PathBuf)> = [
        ("--cbom", &args.cbom),
        ("--sarif", &args.sarif),
        ("--markdown", &args.markdown),
    ]
    .into_iter()
    .filter_map(|(option, target)| Some((option, target.as_ref()?)))
    .collect();
    for (index, (first_option, first)) in targets.iter().enumerate() {
        for (second_option, second) in targets.iter().skip(index.saturating_add(1)) {
            let to_stdout = is_stdout(first) || is_stdout(second);
            anyhow::ensure!(
                first != second && (to_stdout || !one_file(first, second)),
                "{first_option} and {second_option} would both write to {}",
                if to_stdout {
                    "standard output".to_owned()
                } else {
                    second.display().to_string()
                }
            );
        }
    }
    if let Some(baseline) = &args.baseline {
        for (option, target) in [("--sarif", &args.sarif), ("--markdown", &args.markdown)] {
            let Some(target) = target else { continue };
            anyhow::ensure!(
                is_stdout(target) || (target != baseline && !one_file(target, baseline)),
                "{option} would write over the baseline {}",
                baseline.display()
            );
        }
    }
    Ok(())
}

/// Whether two paths name one file that exists.
fn one_file(first: &Path, second: &Path) -> bool {
    match (first.canonicalize(), second.canonicalize()) {
        (Ok(first), Ok(second)) => first == second,
        _ => false,
    }
}

/// Why the build gate fails the scan; empty when it passes or is off.
///
/// With a baseline, `new_uses` holds the uses it does not list, or lists
/// with a milder verdict, and only those fail.
fn failures(args: &ScanArgs, report: &Report, scan: &TreeScan, new_uses: &[NewUse]) -> Vec<String> {
    let mut failures = Vec::new();
    if let Some(fail_on) = args.fail_on {
        let (threshold, name, verdicts) = fail_on.words();
        let (uses, new, baseline) = if args.baseline.is_some() {
            let new = new_uses
                .iter()
                .fold(0_usize, |sum, new_use| sum.saturating_add(new_use.count()));
            (new, "new ", ", --baseline")
        } else {
            (report.uses_at_least(threshold), "", "")
        };
        if uses > 0 {
            let uses = counted(
                uses,
                &format!("{new}{verdicts} use"),
                &format!("{new}{verdicts} uses"),
            );
            failures.push(format!("{uses} (--fail-on {name}{baseline})"));
        }
    }
    if args.fail_on_skipped {
        for (count, one, many) in [
            (
                scan.skipped,
                "file or directory skipped",
                "files or directories skipped",
            ),
            (
                scan.malformed,
                "Java file with syntax errors",
                "Java files with syntax errors",
            ),
        ] {
            if count > 0 {
                let entries = counted(count, one, many);
                failures.push(format!("{entries} (--fail-on-skipped)"));
            }
        }
    }
    failures
}

/// Whether an output option names standard output, as `-`.
fn is_stdout(target: &Path) -> bool {
    target == Path::new("-")
}

/// Prints the table. A reader that stops early, as `head` does, has seen
/// what it wanted: that is no error.
fn print_table(table: &str) -> anyhow::Result<()> {
    match io::stdout().lock().write_all(table.as_bytes()) {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => {
            Err(error).context("writing the table")
        }
        _ => Ok(()),
    }
}

/// What the analyzers made of a tree's files.
struct TreeScan {
    /// The `.java`, `pom.xml` and Gradle files read and scanned, apart from
    /// those the user excludes.
    scanned: usize,
    /// The files that could not be read, or are no build file Shorline can
    /// read, again apart from those.
    skipped: usize,
    /// How many of `scanned` are Java files with syntax errors, which may
    /// hide what is in them.
    malformed: usize,
    findings: Vec<Finding>,
}

/// What one file gave.
enum FileScan {
    /// A `.java` file, read and scanned. Boxed: it holds what the file
    /// declares too, and most outcomes hold little.
    Java(Box<Scan>),
    /// A `pom.xml`, read. Boxed for the same reason.
    Pom(Box<Pom>),
    /// A Gradle file, read. Boxed for the same reason.
    Gradle(Box<GradleFile>),
    /// A build file that is too large, or cannot be read as one: why.
    BadBuildFile(String),
    /// The file could not be read.
    Unreadable(io::Error),
    /// A `.java` file that takes too long to parse: why, in words.
    TooSlow(String),
    /// A `.java` file that `--exclude` matches. It is not scanned: it could
    /// give no findings, and parsing it takes time.
    Excluded,
}

/// The analyzers of one scan.
struct Analyzers {
    java: Analyzer,
    maven: MavenAnalyzer,
    gradle: GradleAnalyzer,
}

/// Runs the analyzers over the `.java`, `pom.xml` and Gradle files among
/// `files`, which are relative to `root`.
///
/// Files are read in parallel, one thread per logical CPU. What each gives
/// comes back in the order of `files`, so warnings print in path order and
/// findings keep that order on every run, whatever the scheduling. The
/// findings of the build files come after those of the Java files, POMs
/// before Gradle files: a build file's versions may come from another
/// build file, so they are worked out once every build file is read.
///
/// A file that cannot be read is skipped with a warning, as the walk does
/// for a directory it cannot enter. So is a build file that cannot be read
/// as one, a Java file that takes too long to parse, and the part of a
/// Java file that does not parse: the rest is still scanned. A Gradle file
/// that is skipped is still known to be there, so the other Gradle files
/// take no value past it.
///
/// A build file that `exclude` matches is read all the same, since it may
/// hold a version another one uses. A Java file it matches is read only
/// when it is named like a class Shorline looks for, since it may declare
/// the class that its neighbors mean by that name, or when it may declare
/// a constant that a scanned file uses. Neither gives findings or warnings,
/// and neither is counted.
fn scan_tree(root: &Path, files: &[PathBuf], exclude: &Exclude) -> anyhow::Result<TreeScan> {
    let analyzers = Analyzers {
        java: Analyzer::new().context("loading the Java rules")?,
        maven: MavenAnalyzer::new().context("loading the library table")?,
        gradle: GradleAnalyzer::new().context("loading the library table")?,
    };
    let wanted: Vec<&PathBuf> = files
        .iter()
        .filter(|file| is_java(file) || is_pom(file) || is_gradle_file(file))
        .collect();
    let outcomes = scan_each(root, &analyzers, &wanted, exclude);

    let mut scanned = 0_usize;
    let mut skipped = 0_usize;
    let mut malformed = 0_usize;
    let mut findings = Vec::new();
    let mut poms = Vec::new();
    let mut gradle_files = Vec::new();
    for (file, outcome) in wanted.iter().zip(outcomes) {
        let outcome = outcome.with_context(|| format!("scanning {}", file.display()))?;
        let excluded = exclude.matches_file(file);
        let count = usize::from(!excluded);
        let mut skip = |error: String| {
            if !excluded {
                warn(&format!("skipped {}: {error}", file.display()));
            }
            skipped = skipped.saturating_add(count);
            gradle_files.extend(is_gradle_file(file).then(|| GradleFile::unread(file)));
        };
        match outcome {
            FileScan::Unreadable(error) => skip(error.to_string()),
            FileScan::BadBuildFile(error) | FileScan::TooSlow(error) => skip(error),
            FileScan::Excluded => {}
            FileScan::Java(scan) => {
                if scan.syntax_errors && !excluded {
                    warn(&format!(
                        "{} has syntax errors; findings in it may be incomplete",
                        file.display()
                    ));
                    malformed = malformed.saturating_add(1);
                }
                scanned = scanned.saturating_add(count);
                findings.extend(scan.findings);
            }
            FileScan::Pom(pom) => {
                scanned = scanned.saturating_add(count);
                poms.push(*pom);
            }
            FileScan::Gradle(gradle) => {
                scanned = scanned.saturating_add(count);
                gradle_files.push(*gradle);
            }
        }
    }
    findings.extend(analyzers.maven.findings(&poms));
    findings.extend(analyzers.gradle.findings(&gradle_files));
    findings.retain(|finding| !exclude.matches_file(&finding.location.path));
    Ok(TreeScan {
        scanned,
        skipped,
        malformed,
        findings,
    })
}

/// Reads and scans each of `files`, with the outcomes in the order of
/// `files`. A Java file that `exclude` matches is not scanned.
///
/// The classes of the tree that can hide one Shorline looks for come
/// first, since the scan of each Java file needs them. The constants that
/// files read from one another come last, once every file is scanned.
fn scan_each(
    root: &Path,
    analyzers: &Analyzers,
    files: &[&PathBuf],
    exclude: &Exclude,
) -> Vec<Result<FileScan, ScanError>> {
    let class_file = |file: &&PathBuf| {
        is_java(file)
            .then(|| {
                analyzers
                    .java
                    .class_file(file, || fs::read(root.join(file)))
            })
            .flatten()
    };
    let scan = |file: &&PathBuf, class_files: &ClassFiles| {
        let path = root.join(file);
        if is_pom(file) || is_gradle_file(file) {
            let source = match read_at_most(&path, MAX_BUILD_FILE_BYTES) {
                Ok(source) => source,
                Err(error) => return Ok(FileScan::Unreadable(error)),
            };
            let outcome = if is_pom(file) {
                Pom::parse(file, &source)
                    .map(|pom| FileScan::Pom(Box::new(pom)))
                    .map_err(|error: PomError| error.to_string())
            } else {
                analyzers
                    .gradle
                    .read(file, &source)
                    .map(|gradle| FileScan::Gradle(Box::new(gradle)))
                    .map_err(|error: GradleError| error.to_string())
            };
            return Ok(outcome.unwrap_or_else(FileScan::BadBuildFile));
        }
        if exclude.matches_file(file) {
            return Ok(FileScan::Excluded);
        }
        match fs::read(path) {
            Ok(source) => java_outcome(analyzers.java.scan(file, &source, class_files)),
            Err(error) => Ok(FileScan::Unreadable(error)),
        }
    };
    let workers = Workers::start();
    let found: Vec<Option<ClassFile>> = workers.map(files, class_file);
    let class_files: ClassFiles = found.into_iter().flatten().collect();
    let mut outcomes = workers.map(files, |file| scan(file, &class_files));
    read_constants(
        root,
        &analyzers.java,
        files,
        &class_files,
        &workers,
        &mut outcomes,
    );
    outcomes
}

/// The threads that share the work on the files, one per logical CPU.
///
/// Where the system will not start them, as under a limit on processes, the
/// calling thread does all of it: slower, with the same result.
struct Workers(Option<rayon::ThreadPool>);

impl Workers {
    fn start() -> Self {
        Self(rayon::ThreadPoolBuilder::new().build().ok())
    }

    /// What `work` gives for each of `items`, in their order.
    fn map<T: Sync, R: Send>(&self, items: &[T], work: impl Fn(&T) -> R + Sync + Send) -> Vec<R> {
        match &self.0 {
            Some(pool) => pool.install(|| items.par_iter().map(work).collect()),
            None => items.iter().map(work).collect(),
        }
    }
}

/// The most times the files that `--exclude` matches are gone through for
/// what scanned files use. A constant found in one can be declared with the
/// name of a constant in the next; real code does that once or twice.
const MAX_EXCLUDED_ROUNDS: usize = 8;

/// Puts the constants that files of the tree declare into the findings of
/// the files that use them.
///
/// `outcomes` holds the first scan of each of `files`. What those declare
/// goes into an index, and each file that looked for something the index has
/// is scanned again with it. Few files are: one is only when a call Shorline
/// matches takes a name the file does not show.
///
/// A file that `--exclude` matches is not scanned, but it can declare such a
/// constant too. So each is searched for the names still sought, and only
/// one that has any is parsed.
fn read_constants(
    root: &Path,
    analyzer: &Analyzer,
    files: &[&PathBuf],
    class_files: &ClassFiles,
    workers: &Workers,
    outcomes: &mut [Result<FileScan, ScanError>],
) {
    let mut index = DeclarationIndex::default();
    index.add(outcomes.iter_mut().filter_map(|outcome| match outcome {
        Ok(FileScan::Java(scan)) => Some(std::mem::take(&mut scan.declarations)),
        _ => None,
    }));
    let mut excluded: Vec<&PathBuf> = files
        .iter()
        .zip(&*outcomes)
        .filter(|(_, outcome)| matches!(outcome, Ok(FileScan::Excluded)))
        .map(|(file, _)| *file)
        .collect();
    let mut looked_for = Sought::default();
    for round in 0..=MAX_EXCLUDED_ROUNDS {
        let mut again: Vec<(&PathBuf, &mut Box<Scan>)> = files
            .iter()
            .zip(&mut *outcomes)
            .filter_map(|(file, outcome)| match outcome {
                Ok(FileScan::Java(scan)) if index.answers(file, &scan.sought) => {
                    Some((*file, scan))
                }
                _ => None,
            })
            .collect();
        let rescans = workers.map(&again, |(file, _)| {
            let source = fs::read(root.join(file)).ok()?;
            analyzer.rescan(file, &source, class_files, &index).ok()
        });
        for ((_, scan), rescan) in again.iter_mut().zip(rescans) {
            // A file that is gone by now, or that takes too long only this
            // time, keeps what its first scan gave.
            if let Some(rescan) = rescan {
                ***scan = rescan;
            }
        }

        let mut sought = Sought::default();
        for outcome in &*outcomes {
            if let Ok(FileScan::Java(scan)) = outcome {
                sought.merge(&scan.sought);
            }
        }
        let new = sought.since(&looked_for);
        if excluded.is_empty() || new.is_empty() || round == MAX_EXCLUDED_ROUNDS {
            return;
        }
        let read: Vec<Option<Declarations>> = workers.map(&excluded, |file| {
            analyzer.declarations(file, &new, || fs::read(root.join(file)))
        });
        let mut found = Vec::new();
        let mut rest = Vec::new();
        for (file, declarations) in excluded.into_iter().zip(read) {
            match declarations {
                Some(declarations) => found.push(declarations),
                None => rest.push(file),
            }
        }
        if found.is_empty() {
            return;
        }
        index.add(found);
        excluded = rest;
        looked_for = sought;
    }
}

/// What the scan of one Java file gave. One file that takes too long to
/// parse does not stop the others; any other error is Shorline's own.
fn java_outcome(scan: Result<Scan, ScanError>) -> Result<FileScan, ScanError> {
    match scan {
        Err(error @ ScanError::TooSlow) => Ok(FileScan::TooSlow(error.to_string())),
        scan => scan.map(|scan| FileScan::Java(Box::new(scan))),
    }
}

/// The file at `path`, read up to one byte past `limit`: enough for the
/// reader to tell that the file is over the limit, without reading all of
/// a huge one.
fn read_at_most(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut source = Vec::new();
    File::open(path)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut source)?;
    Ok(source)
}

fn is_java(file: &Path) -> bool {
    file.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("java"))
}

/// The scanned directory's own name, which names the application in the document.
fn component_name(path: &Path) -> String {
    path.canonicalize()
        .ok()
        .and_then(|full| {
            full.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "application".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_java_file_that_takes_too_long_is_skipped_and_stops_nothing() {
        assert!(matches!(
            java_outcome(Err(ScanError::TooSlow)),
            Ok(FileScan::TooSlow(_))
        ));
        assert!(matches!(
            java_outcome(Err(ScanError::NoTree)),
            Err(ScanError::NoTree)
        ));
    }

    #[test]
    fn an_excluded_java_file_is_not_read_and_an_excluded_build_file_is() {
        let analyzers = Analyzers {
            java: Analyzer::new().unwrap(),
            maven: MavenAnalyzer::new().unwrap(),
            gradle: GradleAnalyzer::new().unwrap(),
        };
        // No file is there, so each one that is read fails to open.
        let root = Path::new("no-such-directory");
        let files = ["out/Keys.java", "Keys.java", "out/pom.xml"].map(PathBuf::from);
        let files: Vec<&PathBuf> = files.iter().collect();
        let exclude = Exclude::new(["out/"]).unwrap();

        let outcomes = scan_each(root, &analyzers, &files, &exclude);

        assert!(matches!(
            outcomes.as_slice(),
            [
                Ok(FileScan::Excluded),
                Ok(FileScan::Unreadable(_)),
                Ok(FileScan::Unreadable(_))
            ]
        ));
    }
}
