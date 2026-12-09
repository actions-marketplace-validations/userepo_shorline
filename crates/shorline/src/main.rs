//! `shorline`: finds quantum-vulnerable cryptography in code and writes a CycloneDX CBOM.
//!
//! This crate parses the arguments, walks the tree, runs the Java analyzer
//! over each `.java` file, reads each `pom.xml` and Gradle build file for
//! the crypto libraries it declares, hands the findings to the writer, and
//! turns the outcome into the exit code.
//!
//! The scan uses one thread per logical CPU. `RAYON_NUM_THREADS` sets
//! another number; the output is the same on any number.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Context;
use clap::{Parser, Subcommand};
use rayon::prelude::*;
use shorline_cbom::{BomOptions, write_cyclonedx_json};
use shorline_core::Finding;
use shorline_java::{
    Analyzer, GradleAnalyzer, GradleError, GradleFile, MAX_BUILD_FILE_BYTES, MavenAnalyzer, Pom,
    PomError, Scan, ScanError, is_gradle_file, is_pom,
};

#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a directory and write a CycloneDX 1.6 CBOM.
    Scan {
        /// The directory to scan.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Write the CBOM to this file instead of standard output.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Scan { path, output } => run_scan(&path, output.as_deref()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn run_scan(path: &Path, output: Option<&Path>) -> anyhow::Result<()> {
    let listing = shorline_core::walk(path)?;
    for skipped in &listing.skipped {
        eprintln!("warning: skipped {skipped}");
    }
    let TreeScan {
        scanned,
        unreadable,
        findings,
    } = scan_tree(path, &listing.files)?;
    let skipped = listing.skipped.len().saturating_add(unreadable);

    // The document is complete before the output is opened, so a scan that
    // fails leaves the CBOM of an earlier run as it was.
    let options = BomOptions::stamped(component_name(path))?;
    let mut document = Vec::new();
    write_cyclonedx_json(&findings, &options, &mut document)?;
    match output {
        Some(file) => {
            fs::write(file, &document).with_context(|| format!("writing {}", file.display()))?;
        }
        None => io::stdout()
            .lock()
            .write_all(&document)
            .context("writing the CBOM")?,
    }

    // Skipped entries are counted, not failed on: each already printed a
    // warning, and the CBOM still covers everything that could be read.
    eprintln!(
        "files scanned: {scanned}, skipped: {skipped}, findings: {}",
        findings.len()
    );
    Ok(())
}

/// What the analyzers made of a tree's files.
struct TreeScan {
    /// The `.java`, `pom.xml` and Gradle files read and scanned.
    scanned: usize,
    /// The files that could not be read, or are no build file Shorline can
    /// read.
    unreadable: usize,
    findings: Vec<Finding>,
}

/// What one file gave.
enum FileScan {
    /// A `.java` file, read and scanned.
    Java(Scan),
    /// A `pom.xml`, read. Boxed: a POM is far larger than the other
    /// outcomes.
    Pom(Box<Pom>),
    /// A Gradle file, read. Boxed for the same reason.
    Gradle(Box<GradleFile>),
    /// A build file that is too large, or cannot be read as one: why.
    BadBuildFile(String),
    /// The file could not be read.
    Unreadable(io::Error),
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
/// as one, and the part of a Java file that does not parse: the rest is
/// still scanned. A Gradle file that is skipped is still known to be
/// there, so the other Gradle files take no value past it.
fn scan_tree(root: &Path, files: &[PathBuf]) -> anyhow::Result<TreeScan> {
    let analyzers = Analyzers {
        java: Analyzer::new().context("loading the Java rules")?,
        maven: MavenAnalyzer::new().context("loading the library table")?,
        gradle: GradleAnalyzer::new().context("loading the library table")?,
    };
    let wanted: Vec<&PathBuf> = files
        .iter()
        .filter(|file| is_java(file) || is_pom(file) || is_gradle_file(file))
        .collect();
    let outcomes = scan_each(root, &analyzers, &wanted);

    let mut scanned = 0_usize;
    let mut unreadable = 0_usize;
    let mut findings = Vec::new();
    let mut poms = Vec::new();
    let mut gradle_files = Vec::new();
    for (file, outcome) in wanted.iter().zip(outcomes) {
        let outcome = outcome.with_context(|| format!("scanning {}", file.display()))?;
        match outcome {
            FileScan::Unreadable(error) => {
                eprintln!("warning: skipped {}: {error}", file.display());
                unreadable = unreadable.saturating_add(1);
                gradle_files.extend(is_gradle_file(file).then(|| GradleFile::unread(file)));
            }
            FileScan::BadBuildFile(error) => {
                eprintln!("warning: skipped {}: {error}", file.display());
                unreadable = unreadable.saturating_add(1);
                gradle_files.extend(is_gradle_file(file).then(|| GradleFile::unread(file)));
            }
            FileScan::Java(scan) => {
                if scan.syntax_errors {
                    eprintln!(
                        "warning: {} has syntax errors; findings in it may be incomplete",
                        file.display()
                    );
                }
                scanned = scanned.saturating_add(1);
                findings.extend(scan.findings);
            }
            FileScan::Pom(pom) => {
                scanned = scanned.saturating_add(1);
                poms.push(*pom);
            }
            FileScan::Gradle(gradle) => {
                scanned = scanned.saturating_add(1);
                gradle_files.push(*gradle);
            }
        }
    }
    findings.extend(analyzers.maven.findings(&poms));
    findings.extend(analyzers.gradle.findings(&gradle_files));
    Ok(TreeScan {
        scanned,
        unreadable,
        findings,
    })
}

/// Reads and scans each of `files`, with the outcomes in the order of
/// `files`.
///
/// The files are shared among one thread per logical CPU. Where the system
/// will not start those threads, as under a limit on processes, the calling
/// thread scans every file itself: slower, with the same result.
fn scan_each(
    root: &Path,
    analyzers: &Analyzers,
    files: &[&PathBuf],
) -> Vec<Result<FileScan, ScanError>> {
    let scan = |file: &&PathBuf| {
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
        match fs::read(path) {
            Ok(source) => analyzers.java.scan(file, &source).map(FileScan::Java),
            Err(error) => Ok(FileScan::Unreadable(error)),
        }
    };
    match rayon::ThreadPoolBuilder::new().build() {
        Ok(pool) => pool.install(|| files.par_iter().map(scan).collect()),
        Err(_) => files.iter().map(scan).collect(),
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
