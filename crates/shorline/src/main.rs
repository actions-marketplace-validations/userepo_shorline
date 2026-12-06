//! `shorline`: finds quantum-vulnerable cryptography in code and writes a CycloneDX CBOM.
//!
//! This crate parses the arguments, walks the tree, runs the Java analyzer
//! over each `.java` file, hands the findings to the writer, and turns the
//! outcome into the exit code.
//!
//! The scan uses one thread per logical CPU. `RAYON_NUM_THREADS` sets
//! another number; the output is the same on any number.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Context;
use clap::{Parser, Subcommand};
use rayon::prelude::*;
use shorline_cbom::{BomOptions, write_cyclonedx_json};
use shorline_core::Finding;
use shorline_java::{Analyzer, Scan, ScanError};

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
    let JavaScan {
        scanned,
        unreadable,
        findings,
    } = scan_java(path, &listing.files)?;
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

/// What the Java analyzer made of a tree's files.
struct JavaScan {
    /// The `.java` files read and scanned.
    scanned: usize,
    /// The `.java` files that could not be read.
    unreadable: usize,
    findings: Vec<Finding>,
}

/// What one file gave.
enum FileScan {
    /// The file was read and scanned.
    Scanned(Scan),
    /// The file could not be read.
    Unreadable(io::Error),
}

/// Runs the Java analyzer over the `.java` files among `files`, which are
/// relative to `root`.
///
/// Files are scanned in parallel, one thread per logical CPU. What each
/// gives comes back in the order of `files`, so warnings print in path
/// order and findings keep that order on every run, whatever the scheduling.
///
/// A file that cannot be read is skipped with a warning, as the walk does
/// for a directory it cannot enter. So is the part of a file that does not
/// parse: the rest is still scanned.
fn scan_java(root: &Path, files: &[PathBuf]) -> anyhow::Result<JavaScan> {
    let analyzer = Analyzer::new().context("loading the Java rules")?;
    let java: Vec<&PathBuf> = files.iter().filter(|file| is_java(file)).collect();
    let outcomes = scan_each(root, &analyzer, &java);

    let mut scanned = 0_usize;
    let mut unreadable = 0_usize;
    let mut findings = Vec::new();
    for (file, outcome) in java.iter().zip(outcomes) {
        let outcome = outcome.with_context(|| format!("scanning {}", file.display()))?;
        match outcome {
            FileScan::Unreadable(error) => {
                eprintln!("warning: skipped {}: {error}", file.display());
                unreadable = unreadable.saturating_add(1);
            }
            FileScan::Scanned(scan) => {
                if scan.syntax_errors {
                    eprintln!(
                        "warning: {} has syntax errors; findings in it may be incomplete",
                        file.display()
                    );
                }
                scanned = scanned.saturating_add(1);
                findings.extend(scan.findings);
            }
        }
    }
    Ok(JavaScan {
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
    analyzer: &Analyzer,
    files: &[&PathBuf],
) -> Vec<Result<FileScan, ScanError>> {
    let scan = |file: &&PathBuf| match fs::read(root.join(file)) {
        Ok(source) => analyzer.scan(file, &source).map(FileScan::Scanned),
        Err(error) => Ok(FileScan::Unreadable(error)),
    };
    match rayon::ThreadPoolBuilder::new().build() {
        Ok(pool) => pool.install(|| files.par_iter().map(scan).collect()),
        Err(_) => files.iter().map(scan).collect(),
    }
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
