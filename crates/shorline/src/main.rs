//! `shorline`: finds quantum-vulnerable cryptography in code and writes a CycloneDX CBOM.
//!
//! This crate parses the arguments, walks the tree, hands the findings to
//! the writer, and turns the outcome into the exit code. No analyzer
//! produces findings yet, so a scan writes a document with no
//! cryptographic assets.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Context;
use clap::{Parser, Subcommand};
use shorline_cbom::{BomOptions, write_cyclonedx_json};
use shorline_core::Finding;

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
    let files = without_output(listing.files, path, output);
    // No analyzers exist yet, so the files are counted and nothing is reported.
    let findings: Vec<Finding> = Vec::new();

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

    eprintln!(
        "files scanned: {}, findings: {}",
        files.len(),
        findings.len()
    );
    Ok(())
}

/// `files` without the output file of an earlier run, when that file sits in the scanned tree.
///
/// A CBOM is a report about the tree, not part of it, so scanning twice
/// into the same place must see the same files both times.
fn without_output(files: Vec<PathBuf>, root: &Path, output: Option<&Path>) -> Vec<PathBuf> {
    let Some(output) = output.and_then(|file| file.canonicalize().ok()) else {
        return files;
    };
    let Some(output_name) = output.file_name() else {
        return files;
    };
    files
        .into_iter()
        .filter(|file| {
            // Resolving a path costs a system call, so only same-named files are resolved.
            let same_name = file
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case(output_name));
            !(same_name
                && root
                    .join(file)
                    .canonicalize()
                    .is_ok_and(|full| full == output))
        })
        .collect()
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
