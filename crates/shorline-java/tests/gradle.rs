//! The Gradle reader, run over the build trees under `tests/gradle`.
//!
//! `gradle/<form>/` holds two trees for each form of declaration the reader
//! understands: `match/`, where the form gives each library a known
//! version, and `no-match/`, where the same form must give no version, or
//! no finding where it names no library. Each tree is scanned as a root of
//! its own.

#![allow(clippy::unwrap_used, reason = "test crate")]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use shorline_core::{Finding, LineNumber, walk};
use shorline_java::{GradleAnalyzer, GradleFile, is_gradle_file};

fn forms() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/gradle");
    let mut forms: Vec<PathBuf> = fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    forms.sort();
    forms
}

/// The findings of every Gradle file under `root`, read as one scan.
fn scan(root: &Path) -> Vec<Finding> {
    let analyzer = GradleAnalyzer::new().unwrap();
    let files: Vec<GradleFile> = walk(root)
        .unwrap()
        .files
        .iter()
        .filter(|file| is_gradle_file(file))
        .map(|file| {
            analyzer
                .read(file, &fs::read(root.join(file)).unwrap())
                .unwrap()
        })
        .collect();
    analyzer.findings(&files)
}

fn name(path: &Path) -> String {
    path.file_name().unwrap().to_string_lossy().into_owned()
}

#[test]
fn every_form_has_a_tree_it_matches_and_one_it_does_not() {
    let forms = forms();
    assert!(forms.len() >= 6, "{forms:?}");

    for form in forms {
        let form_name = name(&form);
        let mut trees: Vec<String> = fs::read_dir(&form)
            .unwrap()
            .map(|entry| name(&entry.unwrap().path()))
            .collect();
        trees.sort();
        assert_eq!(trees, ["match", "no-match"], "{form_name}");

        let matching = scan(&form.join("match"));
        assert!(!matching.is_empty(), "{form_name}: match/ has no finding");
        for finding in &matching {
            let library = finding.library.as_ref().unwrap();
            assert!(
                library.version.is_some(),
                "{form_name}: {library} in match/ has no version"
            );
        }

        for finding in scan(&form.join("no-match")) {
            let library = finding.library.as_ref().unwrap();
            assert_eq!(
                library.version, None,
                "{form_name}: {library} in no-match/ has a version"
            );
        }
    }
}

/// One line per finding: where, as written, and as resolved.
fn render(finding: &Finding) -> String {
    let library = finding.library.as_ref().unwrap();
    let scopes = if library.scopes.is_empty() {
        "-".to_owned()
    } else {
        library.scopes.join(",")
    };
    format!(
        "  {}:{}  {}  {}\n       -> {}  scope={}  {}\n",
        finding.location.path.to_string_lossy().replace('\\', "/"),
        finding.location.line.map_or(0, LineNumber::get),
        finding.rule_id,
        finding.symbol.as_deref().unwrap_or("-"),
        library.purl(),
        scopes,
        finding.confidence,
    )
}

#[test]
fn the_findings_of_the_gradle_trees() {
    let mut report = String::new();

    for form in forms() {
        for tree in ["match", "no-match"] {
            writeln!(report, "{}/{tree}", name(&form)).unwrap();
            for finding in scan(&form.join(tree)) {
                report.push_str(&render(&finding));
            }
        }
    }

    insta::assert_snapshot!(report);
}
