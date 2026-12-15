//! The rules that ship, run over the Java files under `tests/fixtures`.
//!
//! `fixtures/rules/<rule id>/` holds two files for each rule: `Match.java`,
//! where the rule must report, and `NoMatch.java`, where nothing may.
//! `fixtures/imports/module/` holds such a pair for module imports.

#![allow(clippy::unwrap_used, reason = "test crate")]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use shorline_core::{Finding, LineNumber, Policy, walk};
use shorline_java::{Analyzer, ClassFiles, Scan};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Scans the fixture at `relative`, which must exist.
fn scan(analyzer: &Analyzer, relative: &Path) -> Scan {
    let path = fixtures().join(relative);
    let source = fs::read(&path);
    assert!(source.is_ok(), "{}: {source:?}", path.display());
    analyzer
        .scan(relative, &source.unwrap(), &ClassFiles::default())
        .unwrap()
}

#[test]
fn every_rule_has_a_fixture_it_matches_and_one_it_does_not() {
    let analyzer = Analyzer::new().unwrap();

    for id in analyzer.rule_ids() {
        let directory = Path::new("rules").join(id.as_str());

        let matching = scan(&analyzer, &directory.join("Match.java"));
        assert!(!matching.syntax_errors, "{id}: Match.java does not parse");
        assert!(
            !matching.findings.is_empty(),
            "{id}: Match.java has no finding"
        );
        for finding in &matching.findings {
            assert_eq!(&finding.rule_id, id, "{id}: Match.java is for one rule");
        }

        let other = scan(&analyzer, &directory.join("NoMatch.java"));
        assert!(!other.syntax_errors, "{id}: NoMatch.java does not parse");
        assert_eq!(other.findings, [], "{id}: NoMatch.java has a finding");
    }
}

#[test]
fn a_module_import_has_a_fixture_it_matches_and_one_it_does_not() {
    let analyzer = Analyzer::new().unwrap();
    let directory = Path::new("imports/module");

    let matching = scan(&analyzer, &directory.join("Match.java"));
    assert!(!matching.syntax_errors);
    let symbols: Vec<&str> = matching
        .findings
        .iter()
        .filter_map(|finding| finding.symbol.as_deref())
        .collect();
    assert_eq!(
        symbols,
        [
            "MessageDigest.getInstance",
            "KeyPairGenerator.getInstance",
            "Cipher.getInstance",
            "new SecretKeySpec",
            "SSLContext.getInstance"
        ]
    );

    let other = scan(&analyzer, &directory.join("NoMatch.java"));
    assert!(!other.syntax_errors);
    assert_eq!(other.findings, []);
}

#[test]
fn every_rule_fixture_belongs_to_a_rule() {
    let analyzer = Analyzer::new().unwrap();
    let ids: Vec<String> = analyzer
        .rule_ids()
        .map(|id| format!("rules/{id}"))
        .collect();

    for file in walk(&fixtures().join("rules")).unwrap().files {
        let directory = Path::new("rules").join(file.parent().unwrap());
        let directory = directory.to_string_lossy().replace('\\', "/");
        assert!(ids.contains(&directory), "{directory} names no rule");
    }
}

/// One line per finding, with every field a report is built from.
fn render(finding: &Finding) -> String {
    let functions: Vec<&str> = finding.functions.iter().map(|f| f.as_str()).collect();
    let verdict = Policy::default().verdict_of(finding);
    // Only a key built from bytes has a size of its own.
    let key_bits = finding
        .material_bits
        .map_or_else(String::new, |bits| format!("  key-bits={bits}"));
    format!(
        "  {:>3}  {}  {}  primitive={}  functions=[{}]  verdict={verdict}  confidence={}{key_bits}\n       {}: {}\n",
        finding.location.line.map_or(0, LineNumber::get),
        finding.rule_id,
        finding.variant_name(),
        finding
            .resolved_primitive()
            .map_or("unknown", |primitive| primitive.as_str()),
        functions.join(","),
        finding.confidence,
        finding.symbol.as_deref().unwrap_or("-"),
        finding.snippet.as_deref().unwrap_or("-"),
    )
}

#[test]
fn the_findings_of_the_fixture_tree() {
    let analyzer = Analyzer::new().unwrap();
    let mut report = String::new();

    for file in walk(&fixtures()).unwrap().files {
        let scanned = scan(&analyzer, &file);
        assert!(!scanned.syntax_errors, "{} does not parse", file.display());
        let name = file.to_string_lossy().replace('\\', "/");
        writeln!(report, "{name}").unwrap();
        for finding in &scanned.findings {
            assert_eq!(finding.location.path, file);
            report.push_str(&render(finding));
        }
    }

    insta::assert_snapshot!(report);
}
