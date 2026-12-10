//! The summary of a scan for people: a table for the terminal, the same
//! table in Markdown, and the counts the build gate fails on.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use shorline_core::{Finding, FindingKind, LineNumber, Policy, Verdict};

use crate::escape::{markdown_code, printable};

/// The most rows the Markdown table shows. GitHub drops a job summary over
/// 1 MiB; with the two limits below, this many rows stay far under it.
const MAX_MARKDOWN_ROWS: usize = 100;

/// The most characters of an algorithm's name a table or an alert shows.
/// The terminal table pads every row to its longest name.
const MAX_ALGORITHM_CHARS: usize = 60;

/// The most characters of a path a table shows, counted from its end.
const MAX_PATH_CHARS: usize = 240;

/// What a scan found, by algorithm.
#[derive(Debug)]
pub(crate) struct Report {
    /// Algorithms in use that need attention or could not be told, the
    /// most urgent verdict first, then the most used.
    rows: Vec<Row>,
    /// How many algorithms in use are fine.
    fine: usize,
    /// How many constants hold an algorithm's name.
    constants: usize,
    /// How many crypto libraries the build files declare, each version
    /// counted once.
    libraries: usize,
}

#[derive(Debug)]
struct Row {
    verdict: Verdict,
    algorithm: String,
    uses: usize,
    /// The first path that uses the algorithm, and the line there.
    first_seen: (String, Option<u32>),
}

/// How a scan went.
#[derive(Debug)]
pub(crate) struct Run<'a> {
    pub(crate) scanned: usize,
    pub(crate) skipped: usize,
    /// Why the build gate fails; empty when it passes or is off.
    pub(crate) failures: &'a [String],
}

impl Report {
    /// Sums up `findings`, with the verdicts `policy` gives.
    pub(crate) fn new(findings: &[Finding], policy: &Policy) -> Self {
        let mut rows: BTreeMap<(Verdict, String), Row> = BTreeMap::new();
        let mut fine = BTreeSet::new();
        let mut constants = 0_usize;
        let mut libraries = BTreeSet::new();
        for finding in findings {
            match finding.kind {
                FindingKind::SourceCall => {}
                FindingKind::NameConstant => {
                    constants = constants.saturating_add(1);
                    continue;
                }
                _ => {
                    libraries.extend(finding.library.as_ref().map(|library| {
                        (
                            library.ecosystem,
                            &library.group,
                            &library.artifact,
                            &library.version,
                        )
                    }));
                    continue;
                }
            }
            let algorithm = finding.variant_name();
            let verdict = policy.verdict(finding.algorithm.as_ref(), &finding.parameters);
            if verdict == Verdict::Fine {
                fine.insert(algorithm);
                continue;
            }
            let seen = (
                finding.location.path_string(),
                finding.location.line.map(LineNumber::get),
            );
            match rows.entry((verdict, algorithm)) {
                Entry::Vacant(entry) => {
                    let algorithm = entry.key().1.clone();
                    entry.insert(Row {
                        verdict,
                        algorithm,
                        uses: 1,
                        first_seen: seen,
                    });
                }
                Entry::Occupied(mut entry) => {
                    let row = entry.get_mut();
                    row.uses = row.uses.saturating_add(1);
                    if seen < row.first_seen {
                        row.first_seen = seen;
                    }
                }
            }
        }
        let mut rows: Vec<Row> = rows.into_values().collect();
        // Stable, so rows that tie stay in the order of their names.
        rows.sort_by_key(|row| std::cmp::Reverse((row.verdict, row.uses)));
        Self {
            rows,
            fine: fine.len(),
            constants,
            libraries: libraries.len(),
        }
    }

    /// How many uses have the verdict `threshold` or a more urgent one.
    pub(crate) fn uses_at_least(&self, threshold: Verdict) -> usize {
        self.rows
            .iter()
            .filter(|row| row.verdict >= threshold)
            .map(|row| row.uses)
            .sum()
    }

    /// The table for a terminal.
    pub(crate) fn table(&self, run: &Run<'_>) -> String {
        let mut lines = vec![["VERDICT", "ALGORITHM", "USES", "FIRST SEEN"].map(str::to_owned)];
        lines.extend(self.rows.iter().map(|row| {
            [
                row.verdict.to_string(),
                printable(&shown_algorithm(&row.algorithm)),
                row.uses.to_string(),
                printable(&row.shown_place()),
            ]
        }));
        let width = |column: fn(&[String; 4]) -> &String| {
            lines
                .iter()
                .map(|line| column(line).chars().count())
                .max()
                .unwrap_or_default()
        };
        let verdicts = width(|[verdict, ..]| verdict);
        let algorithms = width(|[_, algorithm, ..]| algorithm);
        let uses = width(|[_, _, uses, _]| uses);

        let mut table = String::new();
        if self.rows.is_empty() {
            push_line(&mut table, format_args!("{}", run.without_rows()));
        } else {
            for [verdict, algorithm, used, place] in &lines {
                push_line(
                    &mut table,
                    format_args!(
                        "{verdict:verdicts$}  {algorithm:algorithms$}  {used:>uses$}  {place}"
                    ),
                );
            }
        }
        if let Some(rest) = self.also_found() {
            push_line(&mut table, format_args!("\n{rest}"));
        }
        table
    }

    /// The summary as Markdown, for a page such as a GitHub job summary.
    pub(crate) fn markdown(&self, run: &Run<'_>) -> String {
        let mut page = "## Shorline\n\n".to_owned();
        for failure in run.failures {
            push_line(&mut page, format_args!("**Failed:** {failure}.\n"));
        }
        if self.rows.is_empty() {
            push_line(&mut page, format_args!("{}\n", run.without_rows()));
        } else {
            page.push_str("| Verdict | Algorithm | Uses | First seen |\n");
            page.push_str("| --- | --- | ---: | --- |\n");
            for row in self.rows.iter().take(MAX_MARKDOWN_ROWS) {
                push_line(
                    &mut page,
                    format_args!(
                        "| {} | {} | {} | {} |",
                        row.verdict,
                        markdown_code(&shown_algorithm(&row.algorithm)),
                        row.uses,
                        markdown_code(&row.shown_place()),
                    ),
                );
            }
            page.push('\n');
        }
        let hidden = self.rows.len().saturating_sub(MAX_MARKDOWN_ROWS);
        if hidden > 0 {
            let hidden = counted(hidden, "more algorithm", "more algorithms");
            push_line(&mut page, format_args!("Not shown: {hidden}.\n"));
        }
        if let Some(rest) = self.also_found() {
            push_line(&mut page, format_args!("{rest}\n"));
        }
        push_line(
            &mut page,
            format_args!("Files scanned: {}, skipped: {}.", run.scanned, run.skipped),
        );
        page
    }

    /// What the rows leave out, in one sentence; `None` when that is nothing.
    fn also_found(&self) -> Option<String> {
        let rest: Vec<String> = [
            (
                self.fine,
                "algorithm with no known problem",
                "algorithms with no known problem",
            ),
            (self.constants, "name constant", "name constants"),
            (self.libraries, "crypto library", "crypto libraries"),
        ]
        .into_iter()
        .filter(|&(count, _, _)| count > 0)
        .map(|(count, one, many)| counted(count, one, many))
        .collect();
        (!rest.is_empty()).then(|| format!("Also found: {}.", rest.join(", ")))
    }
}

impl Run<'_> {
    /// What a summary says in place of a table with no rows.
    fn without_rows(&self) -> &'static str {
        if self.scanned == 0 {
            "No Java or build file was scanned."
        } else {
            "Found no call to a quantum-vulnerable, weak or unknown algorithm."
        }
    }
}

impl Row {
    /// The path and line; of a long path, its end, which names the file.
    fn shown_place(&self) -> String {
        let (path, line) = &self.first_seen;
        let cut = path.chars().count().saturating_sub(MAX_PATH_CHARS);
        let mut place = if cut == 0 {
            path.clone()
        } else {
            std::iter::once('…').chain(path.chars().skip(cut)).collect()
        };
        if let Some(line) = line {
            place.push(':');
            place.push_str(&line.to_string());
        }
        place
    }
}

/// The start of an algorithm's name, if it is long, as a report shows it.
pub(crate) fn shown_algorithm(name: &str) -> String {
    match name.char_indices().nth(MAX_ALGORITHM_CHARS) {
        Some((end, _)) => format!("{}…", name.get(..end).unwrap_or_default()),
        None => name.to_owned(),
    }
}

/// `1 use`, `2 uses`.
pub(crate) fn counted(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// Adds a line to `text`.
fn push_line(text: &mut String, line: std::fmt::Arguments<'_>) {
    // Writing to a `String` does not fail.
    let _ = writeln!(text, "{line}");
}

#[cfg(test)]
mod tests {
    use shorline_core::{Algorithm, Confidence, Library, Location, Parameters, RuleId};

    use super::*;

    fn finding(kind: FindingKind, algorithm: Option<Algorithm>, path: &str, line: u32) -> Finding {
        let location = Location::new(path).with_line(LineNumber::new(line).unwrap());
        let finding = Finding::new(RuleId::new("r"), kind, location, Confidence::High);
        match algorithm {
            Some(algorithm) => finding.with_algorithm(algorithm),
            None => finding,
        }
    }

    fn call(algorithm: Algorithm, path: &str, line: u32) -> Finding {
        finding(FindingKind::SourceCall, Some(algorithm), path, line)
    }

    fn report(findings: &[Finding]) -> Report {
        Report::new(findings, &Policy::default())
    }

    /// A scan of `scanned` files that the gate passes.
    fn passed(scanned: usize) -> Run<'static> {
        Run {
            scanned,
            skipped: 0,
            failures: &[],
        }
    }

    fn mixed() -> Vec<Finding> {
        let library = |version: &str| {
            finding(FindingKind::Dependency, None, "pom.xml", 1).with_library(
                Library::maven("org.bouncycastle", "bcprov-jdk18on").with_version(version),
            )
        };
        vec![
            call(Algorithm::Rsa, "b/Keys.java", 9),
            call(Algorithm::Rsa, "a/Keys.java", 12),
            call(Algorithm::Rsa, "a/Keys.java", 7),
            call(Algorithm::Dsa, "b/Keys.java", 1),
            call(Algorithm::Dh, "b/Keys.java", 2),
            call(Algorithm::Md5, "b/Sums.java", 3),
            call(Algorithm::Aes, "b/Box.java", 4),
            call(Algorithm::Aes, "b/Box.java", 5),
            finding(FindingKind::SourceCall, None, "b/Box.java", 6),
            finding(
                FindingKind::NameConstant,
                Some(Algorithm::Des),
                "b/Names.java",
                1,
            ),
            library("1.86"),
            library("1.86"),
            library("1.87"),
        ]
    }

    #[test]
    fn the_table_lists_the_most_urgent_first_and_counts_the_rest() {
        assert_eq!(
            report(&mixed()).table(&passed(5)),
            "\
VERDICT             ALGORITHM  USES  FIRST SEEN
weak-now            MD5           1  b/Sums.java:3
quantum-vulnerable  RSA           3  a/Keys.java:7
quantum-vulnerable  DH            1  b/Keys.java:2
quantum-vulnerable  DSA           1  b/Keys.java:1
unknown             unknown       1  b/Box.java:6

Also found: 1 algorithm with no known problem, 1 name constant, 2 crypto libraries.
"
        );
    }

    #[test]
    fn a_scan_that_found_nothing_differs_from_one_of_no_files() {
        for (scanned, text) in [
            (
                1,
                "Found no call to a quantum-vulnerable, weak or unknown algorithm.",
            ),
            (0, "No Java or build file was scanned."),
        ] {
            let run = passed(scanned);
            assert_eq!(report(&[]).table(&run), format!("{text}\n"));
            assert_eq!(
                report(&[]).markdown(&run),
                format!("## Shorline\n\n{text}\n\nFiles scanned: {scanned}, skipped: 0.\n")
            );
        }
    }

    #[test]
    fn the_gate_counts_calls_at_the_threshold_or_worse() {
        let report = report(&mixed());
        // The DES constant is no call.
        assert_eq!(report.uses_at_least(Verdict::WeakNow), 1);
        assert_eq!(report.uses_at_least(Verdict::QuantumVulnerable), 6);
    }

    #[test]
    fn the_markdown_holds_the_same_rows_and_why_the_gate_fails() {
        let failures = ["1 weak-now use (--fail-on weak-now)".to_owned()];
        let page = report(&mixed()).markdown(&Run {
            scanned: 5,
            skipped: 2,
            failures: &failures,
        });
        assert_eq!(
            page,
            "\
## Shorline

**Failed:** 1 weak-now use (--fail-on weak-now).

| Verdict | Algorithm | Uses | First seen |
| --- | --- | ---: | --- |
| weak-now | <code>MD5</code> | 1 | <code>b/Sums&#46;java&#58;3</code> |
| quantum-vulnerable | <code>RSA</code> | 3 | <code>a/Keys&#46;java&#58;7</code> |
| quantum-vulnerable | <code>DH</code> | 1 | <code>b/Keys&#46;java&#58;2</code> |
| quantum-vulnerable | <code>DSA</code> | 1 | <code>b/Keys&#46;java&#58;1</code> |
| unknown | <code>unknown</code> | 1 | <code>b/Box&#46;java&#58;6</code> |

Also found: 1 algorithm with no known problem, 1 name constant, 2 crypto libraries.

Files scanned: 5, skipped: 2.
"
        );
    }

    #[test]
    fn names_from_the_tree_are_escaped_in_both_tables() {
        let hostile = [
            call(Algorithm::Rsa, "a\n::error::x/B.java", 1),
            call(Algorithm::Other("X\n##[error]Y".to_owned()), "C.java", 1),
        ];
        let table = report(&hostile).table(&passed(2));
        assert_eq!(table.lines().count(), 3, "{table}");
        assert!(table.contains(r"  a\n::error::x/B.java:1"), "{table}");
        assert!(table.contains(r"  X\n#\u{23}[error]Y  "), "{table}");

        let page = report(&hostile).markdown(&passed(2));
        for name in ["a\n::error::x/B.java:1", "X\n##[error]Y"] {
            let cell = format!("| {} |", markdown_code(name));
            assert!(page.contains(&cell), "{page}");
        }
    }

    #[test]
    fn long_names_and_long_lists_stay_under_the_limit_of_a_job_summary() {
        // Every character of the path is written as a long escape.
        let path = "\u{e0001}".repeat(4000);
        let findings: Vec<Finding> = (0..=MAX_MARKDOWN_ROWS)
            .map(|index| {
                let name = format!("{index:03}{}", "\u{e0001}".repeat(4000));
                call(Algorithm::Other(name), &path, 1)
            })
            .collect();
        let page = report(&findings).markdown(&passed(1));
        assert!(page.len() < 1024 * 1024, "{}", page.len());
        let rows = page
            .lines()
            .filter(|line| line.starts_with("| unknown"))
            .count();
        assert_eq!(rows, MAX_MARKDOWN_ROWS);
        assert!(page.contains("Not shown: 1 more algorithm."));
    }

    #[test]
    fn a_long_path_keeps_its_end_and_a_long_name_its_start() {
        let path = format!("{}/Keys.java", "d".repeat(300));
        let name = "N".repeat(MAX_ALGORITHM_CHARS + 1);
        let findings = [
            call(Algorithm::Rsa, &path, 5).with_parameters(Parameters::default()),
            call(Algorithm::Other(name), "A.java", 1),
        ];
        let table = report(&findings).table(&passed(2));
        assert!(table.contains("  …ddd"), "{table}");
        assert!(table.contains("d/Keys.java:5"), "{table}");
        let shown = format!(" {}…  ", "N".repeat(MAX_ALGORITHM_CHARS));
        assert!(table.contains(&shown), "{table}");
    }
}
