//! The summary of a scan for people: a table for the terminal, the same
//! table in Markdown, and the counts the build gate fails on.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use shorline_core::{Finding, FindingKind, LineNumber, Policy, Verdict};

use crate::baseline::NewUse;
use crate::escape::{markdown_code, printable};

/// The most rows the Markdown table shows. GitHub drops a job summary over
/// 1 MiB; with the two limits below, this many rows stay far under it.
const MAX_MARKDOWN_ROWS: usize = 100;

/// The most characters of an algorithm's name a table or an alert shows.
/// The terminal table pads every row to its longest name.
const MAX_ALGORITHM_CHARS: usize = 60;

/// The most characters of a path a table shows, counted from its end.
const MAX_PATH_CHARS: usize = 240;

/// The most lines a report names for one place with new uses.
const MAX_LINES_SHOWN: usize = 10;

/// The most bytes the Markdown list of places with new uses takes. With
/// the table at its largest, the page stays under GitHub's 1 MiB.
const MAX_NEW_USES_BYTES: usize = 200 * 1024;

/// What a scan found, by algorithm or protocol.
#[derive(Debug)]
pub(crate) struct Report {
    /// Algorithms in use that need attention or could not be told, and
    /// retired versions of protocols, the most urgent verdict first, then
    /// the most used.
    rows: Vec<Row>,
    /// How many algorithms in use are fine.
    fine: usize,
    /// How many of those use SHA-1, which NIST retires.
    fine_over_sha1: usize,
    /// How many constants hold an algorithm's name.
    constants: usize,
    /// How many places build a key from bytes. A place whose key can
    /// have one of several names counts once.
    keys: usize,
    /// How many places select a protocol that is not retired, counted as
    /// keys are.
    protocols: usize,
    /// How many places select a protocol whose name could not be read: any
    /// of them can be a retired one.
    unread_protocols: usize,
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
    /// The places with uses the baseline does not list, or lists with a
    /// milder verdict.
    pub(crate) new_uses: &'a [NewUse],
    /// When the gate has a baseline, how many uses it lists at the gate's
    /// verdict or worse that the code no longer has.
    pub(crate) headroom: Option<usize>,
}

/// Where findings sit: the ones on one line with one text, then how many of
/// them have each name.
#[derive(Debug, Default)]
struct Places<'a>(BTreeMap<Place<'a>, BTreeMap<String, usize>>);

/// A path, a line and the source text there.
type Place<'a> = (String, Option<u32>, Option<&'a str>);

impl<'a> Places<'a> {
    fn add(&mut self, finding: &'a Finding) {
        let place = (
            finding.location.path_string(),
            finding.location.line.map(LineNumber::get),
            finding.snippet.as_deref(),
        );
        let names = self.0.entry(place).or_default();
        let count = names.entry(finding.variant_name()).or_default();
        *count = count.saturating_add(1);
    }

    /// How many pieces of code the findings are for. One gives each name it
    /// can have once, so a name seen twice at a place is two pieces whose
    /// text reads the same.
    fn count(&self) -> usize {
        self.0
            .values()
            .filter_map(|names| names.values().max())
            .sum()
    }
}

impl Report {
    /// Sums up `findings`, with the verdicts `policy` gives.
    pub(crate) fn new(findings: &[Finding], policy: &Policy) -> Self {
        let mut rows: BTreeMap<(Verdict, String), Row> = BTreeMap::new();
        let mut fine = BTreeSet::new();
        let mut fine_over_sha1 = BTreeSet::new();
        let mut constants = 0_usize;
        let mut keys = Places::default();
        let mut protocols = Places::default();
        let mut unread_protocols = Places::default();
        let mut libraries = BTreeSet::new();
        for finding in findings {
            match finding.kind {
                FindingKind::SourceCall => {}
                // A name such as TLS says nothing to act on. A retired
                // version is a use like any other.
                FindingKind::Protocol => {
                    if finding.protocol.is_none() {
                        unread_protocols.add(finding);
                        continue;
                    }
                    if policy.verdict_of(finding) == Verdict::Unknown {
                        protocols.add(finding);
                        continue;
                    }
                }
                FindingKind::NameConstant => {
                    constants = constants.saturating_add(1);
                    continue;
                }
                // A key is inventory, whatever its algorithm: the call
                // that uses it is the use the rows count.
                FindingKind::KeyMaterial => {
                    keys.add(finding);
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
            let verdict = policy.verdict_of(finding);
            if verdict == Verdict::Fine {
                let has_note = finding.algorithm.as_ref().is_some_and(|algorithm| {
                    policy.nist_note(algorithm, &finding.parameters).is_some()
                });
                if has_note {
                    fine_over_sha1.insert(algorithm.clone());
                }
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
            fine_over_sha1: fine_over_sha1.len(),
            constants,
            keys: keys.count(),
            protocols: protocols.count(),
            unread_protocols: unread_protocols.count(),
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
        if let Some(note) = self.sha1_note() {
            push_line(&mut table, format_args!("{note}"));
        }
        table
    }

    /// The summary as Markdown, for a page such as a GitHub job summary.
    pub(crate) fn markdown(&self, run: &Run<'_>) -> String {
        let mut page = "## Shorline\n\n".to_owned();
        for failure in run.failures {
            push_line(&mut page, format_args!("**Failed:** {failure}.\n"));
        }
        if !run.new_uses.is_empty() {
            page.push_str("New since the baseline:\n\n");
            let mut shown = 0_usize;
            let mut bytes = 0_usize;
            for new_use in run.new_uses.iter().take(MAX_MARKDOWN_ROWS) {
                let line = format!("- {}\n", describe_new_use(new_use, markdown_code));
                bytes = bytes.saturating_add(line.len());
                if bytes > MAX_NEW_USES_BYTES {
                    break;
                }
                page.push_str(&line);
                shown = shown.saturating_add(1);
            }
            let hidden = run.new_uses.len().saturating_sub(shown);
            if hidden > 0 {
                let hidden = counted(hidden, "more place", "more places");
                push_line(&mut page, format_args!("- Not shown: {hidden}."));
            }
            page.push('\n');
        } else if run.headroom.is_some() {
            push_line(&mut page, format_args!("{NOTHING_NEW}.\n"));
        }
        if let Some(gone) = run.headroom.and_then(gone_uses) {
            push_line(&mut page, format_args!("{gone}.\n"));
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
        if let Some(note) = self.sha1_note() {
            push_line(&mut page, format_args!("{note}\n"));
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
            (self.keys, "key built from bytes", "keys built from bytes"),
            (self.protocols, "TLS context", "TLS contexts"),
            (
                self.unread_protocols,
                "TLS context whose name could not be read",
                "TLS contexts whose name could not be read",
            ),
            (self.libraries, "crypto library", "crypto libraries"),
        ]
        .into_iter()
        .filter(|&(count, _, _)| count > 0)
        .map(|(count, one, many)| counted(count, one, many))
        .collect();
        (!rest.is_empty()).then(|| format!("Also found: {}.", rest.join(", ")))
    }

    /// How many of the algorithms with no known problem NIST will retire
    /// with SHA-1, in one sentence; `None` when that is none.
    fn sha1_note(&self) -> Option<String> {
        (self.fine_over_sha1 > 0).then(|| {
            format!(
                "Of the algorithms with no known problem, {} SHA-1, which NIST retires by the \
                 end of 2030.",
                counted(self.fine_over_sha1, "uses", "use")
            )
        })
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
        let mut place = shown_path(path);
        if let Some(line) = line {
            place.push(':');
            place.push_str(&line.to_string());
        }
        place
    }
}

/// A place with new uses in one sentence, such as `a/Keys.java: RSA
/// through KeyPairGenerator.getInstance, 3 uses where the baseline has 1,
/// on lines 7, 9 and 12`. Each name from the tree goes through `code`.
pub(crate) fn describe_new_use(new_use: &NewUse, code: impl Fn(&str) -> String) -> String {
    let place = &new_use.place;
    let mut line = format!(
        "{}: {}",
        code(&shown_path(&place.path)),
        code(&shown_algorithm(&place.algorithm))
    );
    if let Some(symbol) = &place.symbol {
        line.push_str(" through ");
        line.push_str(&code(&shown_algorithm(symbol)));
    }
    // What the baseline lists there: the uses that count as listed, then
    // those that do not, by why.
    let mut listed = Vec::new();
    if new_use.before > 0 {
        listed.push(new_use.before.to_string());
    }
    for (count, why) in [
        (new_use.milder, "with a milder verdict"),
        (
            new_use.unrated,
            "with no verdict this version of Shorline knows",
        ),
    ] {
        if count > 0 {
            let more = if listed.is_empty() { "" } else { " more" };
            listed.push(format!("{count}{more} {why}"));
        }
    }
    let before = if listed.is_empty() {
        "none".to_owned()
    } else {
        listed.join(", and ")
    };
    // Writing to a `String` does not fail.
    let _ = write!(
        line,
        ", {} where the baseline has {before}",
        counted(new_use.now, "use", "uses")
    );
    let mut lines: Vec<String> = new_use
        .lines
        .iter()
        .take(MAX_LINES_SHOWN)
        .map(u32::to_string)
        .collect();
    let more = new_use.lines.len().saturating_sub(MAX_LINES_SHOWN);
    if more > 0 {
        lines.push(counted(more, "more", "more"));
    }
    if let Some((last, rest)) = lines.split_last() {
        let word = if new_use.lines.len() == 1 {
            "line"
        } else {
            "lines"
        };
        let _ = if rest.is_empty() {
            write!(line, ", on {word} {last}")
        } else {
            write!(line, ", on {word} {} and {last}", rest.join(", "))
        };
    }
    line
}

/// What a report says when the gate has a baseline and no use is new.
pub(crate) const NOTHING_NEW: &str = "Nothing is new since the baseline";

/// What a report says of the uses a baseline lists that the code no longer
/// has; `None` when there are none.
pub(crate) fn gone_uses(headroom: usize) -> Option<String> {
    (headroom > 0).then(|| {
        format!(
            "The baseline lists {} the code no longer has: a new use in the place of each \
             passes until the baseline is written again",
            counted(headroom, "use", "uses")
        )
    })
}

/// A path as a report shows it: of a long path, its end, which names the
/// file.
fn shown_path(path: &str) -> String {
    let cut = path.chars().count().saturating_sub(MAX_PATH_CHARS);
    if cut == 0 {
        path.to_owned()
    } else {
        std::iter::once('…').chain(path.chars().skip(cut)).collect()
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
    use shorline_core::{
        Algorithm, Confidence, Digest, Library, Location, Parameters, Protocol, RuleId,
    };

    use super::*;
    use crate::baseline::Place;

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
            new_uses: &[],
            headroom: None,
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
    fn fine_algorithms_over_sha1_are_counted_under_both_tables() {
        let over = |algorithm, hash, line| {
            call(algorithm, "b/Macs.java", line)
                .with_parameters(Parameters::default().with_digest(Digest::new(hash)))
        };
        let mut constant = over(Algorithm::Hkdf, Algorithm::Sha1, 9);
        constant.kind = FindingKind::NameConstant;
        let mut key = over(Algorithm::Pbkdf2, Algorithm::Sha1, 10);
        key.kind = FindingKind::KeyMaterial;
        let mut findings = vec![
            over(Algorithm::Hmac, Algorithm::Sha1, 1),
            // The same algorithm again, and one over another hash.
            over(Algorithm::Hmac, Algorithm::Sha1, 2),
            over(Algorithm::Hmac, Algorithm::Md5, 3),
            // These are not counted as fine: one alerts, and the others are
            // a constant and a key.
            over(Algorithm::Rsa, Algorithm::Sha1, 4),
            constant,
            key,
        ];
        let one = "\n\nAlso found: 2 algorithms with no known problem, 1 name constant, \
                   1 key built from bytes.\n\
                   Of the algorithms with no known problem, 1 uses SHA-1, which NIST retires by \
                   the end of 2030.\n";
        let table = report(&findings).table(&passed(1));
        assert!(table.ends_with(one), "{table}");
        // The line gives the date the CBOM's note gives.
        let sha1 = Parameters::default().with_digest(Digest::new(Algorithm::Sha1));
        let note = Policy::default().nist_note(&Algorithm::Hmac, &sha1);
        let (_, date) = note.unwrap().split_once(" by ").unwrap();
        assert!(table.trim_end().ends_with(date), "{date}: {table}");

        findings.push(over(Algorithm::Pbkdf2, Algorithm::Sha1, 5));
        let report = report(&findings);
        assert_eq!(report.uses_at_least(Verdict::QuantumVulnerable), 1);
        let page = report.markdown(&passed(1));
        assert!(
            page.ends_with(
                "\n\nAlso found: 3 algorithms with no known problem, 1 name constant, \
                 1 key built from bytes.\n\n\
                 Of the algorithms with no known problem, 2 use SHA-1, which NIST retires by the \
                 end of 2030.\n\nFiles scanned: 1, skipped: 0.\n"
            ),
            "{page}"
        );
    }

    #[test]
    fn keys_built_from_bytes_are_counted_apart_and_never_fail_the_gate() {
        let key = |algorithm, line| {
            finding(
                FindingKind::KeyMaterial,
                Some(algorithm),
                "b/Keys.java",
                line,
            )
        };
        let findings = [
            key(Algorithm::Des, 3),
            key(Algorithm::Aes, 5),
            // One place whose key can have either of two names.
            key(Algorithm::Aes, 7),
            key(Algorithm::ChaCha20, 7),
            finding(FindingKind::KeyMaterial, None, "b/Keys.java", 9),
            // Two keys on one line, which read the same without their bytes.
            key(Algorithm::Aes, 11),
            key(Algorithm::Aes, 11).with_material_bits(128),
        ];
        let report = report(&findings);

        // A key for a weak algorithm is no row: the call that uses the
        // key is.
        assert_eq!(report.uses_at_least(Verdict::Fine), 0);
        assert_eq!(
            report.table(&passed(1)),
            "\
Found no call to a quantum-vulnerable, weak or unknown algorithm.

Also found: 6 keys built from bytes.
"
        );
        assert_eq!(
            Report::new(&findings[..1], &Policy::default()).table(&passed(1)),
            "\
Found no call to a quantum-vulnerable, weak or unknown algorithm.

Also found: 1 key built from bytes.
"
        );
    }

    #[test]
    fn a_retired_protocol_is_a_row_and_any_other_is_counted_apart() {
        let context = |protocol: Option<Protocol>, line| {
            let mut context = finding(FindingKind::Protocol, None, "b/Tls.java", line);
            context.protocol = protocol;
            context
        };
        let findings = [
            context(Some(Protocol::Tls11), 3),
            context(Some(Protocol::Tls11), 4),
            context(Some(Protocol::Tls), 5),
            // One place that can ask for either of two versions.
            context(Some(Protocol::Tls12), 6),
            context(Some(Protocol::Tls13), 6),
            context(None, 7),
            finding(
                FindingKind::SourceCall,
                Some(Algorithm::Md5),
                "b/Sums.java",
                1,
            ),
        ];
        let report = report(&findings);

        assert_eq!(report.uses_at_least(Verdict::WeakNow), 3);
        assert_eq!(
            report.table(&passed(1)),
            "\
VERDICT   ALGORITHM  USES  FIRST SEEN
weak-now  TLS 1.1       2  b/Tls.java:3
weak-now  MD5           1  b/Sums.java:1

Also found: 2 TLS contexts, 1 TLS context whose name could not be read.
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
            new_uses: &[],
            headroom: None,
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

    fn new_use(path: &str, symbol: Option<&str>, lines: Vec<u32>, before: usize) -> NewUse {
        NewUse {
            place: Place {
                path: path.to_owned(),
                algorithm: "RSA".to_owned(),
                symbol: symbol.map(str::to_owned),
            },
            now: lines.len().max(1),
            before,
            milder: 0,
            unrated: 0,
            lines,
        }
    }

    #[test]
    fn a_new_use_is_told_in_one_sentence() {
        let plain = |text: &str| text.to_owned();
        let api = Some("KeyFactory.getInstance");
        assert_eq!(
            describe_new_use(&new_use("a/Keys.java", api, vec![7], 0), plain),
            "a/Keys.java: RSA through KeyFactory.getInstance, 1 use where the baseline has none, \
             on line 7"
        );
        assert_eq!(
            describe_new_use(&new_use("a/Keys.java", api, (1..=12).collect(), 3), plain),
            "a/Keys.java: RSA through KeyFactory.getInstance, 12 uses where the baseline has 3, \
             on lines 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 and 2 more"
        );
        assert_eq!(
            describe_new_use(&new_use("a/Keys.java", None, Vec::new(), 0), plain),
            "a/Keys.java: RSA, 1 use where the baseline has none"
        );
        for (before, milder, unrated, text) in [
            (0, 1, 0, "1 with a milder verdict"),
            (2, 1, 0, "2, and 1 more with a milder verdict"),
            (0, 0, 3, "3 with no verdict this version of Shorline knows"),
            (
                1,
                0,
                2,
                "1, and 2 more with no verdict this version of Shorline knows",
            ),
            (
                0,
                1,
                1,
                "1 with a milder verdict, and 1 more with no verdict this version of Shorline \
                 knows",
            ),
        ] {
            let new_use = NewUse {
                milder,
                unrated,
                ..new_use("a/Keys.java", None, vec![3, 5, 8], before)
            };
            assert_eq!(
                describe_new_use(&new_use, plain),
                format!(
                    "a/Keys.java: RSA, 3 uses where the baseline has {text}, on lines 3, 5 and 8"
                )
            );
        }
        assert_eq!(
            describe_new_use(
                &new_use("a\n##[error]/K.java", api, vec![1], 0),
                markdown_code
            ),
            "<code>a&#92;n&#35;&#92;u&#123;23&#125;&#91;error&#93;/K&#46;java</code>: <code>RSA</code> \
             through <code>KeyFactory&#46;getInstance</code>, 1 use where the baseline has none, \
             on line 1"
        );
    }

    #[test]
    fn the_markdown_says_when_a_baseline_lets_every_use_pass() {
        let findings = [call(Algorithm::Rsa, "a/Keys.java", 7)];
        let page = report(&findings).markdown(&Run {
            headroom: Some(0),
            ..passed(1)
        });
        assert!(
            page.starts_with("## Shorline\n\nNothing is new since the baseline.\n\n| Verdict |"),
            "{page}"
        );
        let page = report(&findings).markdown(&Run {
            headroom: Some(2),
            ..passed(1)
        });
        assert!(
            page.starts_with(
                "## Shorline\n\nNothing is new since the baseline.\n\n\
                 The baseline lists 2 uses the code no longer has: a new use in the place of \
                 each passes until the baseline is written again.\n\n| Verdict |"
            ),
            "{page}"
        );
        let without = report(&findings).markdown(&passed(1));
        assert!(!without.contains("baseline"), "{without}");
    }

    #[test]
    fn the_markdown_lists_the_first_places_with_new_uses() {
        let failures = ["101 new weak-now uses (--fail-on weak-now, --baseline)".to_owned()];
        let new_uses: Vec<NewUse> = (0..=MAX_MARKDOWN_ROWS)
            .map(|index| new_use(&format!("{index:03}.java"), None, vec![1], 0))
            .collect();
        let page = report(&[]).markdown(&Run {
            scanned: 1,
            skipped: 0,
            failures: &failures,
            new_uses: &new_uses,
            headroom: Some(0),
        });
        assert!(
            page.starts_with(
                "## Shorline\n\n**Failed:** 101 new weak-now uses (--fail-on weak-now, \
                 --baseline).\n\nNew since the baseline:\n\n- <code>000&#46;java</code>: "
            ),
            "{page}"
        );
        let listed = page
            .lines()
            .filter(|line| line.starts_with("- <code>"))
            .count();
        assert_eq!(listed, MAX_MARKDOWN_ROWS);
        assert!(page.contains("\n- Not shown: 1 more place.\n\n"), "{page}");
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
        let new_uses: Vec<NewUse> = (0..=MAX_MARKDOWN_ROWS)
            .map(|index| NewUse {
                place: Place {
                    path: path.clone(),
                    algorithm: format!("{index:03}{}", "\u{e0001}".repeat(4000)),
                    symbol: Some("\u{e0001}".repeat(4000)),
                },
                now: 2000,
                before: 0,
                milder: 0,
                unrated: 0,
                lines: (1..=2000).collect(),
            })
            .collect();
        let failures = ["202 new uses".to_owned()];
        let page = report(&findings).markdown(&Run {
            scanned: 1,
            skipped: 0,
            failures: &failures,
            new_uses: &new_uses,
            headroom: Some(0),
        });
        assert!(page.len() < 1024 * 1024, "{}", page.len());
        let rows = page
            .lines()
            .filter(|line| line.starts_with("| unknown"))
            .count();
        assert_eq!(rows, MAX_MARKDOWN_ROWS);
        assert!(page.contains("Not shown: 1 more algorithm."));
        // The list of places stops at its byte limit, and says how many
        // it leaves out.
        let listed = page
            .lines()
            .filter(|line| line.starts_with("- <code>"))
            .count();
        assert!(listed > 0 && listed < MAX_MARKDOWN_ROWS, "{listed}");
        let hidden = new_uses.len() - listed;
        assert!(
            page.contains(&format!("- Not shown: {hidden} more places.")),
            "{listed}"
        );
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
