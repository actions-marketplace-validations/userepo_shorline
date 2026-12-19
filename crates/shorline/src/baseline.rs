//! The baseline: a CBOM from an earlier scan, whose uses the build gate
//! lets pass, so that it fails only on new ones.
//!
//! Uses are counted by file, algorithm and API, as a CBOM lists them: a
//! file has a new use when it has more uses of an algorithm through one
//! API than the baseline lists. Line numbers do not count, so code that
//! moves within its file is not new.
//!
//! A use counts as listed only where the baseline gave it the verdict it
//! has now, or a worse one. One that a later version of Shorline rates
//! worse is new, though the code did not change.
//!
//! Only calls are uses. A key built from bytes is listed in a CBOM as a
//! component of its own, which a baseline leaves out: the gate does not
//! count keys, so none is new and none is gone. A call that selects a
//! protocol, such as TLS 1.1, is a use as one of an algorithm is.
//!
//! A use removed from the code stays in the baseline until it is written
//! again, and lets a new one at its place pass. Those leftover uses are
//! counted, so a report can say how many there are.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, bail, ensure};
use serde::Deserialize;
use serde::de::IgnoredAny;
use shorline_cbom::asset_name;
use shorline_core::{
    Algorithm, Exclude, Finding, FindingKind, LineNumber, Parameters, Policy, Primitive, Verdict,
};

/// The rule of a name constant: a component with no other rule holds no
/// call.
const NAME_CONSTANT_RULE: &str = "java/name-constant";

/// The asset types of the components that list calls, the only ones a
/// baseline counts.
const CALLED_ASSETS: [&str; 2] = ["algorithm", "protocol"];

/// The largest baseline Shorline reads, in bytes. Keycloak's CBOM, from
/// about 8,800 Java files, is 110 KB.
pub(crate) const MAX_BASELINE_BYTES: u64 = 64 * 1024 * 1024;

/// Where uses are counted together: a file, an algorithm as a CBOM names
/// it, and the API, such as `KeyPairGenerator.getInstance`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Place {
    pub(crate) path: String,
    pub(crate) algorithm: String,
    pub(crate) symbol: Option<String>,
}

/// An occurrence an earlier CBOM lists at one place.
#[derive(Debug)]
struct Listed {
    /// The verdict of the asset it belongs to; `None`, which is under every
    /// verdict, when the CBOM gives none this version knows.
    verdict: Option<Verdict>,
    /// Whether a call was seen for that asset. If not, the occurrence is a
    /// name constant, whose place no call has.
    has_calls: bool,
}

/// The uses an earlier CBOM lists.
#[derive(Debug)]
pub(crate) struct Baseline {
    uses: BTreeMap<Place, Vec<Listed>>,
    /// The version of Shorline that wrote it, if it says.
    pub(crate) version: Option<String>,
}

/// A call as a CBOM tells it from another at one place: its line and text.
type Call<'a> = (Option<u32>, Option<&'a str>);

/// An occurrence as a CBOM lists it at one place: the asset it belongs to,
/// by algorithm, parameters and use, and its line and text.
type Occurrence<'a> = (
    Option<&'a Algorithm>,
    &'a Parameters,
    Option<Primitive>,
    Option<u32>,
    Option<&'a str>,
);

/// A place with more uses than the baseline lists with their verdict or a
/// worse one.
#[derive(Debug)]
pub(crate) struct NewUse {
    pub(crate) place: Place,
    /// The uses this scan found there.
    pub(crate) now: usize,
    /// Those of them the baseline lists, with their verdict or a worse one.
    pub(crate) before: usize,
    /// The other uses the baseline lists there with a verdict this version
    /// knows. Each has a milder verdict than every new one.
    pub(crate) milder: usize,
    /// The uses the baseline lists there with no verdict this version
    /// knows. None of them counts as listed.
    pub(crate) unrated: usize,
    /// The lines of this scan's uses there.
    pub(crate) lines: Vec<u32>,
}

impl NewUse {
    /// How many uses are new.
    pub(crate) fn count(&self) -> usize {
        self.now.saturating_sub(self.before)
    }
}

impl Baseline {
    /// Reads the baseline at `path`.
    ///
    /// # Errors
    ///
    /// When the file cannot be read, is over [`MAX_BASELINE_BYTES`], or is
    /// no CycloneDX document in JSON that Shorline wrote.
    pub(crate) fn read(path: &Path) -> anyhow::Result<Self> {
        let context = || format!("reading the baseline {}", path.display());
        let mut text = Vec::new();
        File::open(path)
            .and_then(|file| {
                file.take(MAX_BASELINE_BYTES.saturating_add(1))
                    .read_to_end(&mut text)
            })
            .with_context(context)?;
        Self::parse(&text).with_context(context)
    }

    fn parse(text: &[u8]) -> anyhow::Result<Self> {
        ensure!(
            u64::try_from(text.len()).is_ok_and(|len| len <= MAX_BASELINE_BYTES),
            "it is larger than the {MAX_BASELINE_BYTES}-byte limit for a baseline"
        );
        // A shell that writes UTF-16 when its output goes to a file, as
        // Windows PowerShell does, leaves text no JSON reader takes.
        ensure!(
            !text.starts_with(&[0xff, 0xfe]) && !text.starts_with(&[0xfe, 0xff]),
            "it is UTF-16 text, as Windows PowerShell writes with `>`; a baseline is UTF-8"
        );
        let text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text);
        // The syntax first, keeping nothing, so that JSON of another shape
        // is told from text that is no JSON at all.
        serde_json::from_slice::<IgnoredAny>(text).context("it is not JSON")?;
        let document: Document =
            serde_json::from_slice(text).context("it is not a CBOM Shorline wrote")?;
        ensure!(
            document.bom_format == "CycloneDX",
            "it is not a CycloneDX document"
        );
        let tools = document
            .metadata
            .and_then(|metadata| metadata.tools)
            .map_or_default(|tools| tools.components);
        let Some(shorline) = tools
            .into_iter()
            .find(|tool| tool.name.as_deref() == Some("shorline"))
        else {
            bail!("it is not a CBOM Shorline wrote: no tool in it is named shorline");
        };

        let mut uses: BTreeMap<Place, Vec<Listed>> = BTreeMap::new();
        for component in document.components {
            if component.kind != "cryptographic-asset" {
                continue;
            }
            // A key built from bytes, or another asset that code does not
            // call for, holds no call.
            let asset_type = component
                .crypto_properties
                .as_ref()
                .and_then(|properties| properties.asset_type.as_deref());
            if asset_type.is_some_and(|asset_type| !CALLED_ASSETS.contains(&asset_type)) {
                continue;
            }
            let values = |name: &'static str| {
                component
                    .properties
                    .iter()
                    .filter(move |property| property.name == name)
                    .filter_map(|property| property.value.as_deref())
            };
            let verdict = values("shorline:verdict").find_map(verdict_named);
            let has_calls = values("shorline:rule").any(|rule| rule != NAME_CONSTANT_RULE);
            let occurrences = component
                .evidence
                .map_or_default(|evidence| evidence.occurrences);
            for occurrence in occurrences {
                let place = Place {
                    path: occurrence.location,
                    algorithm: component.name.clone(),
                    symbol: occurrence.symbol,
                };
                uses.entry(place)
                    .or_default()
                    .push(Listed { verdict, has_calls });
            }
        }
        for listed in uses.values_mut() {
            listed.sort_by_key(|listed| Reverse(listed.verdict));
        }
        Ok(Self {
            uses,
            version: shorline.version,
        })
    }

    /// The places where `findings` have more calls with the verdict
    /// `threshold`, or a more urgent one, than the baseline lists with the
    /// same verdict or a more urgent one.
    ///
    /// Calls are counted as a CBOM lists them: two of one algorithm and
    /// API on the same line, with the same text, are one. It has the more
    /// urgent of their verdicts.
    pub(crate) fn new_uses(
        &self,
        findings: &[Finding],
        policy: &Policy,
        threshold: Verdict,
    ) -> Vec<NewUse> {
        let mut found: BTreeMap<Place, BTreeMap<Call<'_>, Verdict>> = BTreeMap::new();
        for finding in findings {
            let verdict = policy.verdict_of(finding);
            if !matches!(
                finding.kind,
                FindingKind::SourceCall | FindingKind::Protocol
            ) || verdict < threshold
            {
                continue;
            }
            found
                .entry(place_of(finding))
                .or_default()
                .entry((line_of(finding), finding.snippet.as_deref()))
                .and_modify(|worst| *worst = verdict.max(*worst))
                .or_insert(verdict);
        }
        found
            .into_iter()
            .filter_map(|(place, calls)| {
                let listed = self.uses.get(&place).map_or(&[][..], Vec::as_slice);
                let before = count_listed(calls.values().copied(), listed);
                let unrated = listed
                    .iter()
                    .filter(|listed| listed.verdict.is_none())
                    .count();
                let lines: BTreeSet<u32> = calls.keys().filter_map(|&(line, _)| line).collect();
                (calls.len() > before).then(|| NewUse {
                    place,
                    now: calls.len(),
                    before,
                    milder: listed.len().saturating_sub(before).saturating_sub(unrated),
                    unrated,
                    lines: lines.into_iter().collect(),
                })
            })
            .collect()
    }

    /// How many uses with the verdict `threshold`, or a more urgent one,
    /// the baseline lists that a CBOM of `findings` would not: uses
    /// removed since, each of which lets a new one at its place pass.
    ///
    /// Files that `exclude` leaves out are not counted: the scan did not
    /// read them. Neither is an asset only name constants were seen for.
    /// One a call was seen for too counts a removed constant, as the CBOM
    /// does not say which of its occurrences is which.
    ///
    /// Occurrences are counted as the CBOM lists them, name constants
    /// too, so that a place the code still has adds nothing, whatever its
    /// verdict is now.
    pub(crate) fn headroom(
        &self,
        findings: &[Finding],
        policy: &Policy,
        threshold: Verdict,
        exclude: &Exclude,
    ) -> usize {
        // At each place, the occurrences at the threshold or worse, and the
        // others.
        let mut now: BTreeMap<Place, [BTreeSet<Occurrence<'_>>; 2]> = BTreeMap::new();
        for finding in findings {
            if !matches!(
                finding.kind,
                FindingKind::SourceCall | FindingKind::NameConstant | FindingKind::Protocol
            ) {
                continue;
            }
            let [at_threshold, under] = now.entry(place_of(finding)).or_default();
            let occurrences = if policy.verdict_of(finding) >= threshold {
                at_threshold
            } else {
                under
            };
            occurrences.insert((
                finding.algorithm.as_ref(),
                &finding.parameters,
                finding.resolved_primitive(),
                line_of(finding),
                finding.snippet.as_deref(),
            ));
        }
        self.uses
            .iter()
            .filter(|(place, _)| !exclude.matches_file(Path::new(&place.path)))
            .map(|(place, listed)| {
                let (at_threshold, under): (Vec<&Listed>, Vec<&Listed>) = listed
                    .iter()
                    .partition(|listed| listed.verdict >= Some(threshold));
                let calls = at_threshold.iter().filter(|listed| listed.has_calls);
                let [still_at_threshold, now_under] = now
                    .get(place)
                    .map_or([0, 0], |found| found.each_ref().map(BTreeSet::len));
                // More uses under the threshold than were listed there: the
                // code still has them, with a milder verdict than before.
                let got_milder = now_under.saturating_sub(under.len());
                calls
                    .count()
                    .saturating_sub(still_at_threshold)
                    .saturating_sub(got_milder)
            })
            .fold(0, usize::saturating_add)
    }
}

/// How many calls with `verdicts` are among the uses `listed`, the most
/// urgent first, each with the call's verdict or a more urgent one.
fn count_listed(verdicts: impl Iterator<Item = Verdict>, listed: &[Listed]) -> usize {
    let mut verdicts: Vec<Verdict> = verdicts.collect();
    verdicts.sort_by_key(|&verdict| Reverse(verdict));
    // Each call, the most urgent first, takes the most urgent use left, if
    // that covers it. If not, no use does, and the use stays for a milder
    // call.
    let mut listed = listed.iter().peekable();
    verdicts
        .into_iter()
        .filter(|&verdict| {
            listed
                .next_if(|listed| listed.verdict >= Some(verdict))
                .is_some()
        })
        .count()
}

/// The place where a CBOM lists `finding`.
fn place_of(finding: &Finding) -> Place {
    Place {
        path: finding.location.path_string(),
        algorithm: asset_name(finding),
        symbol: finding.symbol.clone(),
    }
}

fn line_of(finding: &Finding) -> Option<u32> {
    finding.location.line.map(LineNumber::get)
}

/// The verdict a CBOM names `name`; `None` for a name this version does not
/// give.
fn verdict_named(name: &str) -> Option<Verdict> {
    [
        Verdict::Fine,
        Verdict::Unknown,
        Verdict::QuantumVulnerable,
        Verdict::WeakNow,
    ]
    .into_iter()
    .find(|verdict| verdict.to_string() == name)
}

// The parts of a CycloneDX document a baseline is read for. Everything
// else in it is skipped.

#[derive(Deserialize)]
struct Document {
    #[serde(rename = "bomFormat")]
    bom_format: String,
    metadata: Option<Metadata>,
    #[serde(default)]
    components: Vec<Component>,
}

#[derive(Deserialize)]
struct Metadata {
    tools: Option<Tools>,
}

#[derive(Deserialize)]
struct Tools {
    #[serde(default)]
    components: Vec<Tool>,
}

#[derive(Deserialize)]
struct Tool {
    name: Option<String>,
    version: Option<String>,
}

#[derive(Deserialize)]
struct Component {
    #[serde(rename = "type")]
    kind: String,
    name: String,
    #[serde(rename = "cryptoProperties")]
    crypto_properties: Option<CryptoProperties>,
    evidence: Option<Evidence>,
    #[serde(default)]
    properties: Vec<Property>,
}

#[derive(Deserialize)]
struct CryptoProperties {
    #[serde(rename = "assetType")]
    asset_type: Option<String>,
}

#[derive(Deserialize)]
struct Property {
    name: String,
    value: Option<String>,
}

#[derive(Deserialize)]
struct Evidence {
    #[serde(default)]
    occurrences: Vec<OccurrenceIn>,
}

#[derive(Deserialize)]
struct OccurrenceIn {
    location: String,
    symbol: Option<String>,
}

#[cfg(test)]
mod tests {
    use shorline_cbom::{BomOptions, write_cyclonedx_json};
    use shorline_core::{Confidence, Digest, Location, Protocol, RuleId};

    use super::*;

    fn call(algorithm: Algorithm, path: &str, line: u32, symbol: &str) -> Finding {
        let location = Location::new(path).with_line(LineNumber::new(line).unwrap());
        Finding::new(
            RuleId::new("java/jca/test"),
            FindingKind::SourceCall,
            location,
            Confidence::High,
        )
        .with_algorithm(algorithm)
        .with_symbol(symbol)
        .with_snippet(format!("{symbol}(…)"))
    }

    /// The baseline Shorline would read back from a CBOM of `findings`.
    fn baseline_of(findings: &[Finding]) -> Baseline {
        let options = BomOptions::stamped("app".to_owned()).unwrap();
        let mut document = Vec::new();
        write_cyclonedx_json(findings, &options, &mut document).unwrap();
        Baseline::parse(&document).unwrap()
    }

    /// How many occurrences the baseline lists, at every place.
    fn listed(baseline: &Baseline) -> usize {
        baseline.uses.values().map(Vec::len).sum()
    }

    fn new_counts(baseline: &Baseline, findings: &[Finding]) -> Vec<(String, usize)> {
        baseline
            .new_uses(findings, &Policy::default(), Verdict::QuantumVulnerable)
            .iter()
            .map(|new| (new.place.path.clone(), new.count()))
            .collect()
    }

    fn keys() -> Vec<Finding> {
        vec![
            call(
                Algorithm::Rsa,
                "a/Keys.java",
                7,
                "KeyPairGenerator.getInstance",
            ),
            call(
                Algorithm::Rsa,
                "a/Keys.java",
                9,
                "KeyPairGenerator.getInstance",
            ),
            call(
                Algorithm::Md5,
                "a/Sums.java",
                3,
                "MessageDigest.getInstance",
            ),
        ]
    }

    #[test]
    fn a_scan_of_the_same_code_has_nothing_new() {
        let findings = keys();
        assert_eq!(new_counts(&baseline_of(&findings), &findings), []);
    }

    #[test]
    fn code_that_moves_within_its_file_is_not_new() {
        let moved = vec![
            call(
                Algorithm::Rsa,
                "a/Keys.java",
                70,
                "KeyPairGenerator.getInstance",
            ),
            call(
                Algorithm::Rsa,
                "a/Keys.java",
                90,
                "KeyPairGenerator.getInstance",
            ),
            call(
                Algorithm::Md5,
                "a/Sums.java",
                1,
                "MessageDigest.getInstance",
            ),
        ];
        assert_eq!(new_counts(&baseline_of(&keys()), &moved), []);
    }

    #[test]
    fn a_use_more_in_a_file_is_new_and_fewer_are_not() {
        let baseline = baseline_of(&keys());
        let mut more = keys();
        more.push(call(
            Algorithm::Rsa,
            "a/Keys.java",
            11,
            "KeyPairGenerator.getInstance",
        ));
        let new = baseline.new_uses(&more, &Policy::default(), Verdict::QuantumVulnerable);
        assert_eq!(new.len(), 1);
        let new = &new[0];
        assert_eq!(
            (new.now, new.before, new.count(), new.lines.as_slice()),
            (3, 2, 1, [7, 9, 11].as_slice())
        );

        let fewer = &keys()[1..];
        assert_eq!(new_counts(&baseline, fewer), []);
    }

    #[test]
    fn another_file_another_api_or_another_algorithm_is_new() {
        let baseline = baseline_of(&keys());
        for (finding, path) in [
            (
                call(
                    Algorithm::Rsa,
                    "b/Keys.java",
                    7,
                    "KeyPairGenerator.getInstance",
                ),
                "b/Keys.java",
            ),
            (
                call(Algorithm::Rsa, "a/Keys.java", 7, "KeyFactory.getInstance"),
                "a/Keys.java",
            ),
            (
                call(
                    Algorithm::Dsa,
                    "a/Keys.java",
                    7,
                    "KeyPairGenerator.getInstance",
                ),
                "a/Keys.java",
            ),
        ] {
            let mut findings = keys();
            findings.push(finding);
            assert_eq!(
                new_counts(&baseline, &findings),
                [(path.to_owned(), 1)],
                "{findings:?}"
            );
        }
    }

    #[test]
    fn only_calls_at_the_threshold_or_worse_count() {
        let baseline = baseline_of(&[]);
        let findings = [
            call(Algorithm::Aes, "a/Box.java", 1, "Cipher.getInstance"),
            call(
                Algorithm::Md5,
                "a/Sums.java",
                3,
                "MessageDigest.getInstance",
            ),
            call(
                Algorithm::Rsa,
                "a/Keys.java",
                7,
                "KeyPairGenerator.getInstance",
            ),
            Finding::new(
                RuleId::new("java/name-constant"),
                FindingKind::NameConstant,
                Location::new("a/Names.java"),
                Confidence::Low,
            )
            .with_algorithm(Algorithm::Des),
        ];
        let weak = baseline.new_uses(&findings, &Policy::default(), Verdict::WeakNow);
        assert_eq!(weak.len(), 1);
        let all = new_counts(&baseline, &findings);
        assert_eq!(
            all,
            [("a/Keys.java".to_owned(), 1), ("a/Sums.java".to_owned(), 1)]
        );
    }

    #[test]
    fn two_equal_calls_on_one_line_are_one_use_as_in_the_cbom() {
        let twice = [
            call(
                Algorithm::Rsa,
                "a/Keys.java",
                7,
                "KeyPairGenerator.getInstance",
            ),
            call(
                Algorithm::Rsa,
                "a/Keys.java",
                7,
                "KeyPairGenerator.getInstance",
            ),
        ];
        assert_eq!(new_counts(&baseline_of(&twice), &twice), []);
        assert_eq!(
            new_counts(&baseline_of(&[]), &twice),
            [("a/Keys.java".to_owned(), 1)]
        );
    }

    #[test]
    fn two_different_calls_on_one_line_are_two_uses_as_in_the_cbom() {
        let first = call(Algorithm::Rsa, "a/Keys.java", 7, "KeyFactory.getInstance");
        let second = first
            .clone()
            .with_snippet("KeyFactory.getInstance(\"RSA\", provider)");
        let both = [first.clone(), second];
        assert_eq!(new_counts(&baseline_of(&both), &both), []);
        assert_eq!(
            new_counts(&baseline_of(&[first]), &both),
            [("a/Keys.java".to_owned(), 1)]
        );
    }

    #[test]
    fn uses_removed_at_the_threshold_are_the_headroom() {
        // A constant of RSA, which calls use too, and one of DSA, which
        // none does.
        let constant = |algorithm, line| {
            Finding::new(
                RuleId::new(NAME_CONSTANT_RULE),
                FindingKind::NameConstant,
                Location::new("a/Names.java").with_line(LineNumber::new(line).unwrap()),
                Confidence::Low,
            )
            .with_algorithm(algorithm)
            .with_symbol(format!("Names.KEYS{line}"))
        };
        let aes = call(Algorithm::Aes, "a/Box.java", 1, "Cipher.getInstance");
        let mut all = keys();
        all.extend([
            constant(Algorithm::Rsa, 2),
            constant(Algorithm::Dsa, 3),
            aes,
        ]);
        let baseline = baseline_of(&all);
        let none = Exclude::new(&[] as &[String]).unwrap();
        let headroom = |findings: &[Finding], threshold| {
            baseline.headroom(findings, &Policy::default(), threshold, &none)
        };

        // The same code, moved or not, has none; a name constant the code
        // still has adds nothing.
        assert_eq!(headroom(&all, Verdict::QuantumVulnerable), 0);
        // One RSA call removed: one quantum-vulnerable use, but not one
        // that is weak now.
        let fewer: Vec<Finding> = all[1..].to_vec();
        assert_eq!(headroom(&fewer, Verdict::QuantumVulnerable), 1);
        assert_eq!(headroom(&fewer, Verdict::WeakNow), 0);
        // MD5 removed is weak now. A fine algorithm removed is under every
        // threshold.
        let without = |path: &str| -> Vec<Finding> {
            all.iter()
                .filter(|finding| finding.location.path_string() != path)
                .cloned()
                .collect()
        };
        assert_eq!(headroom(&without("a/Sums.java"), Verdict::WeakNow), 1);
        assert_eq!(headroom(&without("a/Box.java"), Verdict::Unknown), 0);
        // Everything removed: two RSA calls, MD5, and the RSA constant,
        // which the CBOM lists with the calls. The DSA constant is not
        // counted.
        assert_eq!(headroom(&[], Verdict::QuantumVulnerable), 4);
        // Files the scan leaves out are not counted.
        let tests = Exclude::new(&["/a/Keys.java".to_owned(), "Sums.java".to_owned()]).unwrap();
        assert_eq!(
            baseline.headroom(&[], &Policy::default(), Verdict::QuantumVulnerable, &tests),
            1
        );
    }

    #[test]
    fn one_call_in_two_assets_of_one_name_is_two_occurrences_still_there() {
        // As two uses of one call, through one API on one line.
        let first = call(Algorithm::Rsa, "a/Keys.java", 7, "Cipher.getInstance")
            .with_primitive(Primitive::Pke);
        let second = first.clone().with_primitive(Primitive::Signature);
        let findings = [first, second];
        let baseline = baseline_of(&findings);
        assert_eq!(listed(&baseline), 2);
        let none = Exclude::new(&[] as &[String]).unwrap();
        assert_eq!(
            baseline.headroom(
                &findings,
                &Policy::default(),
                Verdict::QuantumVulnerable,
                &none
            ),
            0
        );
        assert_eq!(
            baseline.headroom(
                &findings[..1],
                &Policy::default(),
                Verdict::QuantumVulnerable,
                &none
            ),
            1
        );
    }

    /// A baseline that lists `MD5withRSA` at one place, in an asset for each
    /// of `verdicts`.
    fn baseline_listing(verdicts: &[&str]) -> Baseline {
        let assets: Vec<String> = verdicts
            .iter()
            .map(|verdict| {
                format!(
                    r#"{{"type": "cryptographic-asset", "name": "MD5withRSA",
                        "properties": [{{"name": "shorline:rule", "value": "java/jca/test"}},
                                       {{"name": "shorline:verdict", "value": "{verdict}"}}],
                        "evidence": {{"occurrences": [
                            {{"location": "a/Keys.java", "symbol": "Signature.getInstance"}}]}}}}"#
                )
            })
            .collect();
        let text = format!(
            r#"{{"bomFormat": "CycloneDX",
                "metadata": {{"tools": {{"components": [{{"name": "shorline"}}]}}}},
                "components": [{}]}}"#,
            assets.join(", ")
        );
        Baseline::parse(text.as_bytes()).unwrap()
    }

    /// A call at the place of [`baseline_listing`], of an algorithm with the
    /// same name and the verdict `verdict`.
    fn call_rated(verdict: Verdict, line: u32) -> Finding {
        let name = "MD5withRSA".to_owned();
        let over = |hash| Parameters::default().with_digest(Digest::new(hash));
        let (algorithm, parameters) = match verdict {
            Verdict::WeakNow => (Algorithm::Rsa, over(Algorithm::Md5)),
            Verdict::QuantumVulnerable => {
                (Algorithm::Rsa, over(Algorithm::Other("MD5".to_owned())))
            }
            _ => (Algorithm::Other(name.clone()), Parameters::default()),
        };
        let finding = call(algorithm, "a/Keys.java", line, "Signature.getInstance")
            .with_parameters(parameters);
        assert_eq!(asset_name(&finding), name);
        assert_eq!(Policy::default().verdict_of(&finding), verdict);
        finding
    }

    #[test]
    fn a_use_counts_as_listed_with_its_verdict_or_a_worse_one() {
        const UNKNOWN: Verdict = Verdict::Unknown;
        const QUANTUM: Verdict = Verdict::QuantumVulnerable;
        const WEAK: Verdict = Verdict::WeakNow;
        let none = Exclude::new(&[] as &[String]).unwrap();
        // The verdicts listed, those of the calls now, the gate's level,
        // the numbers of a new use (now, before, milder, unrated), and the
        // headroom.
        for (listed, now, threshold, new, headroom) in [
            // The same verdict, and a milder one than is listed.
            (
                &["quantum-vulnerable"][..],
                &[QUANTUM][..],
                QUANTUM,
                None,
                0,
            ),
            (&["weak-now"], &[QUANTUM], QUANTUM, None, 0),
            (&["weak-now"], &[UNKNOWN], QUANTUM, None, 0),
            // A worse one, at either level.
            (&["fine"], &[WEAK], QUANTUM, Some((1, 0, 1, 0)), 0),
            (&["unknown"], &[QUANTUM], QUANTUM, Some((1, 0, 1, 0)), 0),
            (
                &["quantum-vulnerable"],
                &[WEAK],
                QUANTUM,
                Some((1, 0, 1, 0)),
                0,
            ),
            (
                &["quantum-vulnerable"],
                &[WEAK],
                WEAK,
                Some((1, 0, 1, 0)),
                0,
            ),
            // Worse, but under the gate's level.
            (&["unknown"], &[QUANTUM], WEAK, None, 0),
            // A verdict this version does not know covers no use.
            (&["broken"], &[QUANTUM], QUANTUM, Some((1, 0, 0, 1)), 0),
            (
                &["weak-now", "broken", "unknown"],
                &[WEAK, WEAK, WEAK],
                QUANTUM,
                Some((3, 1, 1, 1)),
                0,
            ),
            (&[], &[QUANTUM], QUANTUM, Some((1, 0, 0, 0)), 0),
            // Several: each listed use covers one call, in any order.
            (
                &["quantum-vulnerable", "weak-now"],
                &[QUANTUM, WEAK],
                QUANTUM,
                None,
                0,
            ),
            (
                &["weak-now", "quantum-vulnerable"],
                &[WEAK, WEAK],
                QUANTUM,
                Some((2, 1, 1, 0)),
                0,
            ),
            (
                &["quantum-vulnerable", "quantum-vulnerable"],
                &[WEAK, QUANTUM],
                QUANTUM,
                Some((2, 1, 1, 0)),
                0,
            ),
            (
                &["fine", "weak-now", "unknown"],
                &[QUANTUM, QUANTUM],
                QUANTUM,
                Some((2, 1, 2, 0)),
                0,
            ),
            // Uses removed: only one listed at the level lets another pass.
            (&["quantum-vulnerable", "fine"], &[], QUANTUM, None, 1),
            (&["quantum-vulnerable", "weak-now"], &[], QUANTUM, None, 2),
            (&["quantum-vulnerable", "weak-now"], &[], WEAK, None, 1),
            (&["broken"], &[], QUANTUM, None, 0),
            // The one left is the one listed under the level.
            (&["weak-now", "unknown"], &[UNKNOWN], QUANTUM, None, 1),
            (&["weak-now", "unknown"], &[WEAK], QUANTUM, None, 0),
            // The one left has a milder verdict now.
            (&["weak-now", "weak-now"], &[UNKNOWN], QUANTUM, None, 1),
        ] {
            let baseline = baseline_listing(listed);
            let findings: Vec<Finding> = (1_u32..)
                .zip(now)
                .map(|(line, &verdict)| call_rated(verdict, line))
                .collect();
            let policy = Policy::default();
            let numbers: Vec<(usize, usize, usize, usize)> = baseline
                .new_uses(&findings, &policy, threshold)
                .iter()
                .map(|new| (new.now, new.before, new.milder, new.unrated))
                .collect();
            let case = format!("{listed:?}, then {now:?}, at {threshold}");
            assert_eq!(numbers, Vec::from_iter(new), "{case}");
            assert_eq!(
                baseline.headroom(&findings, &policy, threshold, &none),
                headroom,
                "{case}"
            );
        }
    }

    #[test]
    fn one_call_with_two_verdicts_has_the_worse() {
        // As two findings of one call, on one line, with the same text.
        let both = [
            call_rated(Verdict::WeakNow, 7),
            call_rated(Verdict::QuantumVulnerable, 7),
        ];
        let new = |listed: &[Finding], now: &[Finding]| new_counts(&baseline_of(listed), now);
        let one_new = [("a/Keys.java".to_owned(), 1)];
        assert_eq!(new(&both, &both), []);
        assert_eq!(new(&both[..1], &both), []);
        assert_eq!(new(&both[1..], &both), one_new);
        let reversed = [both[1].clone(), both[0].clone()];
        assert_eq!(new(&both[1..], &reversed), one_new);
    }

    #[test]
    fn a_verdict_is_read_by_the_name_the_cbom_gives_it() {
        for verdict in [
            Verdict::Fine,
            Verdict::Unknown,
            Verdict::QuantumVulnerable,
            Verdict::WeakNow,
        ] {
            assert_eq!(verdict_named(&verdict.to_string()), Some(verdict));
        }
        assert_eq!(verdict_named("broken"), None);
    }

    #[test]
    fn a_name_with_a_line_break_matches_its_name_in_the_cbom() {
        let findings = [call(
            Algorithm::Other("EC\r\nP-256\t".to_owned()),
            "a/Keys.java",
            7,
            "KeyPairGenerator.getInstance",
        )];
        let baseline = baseline_of(&findings);
        let new = baseline.new_uses(&findings, &Policy::default(), Verdict::Unknown);
        assert!(new.is_empty(), "{new:?}");
    }

    #[test]
    fn the_version_that_wrote_it_is_kept() {
        let baseline = baseline_of(&[]);
        assert_eq!(baseline.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn what_is_no_cbom_of_shorline_is_refused() {
        let reasons = |text: &str| format!("{:#}", Baseline::parse(text.as_bytes()).unwrap_err());
        assert!(reasons("{").contains("it is not JSON"));
        assert!(reasons("{} x").contains("it is not JSON"));
        assert!(reasons("[]").contains("not a CBOM Shorline wrote"));
        // CycloneDX 1.4 and other tools may give the tools as a list.
        let listed_tools = r#"{"bomFormat": "CycloneDX",
            "metadata": {"tools": [{"name": "cdxgen"}]}}"#;
        let reason = reasons(listed_tools);
        assert!(reason.contains("not a CBOM Shorline wrote"), "{reason}");
        assert!(!reason.contains("not JSON"), "{reason}");
        assert!(reasons(r#"{"bomFormat": "SPDX"}"#).contains("not a CycloneDX document"));
        let other_tool = r#"{"bomFormat": "CycloneDX",
            "metadata": {"tools": {"components": [{"name": "cdxgen"}]}}}"#;
        assert!(reasons(other_tool).contains("no tool in it is named shorline"));
        assert!(reasons(r#"{"bomFormat": "CycloneDX"}"#).contains("named shorline"));
    }

    #[test]
    fn a_baseline_over_the_limit_is_refused_unread() {
        let limit = usize::try_from(MAX_BASELINE_BYTES).unwrap();
        let mut text = br#"{"bomFormat": "CycloneDX"}"#.to_vec();
        text.resize(limit.saturating_add(1), b' ');
        let error = format!("{:#}", Baseline::parse(&text).unwrap_err());
        assert!(error.contains("larger than"), "{error}");
        text.truncate(limit);
        let error = format!("{:#}", Baseline::parse(&text).unwrap_err());
        assert!(error.contains("named shorline"), "{error}");
    }

    #[test]
    fn utf16_is_named_and_a_utf8_byte_order_mark_is_skipped() {
        let mut document = Vec::new();
        let options = BomOptions::stamped("app".to_owned()).unwrap();
        write_cyclonedx_json(&keys(), &options, &mut document).unwrap();
        let text = String::from_utf8(document.clone()).unwrap();

        for (mark, little_endian) in [([0xff, 0xfe], true), ([0xfe, 0xff], false)] {
            let mut utf16 = mark.to_vec();
            for unit in text.encode_utf16() {
                utf16.extend(if little_endian {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
            let error = format!("{:#}", Baseline::parse(&utf16).unwrap_err());
            assert!(error.contains("it is UTF-16 text"), "{error}");
        }

        let mut marked = b"\xef\xbb\xbf".to_vec();
        marked.extend(&document);
        assert_eq!(listed(&Baseline::parse(&marked).unwrap()), 3);
    }

    /// A CBOM of Shorline with `nested` as the value of a key that a
    /// baseline is not read for.
    fn with_skipped_value(nested: &str) -> String {
        format!(
            r#"{{"bomFormat": "CycloneDX", "x": {nested},
                "metadata": {{"tools": {{"components": [{{"name": "shorline"}}]}}}}}}"#
        )
    }

    #[test]
    fn deep_nesting_overflows_no_stack() {
        // In a part that is skipped, it is read past.
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        let baseline = Baseline::parse(with_skipped_value(&deep).as_bytes()).unwrap();
        assert_eq!(listed(&baseline), 0);
        // In a part that is read, it is refused.
        let text = format!(r#"{{"bomFormat": "CycloneDX", "components": {deep}}}"#);
        let error = format!("{:#}", Baseline::parse(text.as_bytes()).unwrap_err());
        assert!(error.contains("not a CBOM Shorline wrote"), "{error}");
        // Unbalanced, it is no JSON.
        let open = with_skipped_value(&"[".repeat(100_000));
        let error = format!("{:#}", Baseline::parse(open.as_bytes()).unwrap_err());
        assert!(error.contains("it is not JSON"), "{error}");
    }

    /// A key built from bytes, as the analyzer reports it.
    fn key(algorithm: Algorithm, path: &str, line: u32) -> Finding {
        let mut key = call(algorithm, path, line, "new SecretKeySpec").with_material_bits(64);
        key.kind = FindingKind::KeyMaterial;
        key
    }

    #[test]
    fn a_retired_protocol_is_a_use_like_any_other() {
        let context = |protocol: Protocol, line| {
            let mut context = call(Algorithm::Md5, "a/Tls.java", line, "SSLContext.getInstance")
                .with_protocol(protocol);
            context.kind = FindingKind::Protocol;
            context.algorithm = None;
            context
        };
        let before = [
            context(Protocol::Tls11, 3),
            context(Protocol::Tls11, 4),
            context(Protocol::Tls12, 5),
        ];
        let baseline = baseline_of(&before);
        assert_eq!(listed(&baseline), 3);
        let new = |findings: &[Finding]| {
            baseline.new_uses(findings, &Policy::default(), Verdict::WeakNow)
        };

        assert_eq!(new(&before).len(), 0);
        // Another version, and one more of a version the baseline lists.
        let mut after = before.to_vec();
        after.push(context(Protocol::Tls10, 6));
        after.push(context(Protocol::Tls11, 7));
        after.push(context(Protocol::Tls12, 8));
        let places: Vec<(String, usize)> = new(&after)
            .into_iter()
            .map(|new_use| (new_use.place.algorithm.clone(), new_use.count()))
            .collect();
        assert_eq!(
            places,
            [("TLS 1.0".to_owned(), 1), ("TLS 1.1".to_owned(), 1)]
        );
        // A retired version the code no longer has is left over.
        let none = Exclude::new(&[] as &[String]).unwrap();
        let gone = |findings: &[Finding]| {
            baseline.headroom(findings, &Policy::default(), Verdict::WeakNow, &none)
        };
        assert_eq!(gone(&before), 0);
        assert_eq!(gone(&before[1..]), 1);
        assert_eq!(gone(&before[..2]), 0);
    }

    #[test]
    fn a_key_built_from_bytes_is_no_use_in_the_baseline_or_the_scan() {
        let mut before = keys();
        before.push(key(Algorithm::Des, "a/Keys.java", 20));
        before.push(key(Algorithm::Des, "a/Other.java", 4));
        let baseline = baseline_of(&before);
        // The baseline holds the calls and not the keys.
        assert_eq!(listed(&baseline), 3);

        // More keys are not new uses, whatever their verdict.
        let mut more = before.clone();
        more.push(key(Algorithm::Des, "a/Keys.java", 30));
        more.push(key(Algorithm::Des, "a/New.java", 1));
        assert_eq!(
            baseline
                .new_uses(&more, &Policy::default(), Verdict::Fine)
                .len(),
            0
        );
        // And keys removed leave no room for a new use.
        let none = Exclude::new(&[] as &[String]).unwrap();
        assert_eq!(
            baseline.headroom(&keys(), &Policy::default(), Verdict::Fine, &none),
            0
        );
    }
}
