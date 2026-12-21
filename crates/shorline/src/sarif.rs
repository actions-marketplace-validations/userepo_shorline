//! The findings as SARIF 2.1.0, the format GitHub code scanning reads.
//!
//! One result for each call whose verdict is quantum-vulnerable or weak
//! now. GitHub takes an alert's severity from its rule, so a rule here is
//! the problem, such as `weak-now/sha-1`, and not the rule that detected
//! the call, which one result carries as a property.

use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;

use serde::Serialize;
use shorline_core::{
    Algorithm, Concern, Confidence, Finding, FindingKind, LineNumber, Policy, Variant, Verdict,
};

use crate::report::shown_algorithm;

/// The most results GitHub takes in one run. It rejects a file with more.
pub(crate) const MAX_RESULTS: usize = 25_000;

/// A SARIF document, and what it leaves out.
#[derive(Debug)]
pub(crate) struct Sarif {
    /// The document as JSON.
    pub(crate) document: String,
    /// How many results past the limit are left out, the least urgent first.
    pub(crate) dropped: usize,
}

/// Writes the calls among `findings` that need attention, at most `limit`
/// of them. The others are left out, the least urgent first.
///
/// `prefix` is the scanned directory's path from the root of its
/// repository, with forward slashes, and empty for the root itself: GitHub
/// reads every path from there.
pub(crate) fn sarif(
    findings: &[Finding],
    policy: &Policy,
    prefix: &str,
    limit: usize,
) -> serde_json::Result<Sarif> {
    let mut seen = BTreeSet::new();
    let mut results = Vec::new();
    for finding in findings {
        if !matches!(
            finding.kind,
            FindingKind::SourceCall | FindingKind::Protocol
        ) {
            continue;
        }
        let Some(concern) = policy.concern_of(finding) else {
            continue;
        };
        let Some(rule_index) = rule_index(&concern) else {
            continue;
        };
        let name = finding.variant_name();
        let uri = uri(prefix, &finding.location.path_string());
        let line = finding.location.line.map(LineNumber::get);
        // Two calls on one line that give the same result are one alert.
        if !seen.insert((rule_index, uri.clone(), line, name.clone())) {
            continue;
        }
        let verdict = concern.verdict();
        let result = ResultEntry {
            rule_id: RULES.get(rule_index).map_or("", |rule| rule.id),
            rule_index,
            level: level(verdict),
            message: Text {
                text: message(&name, finding, &concern, policy),
            },
            locations: [Location {
                physical_location: PhysicalLocation {
                    artifact_location: ArtifactLocation {
                        uri,
                        uri_base_id: "%SRCROOT%",
                    },
                    region: line.map(|start_line| Region { start_line }),
                },
            }],
            properties: ResultProperties {
                rule: finding.rule_id.as_str().to_owned(),
                algorithm: name,
            },
        };
        results.push((verdict, result));
    }
    let dropped = results.len().saturating_sub(limit);
    if dropped > 0 {
        // Stable, so the results of one verdict stay in path order.
        results.sort_by_key(|(verdict, _)| std::cmp::Reverse(*verdict));
        results.truncate(limit);
    }
    let log = Log {
        schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: [Run {
            tool: Tool {
                driver: Driver {
                    name: "Shorline",
                    semantic_version: env!("CARGO_PKG_VERSION"),
                    information_uri: env!("CARGO_PKG_REPOSITORY"),
                    rules: RULES.iter().map(|rule| rule.document(policy)).collect(),
                },
            },
            results: results.into_iter().map(|(_, result)| result).collect(),
        }],
    };
    let mut document = serde_json::to_string_pretty(&log)?;
    document.push('\n');
    Ok(Sarif { document, dropped })
}

/// The path of `directory` from the root of the repository that holds it,
/// with forward slashes; empty when it is the root, or in no repository.
///
/// The root is the nearest directory, upward from `directory`, with a
/// `.git` in it.
pub(crate) fn path_in_repository(directory: &Path) -> String {
    let Ok(directory) = directory.canonicalize() else {
        return String::new();
    };
    directory
        .ancestors()
        .find(|ancestor| ancestor.join(".git").exists())
        .and_then(|root| directory.strip_prefix(root).ok())
        .map_or_default(|below| {
            below
                .components()
                .map(|part| part.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/")
        })
}

/// `path` below `prefix` as a relative URI: every character but letters,
/// digits, `-`, `.`, `_`, `~` and the slashes between names is
/// percent-encoded.
fn uri(prefix: &str, path: &str) -> String {
    let mut uri = String::with_capacity(prefix.len().saturating_add(path.len()));
    let parts = prefix.split('/').chain(path.split('/'));
    for part in parts.filter(|part| !part.is_empty()) {
        if !uri.is_empty() {
            uri.push('/');
        }
        for byte in part.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                uri.push(char::from(byte));
            } else {
                // Writing to a `String` does not fail.
                let _ = write!(uri, "%{byte:02X}");
            }
        }
    }
    uri
}

/// What a result says: the algorithm or protocol as the scan names it,
/// what is wrong with it, and whether it is a default.
///
/// The cause is named where the name alone does not say it: a scheme
/// built on a weak hash or cipher, and a cipher keyed from a password,
/// whose name gives a hash too.
fn message(name: &str, finding: &Finding, concern: &Concern, policy: &Policy) -> String {
    let (problem, other) = if let Concern::RetiredProtocol(protocol) = concern {
        // Only a version this model knows is retired, so the name holds no
        // text from the code.
        let problem = format!("{protocol} is weak now: this version is retired.");
        (problem, "version")
    } else {
        (problem(name, finding, concern, policy), "algorithm")
    };
    if finding.confidence == Confidence::Default {
        format!("{problem} It is a default: code elsewhere can pick another {other}.")
    } else {
        problem
    }
}

/// The algorithm as the scan names it, and what is wrong with it.
fn problem(name: &str, finding: &Finding, concern: &Concern, policy: &Policy) -> String {
    let algorithm = finding.algorithm.as_ref();
    let name = shown_name(name, algorithm);
    match concern {
        Concern::Weak(cause)
            if Some(cause) != algorithm || finding.parameters.derivation.is_some() =>
        {
            format!("{name} is weak now: it uses {cause}.")
        }
        Concern::ShortKey => format!(
            "{name} is weak now: its key is under {} bits.",
            policy.min_modulus_bits
        ),
        // The verdict picks the words, so that a concern added to the model
        // is never called weak when it is not.
        _ if concern.verdict() == Verdict::QuantumVulnerable => {
            format!("{name} is quantum-vulnerable.")
        }
        _ => format!("{name} is weak now."),
    }
}

/// The name a message gives a use of `algorithm`: `name`, as the scan
/// names it, unless it could be markup.
///
/// A name may hold text from the scanned code, such as a curve's name.
/// GitHub takes `[text](target)` in a message for a link, whatever escape
/// SARIF puts before the bracket, and keeps the message as Markdown too,
/// where an address is a link as well. So nothing is escaped here: a name
/// with anything but letters, digits, `-`, `_`, `/`, `.` and `+` gives way
/// to the family's own name, which says less and holds no text from the
/// code.
fn shown_name(name: &str, algorithm: Option<&Algorithm>) -> String {
    let plain = |character: char| {
        character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '/' | '.' | '+')
    };
    if name.chars().all(plain) {
        return shown_algorithm(name);
    }
    match algorithm {
        // The family's name is the code's text too.
        Some(Algorithm::Other(_)) | None => "This algorithm".to_owned(),
        Some(algorithm) => algorithm.to_string(),
    }
}

fn level(verdict: Verdict) -> &'static str {
    if verdict == Verdict::WeakNow {
        "error"
    } else {
        "warning"
    }
}

/// The place of the rule for `concern` in [`RULES`]; `None` for a concern
/// with no rule.
fn rule_index(concern: &Concern) -> Option<usize> {
    let id = rule_id(concern)?;
    RULES.iter().position(|rule| rule.id == id)
}

fn rule_id(concern: &Concern) -> Option<&'static str> {
    Some(match concern {
        Concern::ShortKey => "weak-now/short-key",
        Concern::RetiredProtocol(_) => "weak-now/retired-tls",
        Concern::Weak(algorithm) => match algorithm {
            Algorithm::Md2 => "weak-now/md2",
            Algorithm::Md4 => "weak-now/md4",
            Algorithm::Md5 => "weak-now/md5",
            Algorithm::Sha1 => "weak-now/sha-1",
            Algorithm::Des => "weak-now/des",
            Algorithm::TripleDes => "weak-now/3des",
            Algorithm::Rc2 => "weak-now/rc2",
            Algorithm::Rc4 => "weak-now/rc4",
            Algorithm::Blowfish
            | Algorithm::Cast5
            | Algorithm::Idea
            | Algorithm::Skipjack
            | Algorithm::Tea
            | Algorithm::Xtea
            | Algorithm::Rc5 => "weak-now/64-bit-block",
            _ => return None,
        },
        Concern::QuantumVulnerableVariant(variant) => match variant {
            Variant::X931Signature => "quantum-vulnerable/rsa-x931",
            Variant::Pkcs1Encryption => "quantum-vulnerable/rsa-pkcs1",
            _ => return None,
        },
        Concern::QuantumVulnerable(algorithm) => match algorithm {
            Algorithm::Rsa => "quantum-vulnerable/rsa",
            Algorithm::Dsa => "quantum-vulnerable/dsa",
            Algorithm::Dh => "quantum-vulnerable/dh",
            Algorithm::Mqv => "quantum-vulnerable/mqv",
            Algorithm::ElGamal => "quantum-vulnerable/elgamal",
            Algorithm::Dhies => "quantum-vulnerable/dhies",
            Algorithm::Ec => "quantum-vulnerable/ec",
            Algorithm::Ecdsa => "quantum-vulnerable/ecdsa",
            Algorithm::Ecdh => "quantum-vulnerable/ecdh",
            Algorithm::Xdh => "quantum-vulnerable/xdh",
            Algorithm::Ecmqv => "quantum-vulnerable/ecmqv",
            Algorithm::Ecnr => "quantum-vulnerable/ecnr",
            Algorithm::Ecies => "quantum-vulnerable/ecies",
            Algorithm::EdDsa => "quantum-vulnerable/eddsa",
            Algorithm::Sm2 => "quantum-vulnerable/sm2",
            _ => return None,
        },
        _ => return None,
    })
}

/// What a quantum-vulnerable algorithm is used for, which decides what
/// replaces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    Signatures,
    /// Key agreement, or public-key encryption.
    KeyEstablishment,
    Both,
}

/// One problem a result can report.
#[derive(Debug)]
struct RuleText {
    id: &'static str,
    /// The algorithm or protocol, as the rule's title names it.
    subject: &'static str,
    kind: Kind,
}

#[derive(Debug)]
enum Kind {
    WeakNow {
        /// What is wrong today.
        problem: &'static str,
        /// What to use instead.
        instead: &'static str,
    },
    QuantumVulnerable {
        /// What follows the subject where it is first explained, such as
        /// ` key agreement`; may be empty.
        gloss: &'static str,
        used_for: Use,
        /// What NIST says about when its use ends.
        dates: &'static str,
    },
}

const fn weak(
    id: &'static str,
    subject: &'static str,
    problem: &'static str,
    instead: &'static str,
) -> RuleText {
    let kind = Kind::WeakNow { problem, instead };
    RuleText { id, subject, kind }
}

const fn quantum(
    id: &'static str,
    subject: &'static str,
    gloss: &'static str,
    used_for: Use,
) -> RuleText {
    quantum_dated(id, subject, gloss, used_for, DATES)
}

/// A quantum-vulnerable rule, with what NIST says about the end of the
/// algorithm's use.
const fn quantum_dated(
    id: &'static str,
    subject: &'static str,
    gloss: &'static str,
    used_for: Use,
    dates: &'static str,
) -> RuleText {
    let kind = Kind::QuantumVulnerable {
        gloss,
        used_for,
        dates,
    };
    RuleText { id, subject, kind }
}

const HASH_INSTEAD: &str = "Use SHA-256, SHA-384, SHA-512 or SHA-3.";
const CIPHER_INSTEAD: &str = "Use AES in GCM mode, or ChaCha20-Poly1305. For a key from a \
                              password, derive it with PBKDF2, as \
                              PBEWithHmacSHA256AndAES_256 does.";

/// Every rule, in the order the document lists them. A rule's place here
/// is its `ruleIndex`.
const RULES: &[RuleText] = &[
    weak(
        "weak-now/md2",
        "MD2",
        "MD2 is obsolete: collision and preimage attacks on it are known. RFC 6149 retired it in \
         2011.",
        HASH_INSTEAD,
    ),
    weak(
        "weak-now/md4",
        "MD4",
        "MD4 is broken: collisions take a fraction of a second, and preimage attacks are known. \
         RFC 6150 retired it in 2011.",
        HASH_INSTEAD,
    ),
    weak(
        "weak-now/md5",
        "MD5",
        "MD5 is broken: collisions have been practical since 2004 and have been used to forge \
         certificates.",
        HASH_INSTEAD,
    ),
    weak(
        "weak-now/sha-1",
        "SHA-1",
        "SHA-1 is broken: a collision was published in 2017, and a chosen-prefix collision in \
         2020. NIST retires SHA-1 by the end of 2030.",
        HASH_INSTEAD,
    ),
    weak(
        "weak-now/des",
        "DES",
        "DES has a 56-bit key, which was first found by brute force in 1998. NIST withdrew the \
         standard in 2005.",
        CIPHER_INSTEAD,
    ),
    weak(
        "weak-now/3des",
        "Triple DES",
        "Triple DES has a 64-bit block, so a key that encrypts much data leaks plaintext \
         (Sweet32, 2016). NIST disallows it for encryption after 2023.",
        CIPHER_INSTEAD,
    ),
    weak(
        "weak-now/rc2",
        "RC2",
        "RC2 dates from 1987. It has a 64-bit block, is often used with 40-bit keys, and has a \
         known related-key attack.",
        CIPHER_INSTEAD,
    ),
    weak(
        "weak-now/rc4",
        "RC4",
        "RC4's keystream is biased, which has been used to recover plaintext. RFC 7465 forbids \
         it in TLS.",
        CIPHER_INSTEAD,
    ),
    weak(
        "weak-now/64-bit-block",
        "A cipher with a 64-bit block",
        "Blowfish, CAST5, IDEA, Skipjack, TEA, XTEA and RC5 have a 64-bit block, so a key that \
         encrypts much data leaks plaintext (Sweet32, 2016): after about 32 GB, blocks start to \
         repeat. NIST approves none of them for encryption.",
        CIPHER_INSTEAD,
    ),
    weak(
        "weak-now/short-key",
        "A short RSA, DSA or Diffie-Hellman key",
        "A key with a modulus under {bits} bits is too short: NIST SP 800-131A accepts none \
         under 2048 bits, which give less than 112 bits of security. That holds for RSA, DSA, \
         Diffie-Hellman, MQV, DHIES and ElGamal.",
        "Use a key of at least {bits} bits now. For DSA, DHIES and ElGamal a longer key is not \
         enough: NIST does not approve them for new use. Every algorithm named here is also \
         quantum-vulnerable, so plan the move to ML-KEM (FIPS 203), ML-DSA (FIPS 204) or \
         SLH-DSA (FIPS 205).",
    ),
    weak(
        "weak-now/retired-tls",
        "A retired SSL or TLS version",
        "SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1 and DTLS 1.0 are retired: RFC 6176, RFC 7568 and RFC \
         8996 forbid them. Current JDKs turn them off, so a client that asks for one may not \
         connect at all. A server made with a name those JDKs still accept is not limited by \
         it: it runs TLS 1.3 and TLS 1.2 all the same, or DTLS 1.2 over datagrams.",
        "Ask for TLS, which gives TLS 1.3 and TLS 1.2 in current JDKs, or for TLSv1.3 by name. \
         For datagrams, ask for DTLS.",
    ),
    quantum("quantum-vulnerable/rsa", "RSA", "", Use::Both),
    quantum_dated(
        "quantum-vulnerable/rsa-x931",
        "An RSA signature in the X9.31 format",
        "",
        Use::Signatures,
        X931_DATES,
    ),
    quantum_dated(
        "quantum-vulnerable/rsa-pkcs1",
        "RSA encryption with PKCS #1 v1.5 padding",
        "",
        // A cipher with this padding can sign too, which its call does not
        // show.
        Use::Both,
        PKCS1_DATES,
    ),
    quantum_dated(
        "quantum-vulnerable/dsa",
        "DSA",
        "",
        Use::Signatures,
        DSA_DATES,
    ),
    quantum(
        "quantum-vulnerable/dh",
        "Diffie-Hellman",
        " key agreement",
        Use::KeyEstablishment,
    ),
    quantum(
        "quantum-vulnerable/mqv",
        "MQV",
        " key agreement",
        Use::KeyEstablishment,
    ),
    quantum_dated(
        "quantum-vulnerable/elgamal",
        "ElGamal",
        " encryption",
        Use::KeyEstablishment,
        UNLISTED,
    ),
    quantum_dated(
        "quantum-vulnerable/dhies",
        "DHIES",
        " (integrated encryption over Diffie-Hellman)",
        Use::KeyEstablishment,
        UNLISTED,
    ),
    quantum(
        "quantum-vulnerable/ec",
        "An elliptic-curve key",
        "",
        Use::Both,
    ),
    quantum("quantum-vulnerable/ecdsa", "ECDSA", "", Use::Signatures),
    quantum(
        "quantum-vulnerable/ecdh",
        "ECDH",
        " (elliptic-curve Diffie-Hellman)",
        Use::KeyEstablishment,
    ),
    quantum_dated(
        "quantum-vulnerable/xdh",
        "Key agreement with X25519 or X448",
        "",
        Use::KeyEstablishment,
        XDH_DATES,
    ),
    quantum(
        "quantum-vulnerable/ecmqv",
        "ECMQV",
        " (elliptic-curve MQV key agreement)",
        Use::KeyEstablishment,
    ),
    quantum_dated(
        "quantum-vulnerable/ecnr",
        "ECNR",
        " (the elliptic-curve Nyberg-Rueppel signature)",
        Use::Signatures,
        UNLISTED,
    ),
    quantum_dated(
        "quantum-vulnerable/ecies",
        "ECIES",
        " (integrated encryption over elliptic curves)",
        Use::KeyEstablishment,
        UNLISTED,
    ),
    quantum(
        "quantum-vulnerable/eddsa",
        "EdDSA",
        " (Ed25519 and Ed448 included)",
        Use::Signatures,
    ),
    quantum_dated("quantum-vulnerable/sm2", "SM2", "", Use::Both, UNLISTED),
];

/// The score GitHub turns into "high", which fails a pull request check
/// by default. GitHub's own scanner gives it to its rules for weak
/// algorithms.
const WEAK_NOW_SEVERITY: &str = "7.5";

/// The score GitHub turns into "medium", which does not.
const QUANTUM_VULNERABLE_SEVERITY: &str = "5.0";

const DATES: &str = "NIST IR 8547 sets two dates for the quantum-vulnerable public-key \
                     algorithms NIST approves: deprecated after 2030, disallowed after 2035.";

/// IR 8547 does not list DSA: NIST withdrew it for signing before that report.
const DSA_DATES: &str = "NIST no longer approves DSA for new signatures: since 2023, FIPS 186-5 \
                         keeps it only to verify existing ones.";

/// FIPS 186-5 drops the X9.31 format and keeps RSA signatures.
const X931_DATES: &str = "NIST no longer approves X9.31 for new signatures: FIPS 186-5 removed \
                          the format from the standard in 2023.";

/// SP 800-131A rules out this padding and keeps RSA key transport.
const PKCS1_DATES: &str = "NIST no longer approves this padding for key transport: SP 800-131A \
                           disallows it after 2023.";

/// For an algorithm IR 8547 does not list: its tables hold every
/// quantum-vulnerable algorithm NIST approves.
const UNLISTED: &str = "This algorithm is not among the quantum-vulnerable algorithms NIST \
                        approves. NIST IR 8547 deprecates those after 2030 and disallows them \
                        after 2035.";

/// What `UNLISTED` says, for two algorithms that are in wide use: the alert
/// is for what a quantum computer will do, not for a flaw they have now.
const XDH_DATES: &str = "X25519 and X448 are widely used, and nothing breaks them today. A quantum \
                         computer will, as it will ECDH on any curve. NIST's transition dates are \
                         for the algorithms it approves. It does not approve these two, so they \
                         have no date.";

const RECORDED: &str = "What is encrypted today can be recorded and decrypted once such a \
                        computer exists, so data that must stay secret for years is at risk now.";

impl RuleText {
    fn verdict(&self) -> Verdict {
        match self.kind {
            Kind::WeakNow { .. } => Verdict::WeakNow,
            Kind::QuantumVulnerable { .. } => Verdict::QuantumVulnerable,
        }
    }

    /// The paragraphs that say what is wrong, the first in a sentence or two.
    fn background(&self) -> Vec<String> {
        match self.kind {
            Kind::WeakNow { problem, .. } => vec![problem.to_owned()],
            Kind::QuantumVulnerable {
                gloss,
                used_for,
                dates,
            } => {
                let problem = format!(
                    "{}{gloss} can be broken by a large quantum computer running Shor's algorithm.",
                    self.subject
                );
                let dates = if used_for == Use::Signatures {
                    dates.to_owned()
                } else {
                    format!("{dates} {RECORDED}")
                };
                vec![problem, dates]
            }
        }
    }

    /// What to use instead.
    fn instead(&self) -> &'static str {
        match self.kind {
            Kind::WeakNow { instead, .. } => instead,
            Kind::QuantumVulnerable { used_for, .. } => match used_for {
                Use::Signatures => "Move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
                Use::KeyEstablishment => "Move to ML-KEM (FIPS 203).",
                Use::Both => {
                    "Move to ML-KEM (FIPS 203) for key establishment and encryption, and to \
                     ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures."
                }
            },
        }
    }

    /// The rule as SARIF. `{bits}` in its text is the shortest modulus
    /// `policy` accepts.
    fn document(&self, policy: &Policy) -> Rule {
        let bits = policy.min_modulus_bits.to_string();
        let fill = |text: &str| text.replace("{bits}", &bits);
        let verdict = self.verdict();
        let (title, severity) = if verdict == Verdict::WeakNow {
            ("is weak now", WEAK_NOW_SEVERITY)
        } else {
            ("is quantum-vulnerable", QUANTUM_VULNERABLE_SEVERITY)
        };
        let subject = self.subject;
        let background: Vec<String> = self.background().iter().map(|text| fill(text)).collect();
        let problem = background.first().cloned().unwrap_or_default();
        let background = background.join("\n\n");
        let instead = fill(self.instead());
        Rule {
            id: self.id,
            name: format!("{subject} {title}"),
            short_description: Text {
                text: format!("{subject} {title}."),
            },
            full_description: Text {
                text: format!("{problem} {instead}"),
            },
            help: Help {
                text: format!("{background}\n\nWhat to do: {instead}"),
                markdown: format!("{background}\n\n**What to do:** {instead}"),
            },
            default_configuration: Configuration {
                level: level(verdict),
            },
            properties: RuleProperties {
                tags: [
                    "security".to_owned(),
                    "cryptography".to_owned(),
                    verdict.to_string(),
                ],
                precision: "high",
                security_severity: severity,
            },
        }
    }
}

// The part of SARIF 2.1.0 that GitHub code scanning uses.

#[derive(Debug, Serialize)]
struct Log {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: [Run; 1],
}

#[derive(Debug, Serialize)]
struct Run {
    tool: Tool,
    results: Vec<ResultEntry>,
}

#[derive(Debug, Serialize)]
struct Tool {
    driver: Driver,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Driver {
    name: &'static str,
    semantic_version: &'static str,
    information_uri: &'static str,
    rules: Vec<Rule>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Rule {
    id: &'static str,
    name: String,
    short_description: Text,
    full_description: Text,
    help: Help,
    default_configuration: Configuration,
    properties: RuleProperties,
}

#[derive(Debug, Serialize)]
struct Text {
    text: String,
}

#[derive(Debug, Serialize)]
struct Help {
    text: String,
    markdown: String,
}

#[derive(Debug, Serialize)]
struct Configuration {
    level: &'static str,
}

#[derive(Debug, Serialize)]
struct RuleProperties {
    tags: [String; 3],
    precision: &'static str,
    /// A string, as GitHub reads it.
    #[serde(rename = "security-severity")]
    security_severity: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ResultEntry {
    rule_id: &'static str,
    rule_index: usize,
    level: &'static str,
    message: Text,
    locations: [Location; 1],
    properties: ResultProperties,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Location {
    physical_location: PhysicalLocation,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PhysicalLocation {
    artifact_location: ArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<Region>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ArtifactLocation {
    uri: String,
    uri_base_id: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Region {
    start_line: u32,
}

#[derive(Debug, Serialize)]
struct ResultProperties {
    /// The rule that detected the call, such as `java/jca/signature`.
    #[serde(rename = "shorline:rule")]
    rule: String,
    /// The algorithm as the CBOM names it.
    #[serde(rename = "shorline:algorithm")]
    algorithm: String,
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use shorline_core::{
        Digest, KeyDerivation, Library, Location, Mode, Padding, Parameters, Protocol, RuleId,
    };

    use super::*;

    fn finding(kind: FindingKind, path: &str, line: u32) -> Finding {
        let location = Location::new(path).with_line(LineNumber::new(line).unwrap());
        Finding::new(
            RuleId::new("java/jca/get-instance"),
            kind,
            location,
            Confidence::High,
        )
    }

    fn call(algorithm: Algorithm, parameters: Parameters, line: u32) -> Finding {
        finding(FindingKind::SourceCall, "src/Keys.java", line)
            .with_algorithm(algorithm)
            .with_parameters(parameters)
    }

    fn plain() -> Parameters {
        Parameters::default()
    }

    fn over(hash: Algorithm) -> Parameters {
        plain().with_digest(Digest::new(hash))
    }

    /// The run of the document for `findings`, scanned at the root of a
    /// repository.
    fn run(findings: &[Finding]) -> Value {
        let written = sarif(findings, &Policy::default(), "", MAX_RESULTS).unwrap();
        assert_eq!(written.dropped, 0);
        let mut log: Value = serde_json::from_str(&written.document).unwrap();
        assert_eq!(log["version"], "2.1.0");
        log["runs"][0].take()
    }

    /// The rule and the message of each result.
    fn said(run: &Value) -> Vec<(&str, &str)> {
        run["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|result| {
                (
                    result["ruleId"].as_str().unwrap(),
                    result["message"]["text"].as_str().unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn every_family_with_a_verdict_to_act_on_has_a_rule() {
        let policy = Policy::default();
        let broken = [
            Algorithm::Md2,
            Algorithm::Md4,
            Algorithm::Md5,
            Algorithm::Sha1,
        ];
        let mut reached = BTreeSet::new();
        for family in Algorithm::families() {
            let mut all = vec![plain(), plain().with_key_size(1024)];
            all.extend(broken.iter().cloned().map(over));
            all.extend([Padding::Pkcs1, Padding::X931].map(|p| plain().with_padding(p)));
            all.extend(Algorithm::families().map(|cipher| plain().with_cipher(cipher)));
            for parameters in all {
                let Some(concern) = policy.concern(&family, &parameters) else {
                    continue;
                };
                let index = rule_index(&concern);
                assert!(index.is_some(), "{family} {parameters:?}: {concern:?}");
                let rule = &RULES[index.unwrap()];
                assert_eq!(rule.verdict(), concern.verdict(), "{}", rule.id);
                // The rule says of NIST what the CBOM says of the same algorithm.
                if let Kind::QuantumVulnerable { dates, .. } = rule.kind {
                    let in_cbom = concern.nist_transition().unwrap();
                    let expected = match (&concern, in_cbom) {
                        (_, "deprecated after 2030, disallowed after 2035 (NIST IR 8547)") => DATES,
                        (
                            Concern::QuantumVulnerable(Algorithm::Dsa),
                            "no longer approved for new signatures (FIPS 186-5)",
                        ) => DSA_DATES,
                        (
                            Concern::QuantumVulnerableVariant(_),
                            "no longer approved for new signatures (FIPS 186-5)",
                        ) => X931_DATES,
                        (_, "no longer approved for key transport (SP 800-131A)") => PKCS1_DATES,
                        (concern, text) => {
                            assert!(text.starts_with("not among"), "{family}: {text}");
                            if *concern == Concern::QuantumVulnerable(Algorithm::Xdh) {
                                XDH_DATES
                            } else {
                                UNLISTED
                            }
                        }
                    };
                    assert_eq!(dates, expected, "{family}");
                }
                reached.insert(rule.id);
            }
        }
        for protocol in Protocol::known() {
            if let Some(concern) = policy.protocol_concern(&protocol) {
                let rule = &RULES[rule_index(&concern).unwrap()];
                assert_eq!(rule.verdict(), concern.verdict(), "{protocol}");
                // The rule's text names every version it reports.
                assert!(rule.background()[0].contains(&protocol.to_string()));
                reached.insert(rule.id);
            }
        }
        // No rule is listed that nothing can report, and none twice.
        let listed: BTreeSet<&str> = RULES.iter().map(|rule| rule.id).collect();
        assert_eq!(reached, listed);
        assert_eq!(listed.len(), RULES.len());
        assert_eq!(RULES.len(), 28);
    }

    #[test]
    fn the_sha1_rule_says_of_nist_what_the_note_says() {
        let sha1 = Parameters::default().with_digest(Digest::new(Algorithm::Sha1));
        let note = Policy::default()
            .nist_note(&Algorithm::Hmac, &sha1)
            .unwrap();
        let rule = &RULES[rule_index(&Concern::Weak(Algorithm::Sha1)).unwrap()];
        assert!(rule.background()[0].ends_with(note), "{note}");
    }

    #[test]
    fn each_family_reports_under_its_own_name() {
        let policy = Policy::default();
        for (family, id) in [
            (Algorithm::Md2, "weak-now/md2"),
            (Algorithm::Md4, "weak-now/md4"),
            (Algorithm::Md5, "weak-now/md5"),
            (Algorithm::Sha1, "weak-now/sha-1"),
            (Algorithm::Des, "weak-now/des"),
            (Algorithm::TripleDes, "weak-now/3des"),
            (Algorithm::Rc2, "weak-now/rc2"),
            (Algorithm::Rc4, "weak-now/rc4"),
            (Algorithm::Rsa, "quantum-vulnerable/rsa"),
            (Algorithm::Dsa, "quantum-vulnerable/dsa"),
            (Algorithm::Dh, "quantum-vulnerable/dh"),
            (Algorithm::Mqv, "quantum-vulnerable/mqv"),
            (Algorithm::ElGamal, "quantum-vulnerable/elgamal"),
            (Algorithm::Dhies, "quantum-vulnerable/dhies"),
            (Algorithm::Ec, "quantum-vulnerable/ec"),
            (Algorithm::Ecdsa, "quantum-vulnerable/ecdsa"),
            (Algorithm::Ecdh, "quantum-vulnerable/ecdh"),
            (Algorithm::Xdh, "quantum-vulnerable/xdh"),
            (Algorithm::Ecmqv, "quantum-vulnerable/ecmqv"),
            (Algorithm::Ecnr, "quantum-vulnerable/ecnr"),
            (Algorithm::Ecies, "quantum-vulnerable/ecies"),
            (Algorithm::EdDsa, "quantum-vulnerable/eddsa"),
            (Algorithm::Sm2, "quantum-vulnerable/sm2"),
        ] {
            let concern = policy.concern(&family, &plain()).unwrap();
            assert_eq!(rule_id(&concern), Some(id), "{family}");
            // The rule's title names the same algorithm as its id.
            let rule = &RULES[rule_index(&concern).unwrap()];
            let slug: String = rule
                .subject
                .to_lowercase()
                .replace("triple des", "3des")
                .replace("an elliptic-curve key", "ec")
                .replace("key agreement with x25519 or x448", "xdh")
                .replace("diffie-hellman", "dh");
            assert_eq!(id.rsplit('/').next(), Some(slug.as_str()), "{family}");
        }
    }

    #[test]
    fn the_ciphers_with_a_64_bit_block_share_one_rule_that_names_each() {
        let ciphers = [
            Algorithm::Blowfish,
            Algorithm::Cast5,
            Algorithm::Idea,
            Algorithm::Skipjack,
            Algorithm::Tea,
            Algorithm::Xtea,
            Algorithm::Rc5,
        ];
        let cmac = plain().with_mode(Mode::Cmac);
        for cipher in &ciphers {
            let concern = Policy::default().concern(cipher, &cmac).unwrap();
            assert_eq!(rule_id(&concern), Some("weak-now/64-bit-block"), "{cipher}");
            let rule = &RULES[rule_index(&concern).unwrap()];
            let problem = &rule.background()[0];
            // Whole words, since XTEA ends in TEA.
            let named = problem
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| word == cipher.to_string());
            assert!(named, "{cipher}: {problem}");
        }
        let run = run(&[
            call(Algorithm::Blowfish, plain().with_mode(Mode::Cbc), 1),
            call(Algorithm::Ecies, plain().with_cipher(Algorithm::Idea), 2),
        ]);
        assert_eq!(
            said(&run),
            [
                ("weak-now/64-bit-block", "Blowfish-CBC is weak now."),
                (
                    "weak-now/64-bit-block",
                    "ECIESwithIDEA is weak now: it uses IDEA."
                ),
            ]
        );
    }

    #[test]
    fn a_way_of_using_rsa_that_nist_no_longer_approves_has_a_rule_of_its_own() {
        let run = run(&[
            call(
                Algorithm::Rsa,
                over(Algorithm::Sha2).with_padding(Padding::X931),
                1,
            ),
            call(Algorithm::Rsa, plain().with_padding(Padding::Pkcs1), 2),
            call(
                Algorithm::Rsa,
                over(Algorithm::Sha1).with_padding(Padding::X931),
                3,
            ),
            call(Algorithm::Rsa, plain().with_padding(Padding::Oaep), 4),
        ]);
        assert_eq!(
            said(&run),
            [
                (
                    "quantum-vulnerable/rsa-x931",
                    "SHA2withRSA-X9.31 is quantum-vulnerable."
                ),
                (
                    "quantum-vulnerable/rsa-pkcs1",
                    "RSA-PKCS1 is quantum-vulnerable."
                ),
                (
                    "weak-now/sha-1",
                    "SHA1withRSA-X9.31 is weak now: it uses SHA-1."
                ),
                ("quantum-vulnerable/rsa", "RSA-OAEP is quantum-vulnerable."),
            ]
        );
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        let help = |id: &str| {
            let rule = rules.iter().find(|rule| rule["id"] == id).unwrap();
            text_of(&rule["help"]["text"]).to_owned()
        };
        assert_eq!(
            help("quantum-vulnerable/rsa-x931"),
            "An RSA signature in the X9.31 format can be broken by a large quantum computer \
             running Shor's algorithm.\n\n\
             NIST no longer approves X9.31 for new signatures: FIPS 186-5 removed the format \
             from the standard in 2023.\n\n\
             What to do: Move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)."
        );
        assert_eq!(
            help("quantum-vulnerable/rsa-pkcs1"),
            "RSA encryption with PKCS #1 v1.5 padding can be broken by a large quantum computer \
             running Shor's algorithm.\n\n\
             NIST no longer approves this padding for key transport: SP 800-131A disallows it \
             after 2023. What is encrypted today can be recorded and decrypted once such a \
             computer exists, so data that must stay secret for years is at risk now.\n\n\
             What to do: Move to ML-KEM (FIPS 203) for key establishment and encryption, and to \
             ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures."
        );
    }

    #[test]
    fn a_result_takes_the_rule_of_its_cause() {
        let findings = [
            call(Algorithm::Rsa, over(Algorithm::Sha1), 1),
            call(
                Algorithm::Ecies,
                plain().with_cipher(Algorithm::TripleDes),
                2,
            ),
            call(Algorithm::TripleDes, plain(), 3),
            call(Algorithm::Rsa, plain().with_key_size(1024), 4),
            call(Algorithm::Rsa, over(Algorithm::Md5).with_key_size(1024), 5),
            call(Algorithm::Rsa, plain().with_key_size(2048), 6),
            call(Algorithm::Ecdh, plain().with_curve("secp256r1"), 7),
            call(Algorithm::Xdh, plain().with_curve("X25519"), 8),
        ];
        let run = run(&findings);
        assert_eq!(
            said(&run),
            [
                ("weak-now/sha-1", "SHA1withRSA is weak now: it uses SHA-1."),
                (
                    "weak-now/3des",
                    "ECIESwithDESede is weak now: it uses 3DES."
                ),
                ("weak-now/3des", "3DES is weak now."),
                (
                    "weak-now/short-key",
                    "RSA-1024 is weak now: its key is under 2048 bits."
                ),
                ("weak-now/md5", "MD5withRSA-1024 is weak now: it uses MD5."),
                ("quantum-vulnerable/rsa", "RSA-2048 is quantum-vulnerable."),
                (
                    "quantum-vulnerable/ecdh",
                    "ECDH-secp256r1 is quantum-vulnerable."
                ),
                ("quantum-vulnerable/xdh", "X25519 is quantum-vulnerable."),
            ]
        );
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        for result in run["results"].as_array().unwrap() {
            let index = usize::try_from(result["ruleIndex"].as_u64().unwrap()).unwrap();
            assert_eq!(rules[index]["id"], result["ruleId"]);
            let weak = result["ruleId"].as_str().unwrap().starts_with("weak-now/");
            assert_eq!(result["level"], if weak { "error" } else { "warning" });
            assert_eq!(
                result["properties"]["shorline:rule"],
                "java/jca/get-instance"
            );
        }
        assert_eq!(
            run["results"][0],
            serde_json::json!({
                "ruleId": "weak-now/sha-1",
                "ruleIndex": 3,
                "level": "error",
                "message": { "text": "SHA1withRSA is weak now: it uses SHA-1." },
                "locations": [{ "physicalLocation": {
                    "artifactLocation": { "uri": "src/Keys.java", "uriBaseId": "%SRCROOT%" },
                    "region": { "startLine": 1 },
                } }],
                "properties": {
                    "shorline:rule": "java/jca/get-instance",
                    "shorline:algorithm": "SHA1withRSA",
                },
            })
        );
    }

    #[test]
    fn only_calls_with_a_verdict_to_act_on_are_results() {
        let library = finding(FindingKind::Dependency, "pom.xml", 1)
            .with_library(Library::maven("org.bouncycastle", "bcprov-jdk18on"));
        let findings = [
            call(Algorithm::Aes, plain(), 1),
            call(Algorithm::Hmac, over(Algorithm::Sha1), 2),
            call(Algorithm::Other("Twofish".to_owned()), plain(), 3),
            finding(FindingKind::SourceCall, "src/Keys.java", 4),
            finding(FindingKind::NameConstant, "src/Names.java", 5).with_algorithm(Algorithm::Des),
            // A key for a weak algorithm: the call that uses it alerts.
            finding(FindingKind::KeyMaterial, "src/Keys.java", 6).with_algorithm(Algorithm::Des),
            library,
        ];
        let run = run(&findings);
        assert_eq!(run["results"], serde_json::json!([]));
        // The rules are listed all the same, so a rule keeps its place.
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 28);
        assert_eq!(run["tool"]["driver"]["name"], "Shorline");
        assert_eq!(
            run["tool"]["driver"]["semanticVersion"],
            env!("CARGO_PKG_VERSION")
        );
    }

    #[test]
    fn a_rule_carries_the_severity_github_reads_and_fits_its_limits() {
        let run = run(&[]);
        for rule in run["tool"]["driver"]["rules"].as_array().unwrap() {
            let id = rule["id"].as_str().unwrap();
            let (level, severity, tag) = if id.starts_with("weak-now/") {
                ("error", "7.5", "weak-now")
            } else {
                assert!(id.starts_with("quantum-vulnerable/"), "{id}");
                ("warning", "5.0", "quantum-vulnerable")
            };
            assert_eq!(rule["defaultConfiguration"]["level"], level, "{id}");
            assert_eq!(rule["properties"]["security-severity"], severity, "{id}");
            assert_eq!(
                rule["properties"]["tags"],
                serde_json::json!(["security", "cryptography", tag]),
                "{id}"
            );
            let text = |value: &Value| value.as_str().unwrap().to_owned();
            assert!(text(&rule["name"]).chars().count() <= 255, "{id}");
            for field in ["shortDescription", "fullDescription"] {
                let text = text(&rule[field]["text"]);
                assert!(!text.is_empty() && text.chars().count() <= 1024, "{id}");
            }
            let help = text(&rule["help"]["text"]);
            assert!(help.contains("\n\nWhat to do: "), "{id}: {help}");
            assert_eq!(
                text(&rule["help"]["markdown"]),
                help.replace("What to do:", "**What to do:**"),
                "{id}"
            );
        }
        let rsa = &run["tool"]["driver"]["rules"][11];
        assert_eq!(rsa["id"], "quantum-vulnerable/rsa");
        assert_eq!(rsa["name"], "RSA is quantum-vulnerable");
        assert_eq!(
            rsa["help"]["text"],
            "RSA can be broken by a large quantum computer running Shor's algorithm.\n\n\
             NIST IR 8547 sets two dates for the quantum-vulnerable public-key algorithms NIST \
             approves: deprecated after 2030, disallowed after 2035. What is encrypted today can \
             be recorded and decrypted once such a computer exists, so data that must stay \
             secret for years is at risk now.\n\n\
             What to do: Move to ML-KEM (FIPS 203) for key establishment and encryption, and to \
             ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures."
        );
        // Nothing signed today is at risk from a recording.
        let ecdsa = &run["tool"]["driver"]["rules"][20];
        assert_eq!(ecdsa["id"], "quantum-vulnerable/ecdsa");
        assert!(!text_of(&ecdsa["help"]["text"]).contains("recorded"));
        // An algorithm NIST does not approve gets no date of its own.
        let elgamal = &run["tool"]["driver"]["rules"][17];
        assert_eq!(elgamal["id"], "quantum-vulnerable/elgamal");
        assert_eq!(
            elgamal["help"]["text"],
            "ElGamal encryption can be broken by a large quantum computer running Shor's \
             algorithm.\n\n\
             This algorithm is not among the quantum-vulnerable algorithms NIST approves. NIST \
             IR 8547 deprecates those after 2030 and disallows them after 2035. What is \
             encrypted today can be recorded and decrypted once such a computer exists, so data \
             that must stay secret for years is at risk now.\n\n\
             What to do: Move to ML-KEM (FIPS 203)."
        );
        // Nor do X25519 and X448, and the help says that they are not broken.
        let xdh = &run["tool"]["driver"]["rules"][22];
        assert_eq!(xdh["id"], "quantum-vulnerable/xdh");
        assert_eq!(
            xdh["help"]["text"],
            "Key agreement with X25519 or X448 can be broken by a large quantum computer running \
             Shor's algorithm.\n\n\
             X25519 and X448 are widely used, and nothing breaks them today. A quantum computer \
             will, as it will ECDH on any curve. NIST's transition dates are for the algorithms \
             it approves. It does not approve these two, so they have no date. What is encrypted \
             today can be recorded and decrypted once such a computer exists, so data that must \
             stay secret for years is at risk now.\n\n\
             What to do: Move to ML-KEM (FIPS 203)."
        );
        let ecdh = &run["tool"]["driver"]["rules"][21];
        assert_eq!(ecdh["id"], "quantum-vulnerable/ecdh");
        assert!(!text_of(&ecdh["help"]["text"]).contains("X25519"));
        // NIST's dates for the others are not DSA's.
        let dsa = &run["tool"]["driver"]["rules"][14];
        assert_eq!(dsa["id"], "quantum-vulnerable/dsa");
        assert_eq!(
            dsa["help"]["text"],
            "DSA can be broken by a large quantum computer running Shor's algorithm.\n\n\
             NIST no longer approves DSA for new signatures: since 2023, FIPS 186-5 keeps it \
             only to verify existing ones.\n\n\
             What to do: Move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)."
        );
    }

    fn text_of(value: &Value) -> &str {
        value.as_str().unwrap()
    }

    #[test]
    fn the_short_key_rule_names_the_limit_of_the_policy() {
        let help = |policy: &Policy| {
            let written = sarif(&[], policy, "", MAX_RESULTS).unwrap();
            let log: Value = serde_json::from_str(&written.document).unwrap();
            let rule = &log["runs"][0]["tool"]["driver"]["rules"][9];
            assert_eq!(rule["id"], "weak-now/short-key");
            text_of(&rule["help"]["text"]).to_owned()
        };
        let default = help(&Policy::default());
        assert!(
            default.starts_with("A key with a modulus under 2048 bits is too short: "),
            "{default}"
        );
        let policy = Policy::default().with_min_modulus_bits(3072);
        let strict = help(&policy);
        assert!(strict.contains("under 3072 bits is too short"), "{strict}");
        assert!(
            strict.contains("What to do: Use a key of at least 3072 bits now."),
            "{strict}"
        );
        // The fact NIST states stays as it is.
        assert!(strict.contains("accepts none under 2048 bits"), "{strict}");
        // A longer key does not make these acceptable to NIST.
        assert!(
            strict.contains(
                "For DSA, DHIES and ElGamal a longer key is not enough: NIST does not approve \
                 them for new use."
            ),
            "{strict}"
        );
        assert!(!strict.contains("{bits}"), "{strict}");

        let call = call(Algorithm::Rsa, plain().with_key_size(2048), 1);
        let written = sarif(&[call], &policy, "", 1).unwrap();
        let log: Value = serde_json::from_str(&written.document).unwrap();
        assert_eq!(
            log["runs"][0]["results"][0]["message"]["text"],
            "RSA-2048 is weak now: its key is under 3072 bits."
        );
    }

    #[test]
    fn a_path_is_a_uri_from_the_root_of_the_repository() {
        assert_eq!(uri("", "src/Keys.java"), "src/Keys.java");
        assert_eq!(
            uri("services/api", "src/Keys.java"),
            "services/api/src/Keys.java"
        );
        assert_eq!(
            uri("a b", "C#/100%/é?x=[1].java"),
            "a%20b/C%23/100%25/%C3%A9%3Fx%3D%5B1%5D.java"
        );
        assert_eq!(uri("", "a-b_c.d~e/F.java"), "a-b_c.d~e/F.java");

        let finding =
            finding(FindingKind::SourceCall, "src/a b/Keys.java", 9).with_algorithm(Algorithm::Rsa);
        let written = sarif(&[finding], &Policy::default(), "services/api", 1).unwrap();
        let log: Value = serde_json::from_str(&written.document).unwrap();
        assert_eq!(
            log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "services/api/src/a%20b/Keys.java"
        );
    }

    #[test]
    fn a_name_that_could_be_markup_gives_way_to_its_family() {
        let odd = [
            "[x](1)",
            "{0}",
            "https://example.com/x",
            "a b",
            "*a*",
            "`a`",
            "<b>",
            r"a\b",
            "caf\u{e9}",
            "@a",
            "#1",
            "a(b)",
            "a\nb",
        ];
        let findings: Vec<Finding> = (1..)
            .zip(odd)
            .map(|(line, curve)| call(Algorithm::Ec, plain().with_curve(curve), line))
            .collect();
        let odd_run = run(&findings);
        for ((_, message), curve) in said(&odd_run).into_iter().zip(odd) {
            assert_eq!(message, "EC is quantum-vulnerable.", "{curve}");
        }
        // The property keeps the name whole.
        assert_eq!(
            odd_run["results"][0]["properties"]["shorline:algorithm"],
            "EC-[x](1)"
        );

        // So does every other character a keyboard has.
        let marks: Vec<char> = (' '..='~')
            .filter(|mark| !mark.is_ascii_alphanumeric() && !"-_/.+".contains(*mark))
            .collect();
        assert_eq!(marks.len(), 28);
        for mark in marks {
            let name = format!("a{mark}b");
            assert_eq!(shown_name(&name, Some(&Algorithm::Ec)), "EC", "{name}");
        }

        // Every character a name of ours is made of is shown.
        let shown = [
            call(Algorithm::Ec, plain().with_curve("a_b/c.d+e-f9"), 1),
            call(Algorithm::Ec, plain().with_curve("c".repeat(100)), 2),
        ];
        let run = run(&shown);
        let said = said(&run);
        assert_eq!(said[0].1, "EC-a_b/c.d+e-f9 is quantum-vulnerable.");
        assert_eq!(
            said[1].1,
            format!("EC-{}\u{2026} is quantum-vulnerable.", "c".repeat(57))
        );
    }

    #[test]
    fn a_weak_cipher_keyed_from_a_password_takes_the_ciphers_rule() {
        let pbe = |hash: Algorithm, derivation| over(hash).with_derivation(derivation);
        let findings = [
            call(
                Algorithm::Des,
                pbe(Algorithm::Md5, KeyDerivation::Pbkdf1),
                1,
            ),
            call(
                Algorithm::TripleDes,
                pbe(Algorithm::Sha1, KeyDerivation::Pkcs12),
                2,
            ),
            call(
                Algorithm::Rc4,
                pbe(Algorithm::Sha1, KeyDerivation::Pkcs12).with_key_size(128),
                3,
            ),
            // A cipher that is not weak leaves the hash as the cause.
            call(
                Algorithm::Aes,
                pbe(Algorithm::Sha1, KeyDerivation::Pbkdf1),
                4,
            ),
        ];
        assert_eq!(
            said(&run(&findings)),
            [
                ("weak-now/des", "PBEWithMD5AndDES is weak now: it uses DES."),
                (
                    "weak-now/3des",
                    "PBEWithSHA1AndDESede is weak now: it uses 3DES."
                ),
                (
                    "weak-now/rc4",
                    "PBEWithSHA1AndRC4_128 is weak now: it uses RC4."
                ),
                (
                    "weak-now/sha-1",
                    "PBEWithSHA1AndAES is weak now: it uses SHA-1."
                ),
            ]
        );
    }

    #[test]
    fn an_algorithm_with_no_family_is_named_only_by_plain_text() {
        let over_md5 = |name: &str, line| {
            call(
                Algorithm::Other(name.to_owned()),
                over(Algorithm::Md5),
                line,
            )
        };
        let run = run(&[over_md5("FOO", 1), over_md5("[x](1)", 2)]);
        assert_eq!(
            said(&run),
            [
                ("weak-now/md5", "MD5withFOO is weak now: it uses MD5."),
                ("weak-now/md5", "This algorithm is weak now: it uses MD5."),
            ]
        );
    }

    #[test]
    fn two_calls_on_one_line_with_one_result_are_one_alert() {
        let findings = [
            call(Algorithm::Rsa, plain(), 1),
            call(Algorithm::Rsa, plain(), 1),
            call(Algorithm::Rsa, plain().with_key_size(2048), 1),
            call(Algorithm::Dsa, plain(), 1),
            call(Algorithm::Rsa, plain(), 2),
        ];
        let run = run(&findings);
        assert_eq!(
            said(&run),
            [
                ("quantum-vulnerable/rsa", "RSA is quantum-vulnerable."),
                ("quantum-vulnerable/rsa", "RSA-2048 is quantum-vulnerable."),
                ("quantum-vulnerable/dsa", "DSA is quantum-vulnerable."),
                ("quantum-vulnerable/rsa", "RSA is quantum-vulnerable."),
            ]
        );
    }

    #[test]
    fn only_a_retired_version_of_a_protocol_is_a_result() {
        let context = |protocol: Option<Protocol>, line| {
            let mut context = finding(FindingKind::Protocol, "src/Tls.java", line);
            context.protocol = protocol;
            context
        };
        let mut default = context(Some(Protocol::Tls10), 2);
        default.confidence = Confidence::Default;
        let run = run(&[
            context(Some(Protocol::Tls11), 1),
            default,
            context(Some(Protocol::Ssl3), 3),
            context(Some(Protocol::Ssl), 4),
            context(Some(Protocol::Tls), 5),
            context(Some(Protocol::Tls12), 6),
            context(Some(Protocol::Other("[x](y)".to_owned())), 7),
            context(None, 8),
        ]);
        assert_eq!(
            said(&run),
            [
                (
                    "weak-now/retired-tls",
                    "TLS 1.1 is weak now: this version is retired."
                ),
                (
                    "weak-now/retired-tls",
                    "TLS 1.0 is weak now: this version is retired. It is a default: code \
                     elsewhere can pick another version."
                ),
                (
                    "weak-now/retired-tls",
                    "SSL 3.0 is weak now: this version is retired."
                ),
            ]
        );
        assert_eq!(
            run["results"][0]["properties"]["shorline:algorithm"],
            "TLS 1.1"
        );
        assert_eq!(run["results"][0]["level"], "error");
    }

    #[test]
    fn a_default_says_that_code_elsewhere_can_pick_another() {
        let default = |algorithm: Algorithm, line: u32| {
            let mut finding = call(algorithm, plain(), line);
            finding.confidence = Confidence::Default;
            finding
        };
        let run = run(&[
            default(Algorithm::Dsa, 1),
            default(Algorithm::Md5, 2),
            call(Algorithm::Dsa, plain(), 3),
        ]);
        let note = "It is a default: code elsewhere can pick another algorithm.";
        assert_eq!(
            said(&run),
            [
                (
                    "quantum-vulnerable/dsa",
                    format!("DSA is quantum-vulnerable. {note}").as_str()
                ),
                ("weak-now/md5", format!("MD5 is weak now. {note}").as_str()),
                ("quantum-vulnerable/dsa", "DSA is quantum-vulnerable."),
            ]
        );
    }

    #[test]
    fn past_the_limit_the_least_urgent_results_are_left_out() {
        let findings = [
            call(Algorithm::Rsa, plain(), 1),
            call(Algorithm::Md5, plain(), 2),
            call(Algorithm::Dsa, plain(), 3),
            call(Algorithm::Des, plain(), 4),
        ];
        let written = sarif(&findings, &Policy::default(), "", 3).unwrap();
        assert_eq!(written.dropped, 1);
        let log: Value = serde_json::from_str(&written.document).unwrap();
        assert_eq!(
            said(&log["runs"][0]),
            [
                ("weak-now/md5", "MD5 is weak now."),
                ("weak-now/des", "DES is weak now."),
                ("quantum-vulnerable/rsa", "RSA is quantum-vulnerable."),
            ]
        );
        // At the limit, nothing moves.
        let written = sarif(&findings, &Policy::default(), "", 4).unwrap();
        assert_eq!(written.dropped, 0);
        let log: Value = serde_json::from_str(&written.document).unwrap();
        assert_eq!(said(&log["runs"][0])[0].0, "quantum-vulnerable/rsa");
    }

    #[test]
    fn a_finding_with_no_line_has_no_region() {
        let finding = Finding::new(
            RuleId::new("r"),
            FindingKind::SourceCall,
            Location::new("Keys.java"),
            Confidence::High,
        )
        .with_algorithm(Algorithm::Rsa);
        let run = run(&[finding]);
        assert_eq!(
            run["results"][0]["locations"][0]["physicalLocation"],
            serde_json::json!({
                "artifactLocation": { "uri": "Keys.java", "uriBaseId": "%SRCROOT%" },
            })
        );
    }
}
