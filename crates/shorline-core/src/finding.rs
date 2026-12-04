//! Findings: one use of cryptography, where it is, and how sure the analyzer is.

use std::fmt;
use std::num::NonZeroU32;
use std::path::PathBuf;

/// Identifies the rule that produced a finding, such as `java/jca/signature-get-instance`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId(String);

impl RuleId {
    /// Wraps a rule identifier.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The identifier as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A 1-based line number in a source or build file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LineNumber(NonZeroU32);

impl LineNumber {
    /// Wraps a 1-based line number; `None` for line 0, which no file has.
    #[must_use]
    pub fn new(line: u32) -> Option<Self> {
        NonZeroU32::new(line).map(Self)
    }

    /// The line number, counted from 1.
    #[must_use]
    pub fn get(self) -> u32 {
        self.0.get()
    }
}

impl fmt::Display for LineNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Where a finding sits: a file and, when the analyzer knows it, a line.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct Location {
    /// The file, relative to the scan root.
    pub path: PathBuf,
    /// The line within the file, when the analyzer knows it.
    pub line: Option<LineNumber>,
}

impl Location {
    /// A location that names a file and no line.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            line: None,
        }
    }

    /// The same location, narrowed to a line.
    #[must_use]
    pub fn with_line(mut self, line: LineNumber) -> Self {
        self.line = Some(line);
        self
    }

    /// The path with forward slashes on every platform, as reports record it.
    #[must_use]
    pub fn path_string(&self) -> String {
        self.path.to_string_lossy().replace('\\', "/")
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.path_string())?;
        if let Some(line) = self.line {
            write!(f, ":{line}")?;
        }
        Ok(())
    }
}

/// A family of cryptographic algorithms an analyzer can recognize.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Algorithm {
    /// RSA encryption and signatures.
    Rsa,
    /// The Digital Signature Algorithm.
    Dsa,
    /// The Elliptic Curve Digital Signature Algorithm.
    Ecdsa,
    /// The Edwards-curve Digital Signature Algorithm.
    EdDsa,
    /// Finite-field Diffie-Hellman key agreement.
    Dh,
    /// Elliptic-curve Diffie-Hellman key agreement, X25519 and X448 included.
    Ecdh,
    /// The MD5 hash.
    Md5,
    /// The SHA-1 hash.
    Sha1,
    /// The SHA-2 hash family.
    Sha2,
    /// The SHA-3 hash family.
    Sha3,
    /// The Advanced Encryption Standard.
    Aes,
    /// Triple DES.
    TripleDes,
    /// The Data Encryption Standard.
    Des,
    /// The RC4 stream cipher.
    Rc4,
    /// The ChaCha20 stream cipher.
    ChaCha20,
    /// A keyed-hash message authentication code.
    Hmac,
    /// The Module-Lattice-Based Key-Encapsulation Mechanism (FIPS 203).
    MlKem,
    /// The Module-Lattice-Based Digital Signature Algorithm (FIPS 204).
    MlDsa,
    /// The Stateless Hash-Based Digital Signature Algorithm (FIPS 205).
    SlhDsa,
    /// An algorithm this model has no family for, by the name the source gave it.
    Other(String),
}

impl Algorithm {
    /// The family's name narrowed by `parameters`, such as `RSA-2048` or `ECDSA-secp256r1`.
    ///
    /// SHA-2 and SHA-3 take the names their standards give each digest
    /// length: `SHA-256`, `SHA3-256`. Every parameter that is set appears
    /// in the name, so two variants of one family never share a name.
    #[must_use]
    pub fn variant_name(&self, parameters: &Parameters) -> String {
        let mut name = match (self, parameters.key_size) {
            (Self::Sha2, Some(_)) => "SHA".to_owned(),
            (Self::Sha3, Some(_)) => "SHA3".to_owned(),
            _ => self.to_string(),
        };
        if let Some(curve) = &parameters.curve {
            name.push('-');
            name.push_str(curve);
        }
        if let Some(bits) = parameters.key_size {
            name.push('-');
            name.push_str(&bits.to_string());
        }
        name
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Rsa => "RSA",
            Self::Dsa => "DSA",
            Self::Ecdsa => "ECDSA",
            Self::EdDsa => "EdDSA",
            Self::Dh => "DH",
            Self::Ecdh => "ECDH",
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha2 => "SHA-2",
            Self::Sha3 => "SHA-3",
            Self::Aes => "AES",
            Self::TripleDes => "3DES",
            Self::Des => "DES",
            Self::Rc4 => "RC4",
            Self::ChaCha20 => "ChaCha20",
            Self::Hmac => "HMAC",
            Self::MlKem => "ML-KEM",
            Self::MlDsa => "ML-DSA",
            Self::SlhDsa => "SLH-DSA",
            Self::Other(name) => name,
        };
        f.write_str(name)
    }
}

/// The details of a call site that decide a finding's verdict.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct Parameters {
    /// Key size in bits: the modulus for RSA and DH, the key length for
    /// symmetric ciphers, the digest length for hashes.
    pub key_size: Option<u32>,
    /// The named curve, such as `secp256r1` or `X25519`.
    pub curve: Option<String>,
}

impl Parameters {
    /// The same parameters with a key size in bits.
    #[must_use]
    pub fn with_key_size(mut self, bits: u32) -> Self {
        self.key_size = Some(bits);
        self
    }

    /// The same parameters with a named curve.
    #[must_use]
    pub fn with_curve(mut self, curve: impl Into<String>) -> Self {
        self.curve = Some(curve.into());
        self
    }
}

/// What an analyzer saw: a call that selects an algorithm in source, or a
/// library that implements one in a build file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum FindingKind {
    /// A call in source code that names or configures an algorithm.
    SourceCall,
    /// A declared dependency known to implement cryptography.
    Dependency,
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SourceCall => "source-call",
            Self::Dependency => "dependency",
        })
    }
}

/// How sure an analyzer is that a finding names the algorithm really in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Confidence {
    /// A dependency that can do cryptography was found; no call was seen.
    Low,
    /// A cryptographic call was seen, but its algorithm could not be resolved.
    Medium,
    /// The algorithm is named by a literal or a constant in the same file.
    High,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// One use of cryptography found by an analyzer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// The rule that produced this finding.
    pub rule_id: RuleId,
    /// What the analyzer saw.
    pub kind: FindingKind,
    /// The algorithm in use, when the analyzer could resolve it.
    pub algorithm: Option<Algorithm>,
    /// The details of the call site.
    pub parameters: Parameters,
    /// Where the use sits.
    pub location: Location,
    /// How sure the analyzer is.
    pub confidence: Confidence,
    /// The matched source text, when the analyzer captured it.
    pub snippet: Option<String>,
}

impl Finding {
    /// A finding whose algorithm is not yet known.
    #[must_use]
    pub fn new(
        rule_id: RuleId,
        kind: FindingKind,
        location: Location,
        confidence: Confidence,
    ) -> Self {
        Self {
            rule_id,
            kind,
            algorithm: None,
            parameters: Parameters::default(),
            location,
            confidence,
            snippet: None,
        }
    }

    /// The same finding, naming the algorithm in use.
    #[must_use]
    pub fn with_algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = Some(algorithm);
        self
    }

    /// The same finding, with the details of the call site.
    #[must_use]
    pub fn with_parameters(mut self, parameters: Parameters) -> Self {
        self.parameters = parameters;
        self
    }

    /// The same finding, carrying the matched source text.
    #[must_use]
    pub fn with_snippet(mut self, snippet: impl Into<String>) -> Self {
        self.snippet = Some(snippet.into());
        self
    }

    /// The algorithm's [variant name](Algorithm::variant_name) at this
    /// finding's parameters; `unknown` when the algorithm is unresolved.
    #[must_use]
    pub fn variant_name(&self) -> String {
        self.algorithm.as_ref().map_or_else(
            || "unknown".to_owned(),
            |algorithm| algorithm.variant_name(&self.parameters),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_location_displays_with_forward_slashes_and_its_line() {
        let location = Location::new(PathBuf::from("src").join("Main.java"))
            .with_line(LineNumber::new(7).unwrap());
        assert_eq!(location.to_string(), "src/Main.java:7");
    }

    #[test]
    fn line_zero_is_not_a_line() {
        assert_eq!(LineNumber::new(0), None);
    }

    #[test]
    fn a_variant_name_carries_the_key_size_or_the_curve() {
        let location = Location::new("A.java");
        let finding = Finding::new(
            RuleId::new("r"),
            FindingKind::SourceCall,
            location,
            Confidence::High,
        );
        assert_eq!(finding.variant_name(), "unknown");

        let rsa = finding
            .clone()
            .with_algorithm(Algorithm::Rsa)
            .with_parameters(Parameters::default().with_key_size(2048));
        assert_eq!(rsa.variant_name(), "RSA-2048");

        let ecdsa = finding
            .with_algorithm(Algorithm::Ecdsa)
            .with_parameters(Parameters::default().with_curve("secp256r1"));
        assert_eq!(ecdsa.variant_name(), "ECDSA-secp256r1");
    }

    #[test]
    fn hash_variants_take_their_standard_names() {
        let bits = |bits| Parameters::default().with_key_size(bits);
        assert_eq!(Algorithm::Sha2.variant_name(&bits(256)), "SHA-256");
        assert_eq!(Algorithm::Sha3.variant_name(&bits(512)), "SHA3-512");
        assert_eq!(
            Algorithm::Sha2.variant_name(&Parameters::default()),
            "SHA-2"
        );
        assert_eq!(Algorithm::Aes.variant_name(&bits(128)), "AES-128");
    }

    #[test]
    fn a_variant_name_carries_every_parameter_that_is_set() {
        let both = Parameters::default()
            .with_curve("secp256r1")
            .with_key_size(256);
        assert_eq!(Algorithm::Ecdsa.variant_name(&both), "ECDSA-secp256r1-256");
    }
}
