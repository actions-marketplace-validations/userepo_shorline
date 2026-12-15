//! Findings: one use of cryptography, where it is, and how sure the analyzer is.

use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroU32;
use std::path::PathBuf;

use crate::algorithm::{Algorithm, Function, Parameters, Primitive};
use crate::library::Library;
use crate::protocol::Protocol;

/// Identifies the rule that produced a finding, such as `java/jca/signature`.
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
    ///
    /// Only on Windows is a backslash a separator. Elsewhere it may be part
    /// of a file's name, and stays.
    #[must_use]
    pub fn path_string(&self) -> String {
        let path = self.path.to_string_lossy();
        if cfg!(windows) {
            path.replace('\\', "/")
        } else {
            path.into_owned()
        }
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

/// What an analyzer saw: a call that selects an algorithm or a protocol in
/// source, a constant that holds an algorithm's name, a key built from
/// bytes, or a library that implements an algorithm in a build file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum FindingKind {
    /// A call or constructor in source code that names or configures an
    /// algorithm.
    SourceCall,
    /// A constant in source code whose value is an algorithm's name, with
    /// no call seen to use it.
    NameConstant,
    /// A key built in source code from bytes and the name of the algorithm
    /// it is for, such as `new SecretKeySpec(bytes, "AES")`.
    ///
    /// It is inventory: the call that uses the key is the use of the
    /// algorithm.
    KeyMaterial,
    /// A call in source code that selects a protocol, such as
    /// `SSLContext.getInstance("TLSv1.2")`.
    Protocol,
    /// A declared dependency known to implement cryptography.
    Dependency,
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SourceCall => "source-call",
            Self::NameConstant => "name-constant",
            Self::KeyMaterial => "key-material",
            Self::Protocol => "protocol",
            Self::Dependency => "dependency",
        })
    }
}

/// How sure an analyzer is that a finding names the algorithm really in use.
///
/// The order runs from least to most sure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Confidence {
    /// Only a name was seen, and no call that uses it: a constant that
    /// holds an algorithm's name, or a dependency that can do cryptography.
    Low,
    /// A cryptographic call, or a key built from bytes, was seen, but its
    /// algorithm could not be resolved.
    Medium,
    /// The file shows the algorithm's name at the call, but the call can
    /// also get a name the file does not show: from a caller, a setter, or
    /// a value read at run time. Examples are a fallback, a value a field
    /// is given, and one side of a `?:` whose other side comes from
    /// elsewhere.
    Default,
    /// The algorithm is named by a literal, by a name of the same file
    /// whose values are all known there, or by the class the code uses,
    /// such as `ECGenParameterSpec`.
    High,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::Default => "default",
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
    /// What the call does with the algorithm, when the call itself says so.
    ///
    /// `Signature.getInstance` signs whatever the algorithm; a call that
    /// only makes or loads a key says nothing. See
    /// [`Finding::resolved_primitive`] for the value reports should show.
    pub primitive: Option<Primitive>,
    /// What the call can do with the algorithm, such as sign and verify.
    pub functions: BTreeSet<Function>,
    /// What in the code the finding points at: the API a call went through,
    /// such as `Signature.getInstance`, a constant's field, such as
    /// `Crypto.TRANSFORMATION`, or a dependency's coordinates as the build
    /// file writes them.
    pub symbol: Option<String>,
    /// Where the use sits.
    pub location: Location,
    /// How sure the analyzer is.
    pub confidence: Confidence,
    /// The matched source text, when the analyzer captured it.
    ///
    /// The analyzer leaves out the parts that can hold a secret, such as
    /// the bytes of a key, since reports are passed on to others.
    pub snippet: Option<String>,
    /// The library a build file declares; set on [`FindingKind::Dependency`]
    /// findings, which name no algorithm.
    pub library: Option<Library>,
    /// The size of the key in bits; set on a [`FindingKind::KeyMaterial`]
    /// finding whose code shows how many bytes the key is built from.
    ///
    /// It is the size of those bytes, and says nothing new about the
    /// algorithm: a verdict does not depend on it.
    pub material_bits: Option<u32>,
    /// The protocol a [`FindingKind::Protocol`] finding names; `None` when
    /// it could not be resolved. Such a finding names no algorithm.
    pub protocol: Option<Protocol>,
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
            primitive: None,
            functions: BTreeSet::new(),
            symbol: None,
            location,
            confidence,
            snippet: None,
            library: None,
            material_bits: None,
            protocol: None,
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

    /// The same finding, saying what the call does with the algorithm.
    #[must_use]
    pub fn with_primitive(mut self, primitive: Primitive) -> Self {
        self.primitive = Some(primitive);
        self
    }

    /// The same finding, listing what the call can do with the algorithm.
    #[must_use]
    pub fn with_functions(mut self, functions: impl IntoIterator<Item = Function>) -> Self {
        self.functions = functions.into_iter().collect();
        self
    }

    /// The same finding, naming what in the code it points at.
    #[must_use]
    pub fn with_symbol(mut self, symbol: impl Into<String>) -> Self {
        self.symbol = Some(symbol.into());
        self
    }

    /// The same finding, carrying the matched source text.
    #[must_use]
    pub fn with_snippet(mut self, snippet: impl Into<String>) -> Self {
        self.snippet = Some(snippet.into());
        self
    }

    /// The same finding, naming the library a build file declares.
    #[must_use]
    pub fn with_library(mut self, library: Library) -> Self {
        self.library = Some(library);
        self
    }

    /// The same finding, with the size in bits of the key it builds.
    #[must_use]
    pub fn with_material_bits(mut self, bits: u32) -> Self {
        self.material_bits = Some(bits);
        self
    }

    /// The same finding, naming the protocol the call selects.
    #[must_use]
    pub fn with_protocol(mut self, protocol: Protocol) -> Self {
        self.protocol = Some(protocol);
        self
    }

    /// The algorithm's [variant name](Algorithm::variant_name) at this
    /// finding's parameters; `unknown` when the algorithm is unresolved.
    ///
    /// A [`FindingKind::Protocol`] finding gives the protocol's name, or
    /// `unknown protocol`.
    #[must_use]
    pub fn variant_name(&self) -> String {
        if self.kind == FindingKind::Protocol {
            return self
                .protocol
                .as_ref()
                .map_or_else(|| "unknown protocol".to_owned(), Protocol::to_string);
        }
        self.algorithm.as_ref().map_or_else(
            || "unknown".to_owned(),
            |algorithm| algorithm.variant_name(&self.parameters),
        )
    }

    /// What the call does: what it says itself, or else the algorithm's default.
    ///
    /// `None` when neither says, as for an unresolved algorithm or a bare
    /// elliptic-curve key.
    #[must_use]
    pub fn resolved_primitive(&self) -> Option<Primitive> {
        self.primitive.or_else(|| {
            self.algorithm
                .as_ref()
                .and_then(|algorithm| algorithm.default_primitive(&self.parameters))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding() -> Finding {
        Finding::new(
            RuleId::new("r"),
            FindingKind::SourceCall,
            Location::new("A.java"),
            Confidence::High,
        )
    }

    #[test]
    fn a_location_displays_with_forward_slashes_and_its_line() {
        let location = Location::new(PathBuf::from("src").join("Main.java"))
            .with_line(LineNumber::new(7).unwrap());
        assert_eq!(location.to_string(), "src/Main.java:7");
    }

    #[test]
    fn a_backslash_separates_names_only_on_windows() {
        let location = Location::new(r"a\b.java");
        let expected = if cfg!(windows) {
            "a/b.java"
        } else {
            r"a\b.java"
        };
        assert_eq!(location.path_string(), expected);
    }

    #[test]
    fn line_zero_is_not_a_line() {
        assert_eq!(LineNumber::new(0), None);
    }

    #[test]
    fn a_variant_name_carries_the_key_size_or_the_curve() {
        assert_eq!(finding().variant_name(), "unknown");

        let rsa = finding()
            .with_algorithm(Algorithm::Rsa)
            .with_parameters(Parameters::default().with_key_size(2048));
        assert_eq!(rsa.variant_name(), "RSA-2048");

        let ecdsa = finding()
            .with_algorithm(Algorithm::Ecdsa)
            .with_parameters(Parameters::default().with_curve("secp256r1"));
        assert_eq!(ecdsa.variant_name(), "ECDSA-secp256r1");
    }

    #[test]
    fn what_the_call_says_wins_over_the_algorithms_default() {
        let rsa = finding().with_algorithm(Algorithm::Rsa);
        assert_eq!(rsa.resolved_primitive(), Some(Primitive::Pke));

        let signing = rsa.with_primitive(Primitive::Signature);
        assert_eq!(signing.resolved_primitive(), Some(Primitive::Signature));

        assert_eq!(finding().resolved_primitive(), None);
    }

    #[test]
    fn confidence_orders_from_least_to_most_sure() {
        assert!(Confidence::Low < Confidence::Medium);
        assert!(Confidence::Medium < Confidence::Default);
        assert!(Confidence::Default < Confidence::High);
    }
}
