//! The CycloneDX CBOM writer.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io::Write;

use cyclonedx_bom::external_models::date_time::DateTime;
use cyclonedx_bom::external_models::normalized_string::NormalizedString;
use cyclonedx_bom::models::bom::{Bom, SpecVersion, UrnUuid};
use cyclonedx_bom::models::component::{
    Classification, Component, ComponentEvidence, Components, Occurrence, Occurrences,
};
use cyclonedx_bom::models::crypto_properties::{
    AlgorithmProperties, CryptoAssetType, CryptoPrimitive, CryptoProperties,
};
use cyclonedx_bom::models::dependency::{Dependencies, Dependency};
use cyclonedx_bom::models::metadata::Metadata;
use cyclonedx_bom::models::tool::Tools;
use cyclonedx_bom::validation::Validate;
use shorline_core::{Algorithm, Finding, FindingKind, LineNumber, Parameters};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The bom-ref of the scanned application; every asset hangs off it.
const ROOT_REF: &str = "root-component";

/// Settings for one CBOM document.
///
/// Build it from [`BomOptions::default`] with struct update syntax, or
/// from [`BomOptions::stamped`] for a document that names when it was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BomOptions {
    /// Name of the scanned application, recorded as the document's root component.
    pub component_name: String,
    /// Version of the scanned application, if known.
    pub component_version: Option<String>,
    /// Serial number of the document, as `urn:uuid:…`. Omitted when `None`.
    pub serial_number: Option<String>,
    /// Creation time of the document, in RFC 3339. Omitted when `None`.
    pub timestamp: Option<String>,
}

impl Default for BomOptions {
    fn default() -> Self {
        Self {
            component_name: "application".to_owned(),
            component_version: None,
            serial_number: None,
            timestamp: None,
        }
    }
}

impl BomOptions {
    /// Options for a one-off document: a random serial number and the current time.
    ///
    /// The time is in UTC, to the second.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::Clock`] when the current time cannot be written as a date.
    pub fn stamped(component_name: impl Into<String>) -> Result<Self, WriteError> {
        let timestamp = OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .map_err(|_| WriteError::Clock)?
            .format(&Rfc3339)
            .map_err(|_| WriteError::Clock)?;
        Ok(Self {
            component_name: component_name.into(),
            component_version: None,
            serial_number: Some(UrnUuid::generate().to_string()),
            timestamp: Some(timestamp),
        })
    }
}

/// Why a CBOM could not be written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WriteError {
    /// An option holds a value the specification does not accept.
    #[error("invalid {option}: {reason}")]
    InvalidOption {
        /// The option at fault.
        option: &'static str,
        /// What is wrong with its value.
        reason: String,
    },
    /// A finding carries a kind this writer does not know how to record.
    #[error("unsupported finding kind `{kind}` from rule {rule_id}")]
    UnsupportedFinding {
        /// The rule that produced the finding.
        rule_id: String,
        /// The kind the writer does not know.
        kind: String,
    },
    /// The document failed the specification's validation; a bug in this writer.
    #[error("the document is not valid CycloneDX 1.6: {0}")]
    Invalid(String),
    /// The current time could not be written as a date.
    #[error("cannot format the current time")]
    Clock,
    /// The document could not be encoded or the output could not be written.
    #[error("cannot write the document")]
    Write(#[source] Box<dyn Error + Send + Sync + 'static>),
}

/// Writes `findings` as a CycloneDX 1.6 CBOM in JSON.
///
/// Findings that name the same algorithm with the same parameters become
/// one component, with every place they were seen listed as evidence.
/// Components, dependencies and occurrences are sorted, so the same
/// findings always produce the same document.
///
/// # Errors
///
/// Returns [`WriteError`] when an option is malformed, a finding carries a
/// kind this writer does not know, the document fails validation, or the
/// output cannot be written.
pub fn write_cyclonedx_json(
    findings: &[Finding],
    options: &BomOptions,
    mut writer: impl Write,
) -> Result<(), WriteError> {
    let bom = build(findings, options)?;
    let result = bom.validate_version(SpecVersion::V1_6);
    if !result.passed() {
        return Err(WriteError::Invalid(format!("{result:?}")));
    }
    bom.output_as_json(&mut writer, SpecVersion::V1_6)
        .map_err(|error| WriteError::Write(Box::new(error)))?;
    writer
        .write_all(b"\n")
        .map_err(|error| WriteError::Write(Box::new(error)))?;
    Ok(())
}

fn build(findings: &[Finding], options: &BomOptions) -> Result<Bom, WriteError> {
    let assets = collect_assets(findings)?;
    let (asset_refs, components): (Vec<String>, Vec<Component>) = assets.into_iter().unzip();

    let mut root = Component::new(
        Classification::Application,
        &options.component_name,
        "",
        Some(ROOT_REF.to_owned()),
    );
    root.version = options
        .component_version
        .as_deref()
        .map(NormalizedString::new);

    let metadata = Metadata {
        timestamp: parse_timestamp(options)?,
        tools: Some(tool()),
        component: Some(root),
        ..Metadata::default()
    };
    let dependencies = Dependencies(vec![Dependency {
        dependency_ref: ROOT_REF.to_owned(),
        dependencies: asset_refs,
        provides: Vec::new(),
    }]);

    Ok(Bom {
        version: 1,
        serial_number: parse_serial(options)?,
        metadata: Some(metadata),
        components: (!components.is_empty()).then_some(Components(components)),
        dependencies: Some(dependencies),
        spec_version: SpecVersion::V1_6,
        ..Bom::default()
    })
}

/// What makes two findings the same asset: the algorithm and its parameters.
type AssetKey<'a> = (Option<&'a Algorithm>, &'a Parameters);

/// A place a finding was seen: path, line, and the matched source text.
type OccurrenceKey = (String, Option<u32>, Option<String>);

/// Groups findings into one component per algorithm variant, sorted by bom-ref.
///
/// Grouping and sorting go through ordered collections, so the document's
/// order does not depend on the order the scan reported its findings in.
fn collect_assets(findings: &[Finding]) -> Result<Vec<(String, Component)>, WriteError> {
    let mut groups: BTreeMap<AssetKey<'_>, BTreeSet<OccurrenceKey>> = BTreeMap::new();
    for finding in findings {
        if finding.kind != FindingKind::SourceCall {
            return Err(WriteError::UnsupportedFinding {
                rule_id: finding.rule_id.to_string(),
                kind: finding.kind.to_string(),
            });
        }
        groups
            .entry((finding.algorithm.as_ref(), &finding.parameters))
            .or_default()
            .insert((
                finding.location.path_string(),
                finding.location.line.map(LineNumber::get),
                finding.snippet.clone(),
            ));
    }

    let mut used_refs = BTreeSet::new();
    let mut assets: Vec<(String, Component)> = groups
        .into_iter()
        .map(|((algorithm, parameters), occurrences)| {
            let name = algorithm.map_or_else(
                || "unknown".to_owned(),
                |algorithm| algorithm.variant_name(parameters),
            );
            let bom_ref = unique_ref(&name, &mut used_refs);
            let component = asset_component(
                &name,
                bom_ref.clone(),
                crypto_properties(algorithm, parameters),
                occurrences,
            );
            (bom_ref, component)
        })
        .collect();
    assets.sort_by(|(left, _), (right, _)| left.cmp(right));
    Ok(assets)
}

/// A bom-ref for the asset called `name` that no earlier asset holds.
///
/// Two variants can share a name when an analyzer reports a family this
/// model knows under a free-form name; a duplicate bom-ref would make the
/// document invalid, so later ones take a numeric suffix.
fn unique_ref(name: &str, used: &mut BTreeSet<String>) -> String {
    let base = format!("crypto/algorithm/{}", slug(name));
    let mut candidate = base.clone();
    let mut suffix = 1_u32;
    while !used.insert(candidate.clone()) {
        suffix = suffix.saturating_add(1);
        candidate = format!("{base}-{suffix}");
    }
    candidate
}

fn asset_component(
    name: &str,
    bom_ref: String,
    properties: CryptoProperties,
    occurrences: BTreeSet<OccurrenceKey>,
) -> Component {
    let mut component = Component::new(Classification::CryptographicAsset, name, "", Some(bom_ref));
    component.version = None;
    component.crypto_properties = Some(properties);
    component.evidence = Some(ComponentEvidence {
        licenses: None,
        copyright: None,
        occurrences: Some(Occurrences(
            occurrences.into_iter().map(occurrence).collect(),
        )),
        callstack: None,
        identity: None,
    });
    component
}

fn occurrence((location, line, snippet): OccurrenceKey) -> Occurrence {
    let mut occurrence = Occurrence::new(&location);
    occurrence.line = line;
    occurrence.additional_context = snippet;
    occurrence
}

fn tool() -> Tools {
    let shorline = Component::new(
        Classification::Application,
        "shorline",
        env!("CARGO_PKG_VERSION"),
        None,
    );
    Tools::Object {
        services: None,
        components: Some(Components(vec![shorline])),
    }
}

fn parse_serial(options: &BomOptions) -> Result<Option<UrnUuid>, WriteError> {
    options
        .serial_number
        .as_ref()
        .map(|serial| {
            UrnUuid::new(serial.clone()).map_err(|_| WriteError::InvalidOption {
                option: "serial number",
                reason: format!("`{serial}` is not `urn:uuid:` followed by a lowercase UUID"),
            })
        })
        .transpose()
}

fn parse_timestamp(options: &BomOptions) -> Result<Option<DateTime>, WriteError> {
    options
        .timestamp
        .as_ref()
        .map(|timestamp| {
            DateTime::try_from(timestamp.clone()).map_err(|_| WriteError::InvalidOption {
                option: "timestamp",
                reason: format!("`{timestamp}` is not an RFC 3339 date and time"),
            })
        })
        .transpose()
}

fn crypto_properties(algorithm: Option<&Algorithm>, parameters: &Parameters) -> CryptoProperties {
    CryptoProperties {
        asset_type: CryptoAssetType::Algorithm,
        algorithm_properties: Some(AlgorithmProperties {
            primitive: Some(primitive(algorithm)),
            parameter_set_identifier: parameters.key_size.map(|bits| bits.to_string()),
            curve: parameters.curve.clone(),
            nist_quantum_security_level: nist_quantum_security_level(algorithm, parameters),
            ..AlgorithmProperties::default()
        }),
        certificate_properties: None,
        related_crypto_material_properties: None,
        protocol_properties: None,
        oid: None,
    }
}

/// The kind of cryptography an algorithm family performs.
fn primitive(algorithm: Option<&Algorithm>) -> CryptoPrimitive {
    match algorithm {
        // RSA both encrypts and signs; a family alone cannot say which a call does.
        Some(Algorithm::Rsa) => CryptoPrimitive::Pke,
        Some(
            Algorithm::Dsa
            | Algorithm::Ecdsa
            | Algorithm::EdDsa
            | Algorithm::MlDsa
            | Algorithm::SlhDsa,
        ) => CryptoPrimitive::Signature,
        Some(Algorithm::Dh | Algorithm::Ecdh) => CryptoPrimitive::KeyAgree,
        Some(Algorithm::Md5 | Algorithm::Sha1 | Algorithm::Sha2 | Algorithm::Sha3) => {
            CryptoPrimitive::Hash
        }
        Some(Algorithm::Aes | Algorithm::TripleDes | Algorithm::Des) => {
            CryptoPrimitive::BlockCipher
        }
        Some(Algorithm::Rc4 | Algorithm::ChaCha20) => CryptoPrimitive::StreamCipher,
        Some(Algorithm::Hmac) => CryptoPrimitive::Mac,
        Some(Algorithm::MlKem) => CryptoPrimitive::Kem,
        // An unresolved algorithm, a free-form name, or a family added after this writer.
        _ => CryptoPrimitive::Unknown,
    }
}

/// The NIST quantum security category of an algorithm at its parameters.
///
/// 0 means a quantum computer breaks the algorithm outright. 1 to 5 are the
/// categories NIST defines against AES and SHA-2 at their standard sizes.
/// `None` means this writer makes no claim: the size is unknown or
/// non-standard, or the family has no category this model can derive.
fn nist_quantum_security_level(
    algorithm: Option<&Algorithm>,
    parameters: &Parameters,
) -> Option<u32> {
    match algorithm? {
        Algorithm::Rsa
        | Algorithm::Dsa
        | Algorithm::Ecdsa
        | Algorithm::EdDsa
        | Algorithm::Dh
        | Algorithm::Ecdh => Some(0),
        Algorithm::Aes => match parameters.key_size? {
            128 => Some(1),
            192 => Some(3),
            256 => Some(5),
            _ => None,
        },
        Algorithm::Sha2 | Algorithm::Sha3 => match parameters.key_size? {
            256 => Some(2),
            384 => Some(4),
            512 => Some(5),
            _ => None,
        },
        _ => None,
    }
}

/// Lowercases a name and replaces what a bom-ref should not carry with `-`.
fn slug(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_taken_twice_gets_a_numbered_ref() {
        let mut used = BTreeSet::new();
        assert_eq!(
            unique_ref("RSA-2048", &mut used),
            "crypto/algorithm/rsa-2048"
        );
        assert_eq!(
            unique_ref("rsa 2048", &mut used),
            "crypto/algorithm/rsa-2048-2"
        );
        assert_eq!(
            unique_ref("RSA_2048", &mut used),
            "crypto/algorithm/rsa-2048-3"
        );
    }

    #[test]
    fn only_standard_sizes_get_a_quantum_security_level() {
        let bits = |bits| Parameters::default().with_key_size(bits);
        let level = |algorithm, parameters: &Parameters| {
            nist_quantum_security_level(Some(&algorithm), parameters)
        };
        assert_eq!(level(Algorithm::Rsa, &bits(4096)), Some(0));
        assert_eq!(level(Algorithm::Aes, &bits(128)), Some(1));
        assert_eq!(level(Algorithm::Aes, &bits(256)), Some(5));
        assert_eq!(level(Algorithm::Aes, &bits(100)), None);
        assert_eq!(level(Algorithm::Aes, &Parameters::default()), None);
        assert_eq!(level(Algorithm::Sha2, &bits(384)), Some(4));
        assert_eq!(level(Algorithm::Sha1, &bits(160)), None);
        assert_eq!(nist_quantum_security_level(None, &bits(256)), None);
    }
}
