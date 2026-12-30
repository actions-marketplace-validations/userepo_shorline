//! The CycloneDX CBOM writer.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io::Write;
use std::str::FromStr;

use cyclonedx_bom::external_models::date_time::DateTime;
use cyclonedx_bom::external_models::normalized_string::NormalizedString;
use cyclonedx_bom::external_models::uri::Purl;
use cyclonedx_bom::models::bom::{Bom, SpecVersion, UrnUuid};
use cyclonedx_bom::models::component::{
    Classification, Component, ComponentEvidence, Components, Occurrence, Occurrences,
};
use cyclonedx_bom::models::crypto_properties::{
    AlgorithmProperties, CryptoAssetType, CryptoFunction, CryptoMode, CryptoPadding,
    CryptoPrimitive, CryptoProperties, ProtocolProperties, ProtocolType,
    RelatedCryptoMaterialProperties, RelatedCryptoMaterialType,
};
use cyclonedx_bom::models::dependency::{Dependencies, Dependency};
use cyclonedx_bom::models::metadata::Metadata;
use cyclonedx_bom::models::property::{Properties, Property};
use cyclonedx_bom::models::tool::Tools;
use cyclonedx_bom::validation::Validate;
use shorline_core::{
    Algorithm, Confidence, Ecosystem, Finding, FindingKind, Function, Library, LineNumber, Mode,
    Padding, Parameters, Policy, Primitive, Protocol, RuleId, Verdict,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The bom-ref of the scanned application; every asset hangs off it.
const ROOT_REF: &str = "root-component";

/// Settings for one CBOM document.
///
/// Start from [`BomOptions::default`], or from [`BomOptions::stamped`] for a
/// document that names when it was made, and change what differs.
///
/// # Examples
///
/// ```
/// use shorline_cbom::BomOptions;
///
/// let options = BomOptions::stamped("payments-service")?.with_component_version("4.2.0");
/// # assert_eq!(options.component_version.as_deref(), Some("4.2.0"));
/// # Ok::<(), shorline_cbom::WriteError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BomOptions {
    /// Name of the scanned application, recorded as the document's root component.
    ///
    /// The default is `application`.
    pub component_name: String,
    /// Version of the scanned application. Omitted when `None`, the default.
    pub component_version: Option<String>,
    /// Serial number of the document, as `urn:uuid:…`. Omitted when `None`, the default.
    pub serial_number: Option<String>,
    /// Creation time of the document, in RFC 3339. Omitted when `None`, the default.
    pub timestamp: Option<String>,
    /// The policy that gives each asset the verdict the document records.
    ///
    /// The default is [`Policy::default`].
    pub policy: Policy,
}

impl Default for BomOptions {
    fn default() -> Self {
        Self {
            component_name: "application".to_owned(),
            component_version: None,
            serial_number: None,
            timestamp: None,
            policy: Policy::default(),
        }
    }
}

impl BomOptions {
    /// Options for a one-off document: a random serial number, the current
    /// time, and the default policy.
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
            policy: Policy::default(),
        })
    }

    /// The same options with another name for the scanned application.
    #[must_use]
    pub fn with_component_name(mut self, name: impl Into<String>) -> Self {
        self.component_name = name.into();
        self
    }

    /// The same options with the version of the scanned application.
    #[must_use]
    pub fn with_component_version(mut self, version: impl Into<String>) -> Self {
        self.component_version = Some(version.into());
        self
    }

    /// The same options with a serial number, as `urn:uuid:…`.
    ///
    /// [`write_cyclonedx_json`] refuses one it cannot read.
    #[must_use]
    pub fn with_serial_number(mut self, serial_number: impl Into<String>) -> Self {
        self.serial_number = Some(serial_number.into());
        self
    }

    /// The same options with a creation time, in RFC 3339.
    ///
    /// [`write_cyclonedx_json`] refuses one it cannot read.
    #[must_use]
    pub fn with_timestamp(mut self, timestamp: impl Into<String>) -> Self {
        self.timestamp = Some(timestamp.into());
        self
    }

    /// The same options with another policy.
    #[must_use]
    pub fn with_policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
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
    /// A dependency finding names no library; a bug in the analyzer.
    #[error("dependency finding from rule {rule_id} names no library")]
    MissingLibrary {
        /// The rule that produced the finding.
        rule_id: String,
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
/// Findings that name the same algorithm with the same parameters, put to
/// the same kind of use, become one component. Every place they were seen
/// is listed as evidence, with the finding's symbol, such as the API that
/// was called, and the matched source text, as the finding has it.
///
/// Each component carries these properties:
///
/// - `shorline:verdict`: what [`BomOptions::policy`] says about the asset.
/// - `shorline:nist-transition`: what NIST says about the end of the
///   algorithm's use, on quantum-vulnerable assets only. It is the NIST
///   transition dates; for DSA, that NIST no longer approves it for new
///   signatures; for RSA signatures in the X9.31 format and RSA encryption
///   with PKCS #1 v1.5 padding, that NIST no longer approves them; for
///   X25519, X448, ElGamal, DHIES, ECIES, ECNR and SM2, that NIST does not
///   approve them.
/// - `shorline:nist-note`: when NIST retires SHA-1, on an algorithm that
///   uses it and is fine, such as an HMAC. A key carries none.
/// - `shorline:confidence`: the highest confidence among the findings. A
///   component is as certain as its best evidence: one call that names the
///   algorithm shows it is in use, whatever weaker sightings join it. So
///   `default` means every call that names it may run another algorithm.
/// - `shorline:rule`: one per rule that reported the asset.
///
/// Key-material findings, each a key built from bytes, become components
/// of their own, with the asset type `related-crypto-material` and the
/// type `secret-key`: one for each algorithm the keys are for, at each
/// size. Such a component is named after its algorithm, as `AES key`, or
/// `AES key, 128 bits` where the code shows the size, which is also its
/// `size`. It carries the same properties as an algorithm, except
/// `shorline:nist-note`, with the verdict of the algorithm the key is for.
/// It names no component of the algorithm: the calls that use the key are
/// listed on their own.
///
/// Protocol findings become one component for each protocol and version,
/// with the asset type `protocol`: `TLS 1.2`, with `1.2` as its `version`.
/// CycloneDX has a type for TLS and none for SSL or DTLS, which are
/// `other`; SSL with no version is TLS too, as the JDK takes the name.
/// Such a component carries the same properties as an algorithm. It lists
/// no algorithm or cipher suite, which the name does not give.
///
/// Dependency findings that name the same library at the same version
/// become one `library` component, with its package URL as its bom-ref,
/// and every declaration of it as evidence. It carries the confidence and
/// rule properties, one `shorline:scope` per scope it is declared in, and
/// no verdict: a build file names a library, not the algorithms the
/// application uses from it.
///
/// Components, dependencies, properties and occurrences are sorted, so the
/// same findings always produce the same document.
///
/// # Errors
///
/// Returns [`WriteError`] when an option is malformed, a finding carries a
/// kind this writer does not know, a dependency finding names no library,
/// the document fails validation, or the output cannot be written.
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

/// The name [`write_cyclonedx_json`] gives the asset of `finding`: the
/// algorithm's name with its parameters, with each line break or tab made
/// a space, as CycloneDX names hold neither.
///
/// A key built from bytes is named as a key, with its size when the
/// finding has one: `AES key, 128 bits`. A protocol has the name of its
/// version: `TLS 1.2`.
#[must_use]
pub fn asset_name(finding: &Finding) -> String {
    let name = finding.variant_name();
    let name = if finding.kind == FindingKind::KeyMaterial {
        key_name(&name, finding.material_bits)
    } else {
        name
    };
    NormalizedString::new(&name).to_string()
}

/// The name of the component for keys of the algorithm called
/// `algorithm`, of `bits` bits when the size is known.
fn key_name(algorithm: &str, bits: Option<u32>) -> String {
    match bits {
        Some(bits) => format!("{algorithm} key, {bits} bits"),
        None => format!("{algorithm} key"),
    }
}

fn build(findings: &[Finding], options: &BomOptions) -> Result<Bom, WriteError> {
    let assets = collect_assets(findings, &options.policy)?;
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

/// What makes two findings the same asset: the algorithm, its parameters,
/// and the kind of use it is put to.
type AssetKey<'a> = (Option<&'a Algorithm>, &'a Parameters, Option<Primitive>);

/// What makes two key-material findings the same asset: the algorithm the
/// key is for, its parameters, and the key's size in bits.
type KeyKey<'a> = (Option<&'a Algorithm>, &'a Parameters, Option<u32>);

/// What makes two dependency findings the same library: its coordinates
/// and version.
type LibraryKey<'a> = (Ecosystem, &'a str, &'a str, Option<&'a str>);

/// A place a finding was seen: path, line, symbol, and the matched source text.
type OccurrenceKey = (String, Option<u32>, Option<String>, Option<String>);

/// What the findings of one asset say together.
#[derive(Default)]
struct Sightings<'a> {
    occurrences: BTreeSet<OccurrenceKey>,
    functions: BTreeSet<Function>,
    rules: BTreeSet<&'a RuleId>,
    /// The scopes a library is declared in.
    scopes: BTreeSet<&'a str>,
    /// The highest confidence among the findings.
    confidence: Option<Confidence>,
}

impl<'a> Sightings<'a> {
    fn add(&mut self, finding: &'a Finding) {
        self.occurrences.insert((
            finding.location.path_string(),
            finding.location.line.map(LineNumber::get),
            finding.symbol.clone(),
            finding.snippet.clone(),
        ));
        self.functions.extend(&finding.functions);
        self.rules.insert(&finding.rule_id);
        if let Some(library) = &finding.library {
            self.scopes
                .extend(library.scopes.iter().map(String::as_str));
        }
        self.confidence = Some(self.confidence.map_or(finding.confidence, |highest| {
            highest.max(finding.confidence)
        }));
    }
}

/// Groups findings into one component per asset, sorted by bom-ref.
///
/// Grouping and sorting go through ordered collections, so the document's
/// order does not depend on the order the scan reported its findings in.
fn collect_assets(
    findings: &[Finding],
    policy: &Policy,
) -> Result<Vec<(String, Component)>, WriteError> {
    let mut groups: BTreeMap<AssetKey<'_>, Sightings<'_>> = BTreeMap::new();
    let mut keys: BTreeMap<KeyKey<'_>, Sightings<'_>> = BTreeMap::new();
    let mut protocols: BTreeMap<Option<&Protocol>, Sightings<'_>> = BTreeMap::new();
    let mut libraries: BTreeMap<LibraryKey<'_>, (&Library, Sightings<'_>)> = BTreeMap::new();
    for finding in findings {
        match finding.kind {
            FindingKind::SourceCall | FindingKind::NameConstant => {
                groups
                    .entry((
                        finding.algorithm.as_ref(),
                        &finding.parameters,
                        finding.resolved_primitive(),
                    ))
                    .or_default()
                    .add(finding);
            }
            FindingKind::KeyMaterial => {
                keys.entry((
                    finding.algorithm.as_ref(),
                    &finding.parameters,
                    finding.material_bits,
                ))
                .or_default()
                .add(finding);
            }
            FindingKind::Protocol => {
                protocols
                    .entry(finding.protocol.as_ref())
                    .or_default()
                    .add(finding);
            }
            FindingKind::Dependency => {
                let library =
                    finding
                        .library
                        .as_ref()
                        .ok_or_else(|| WriteError::MissingLibrary {
                            rule_id: finding.rule_id.to_string(),
                        })?;
                libraries
                    .entry((
                        library.ecosystem,
                        &library.group,
                        &library.artifact,
                        library.version.as_deref(),
                    ))
                    .or_insert_with(|| (library, Sightings::default()))
                    .1
                    .add(finding);
            }
            _ => {
                return Err(WriteError::UnsupportedFinding {
                    rule_id: finding.rule_id.to_string(),
                    kind: finding.kind.to_string(),
                });
            }
        }
    }

    let mut used_refs = BTreeSet::new();
    let mut assets: Vec<(String, Component)> = groups
        .into_iter()
        .map(|(asset, sightings)| algorithm_component(asset, sightings, policy, &mut used_refs))
        .collect();
    assets.extend(
        keys.into_iter()
            .map(|(key, sightings)| key_component(key, sightings, policy, &mut used_refs)),
    );
    assets.extend(protocols.into_iter().map(|(protocol, sightings)| {
        protocol_component(protocol, sightings, policy, &mut used_refs)
    }));
    assets.extend(
        libraries
            .into_values()
            .map(|(library, sightings)| library_component(library, sightings)),
    );
    assets.sort_by(|(left, _), (right, _)| left.cmp(right));
    Ok(assets)
}

/// The component of one algorithm at one set of parameters, put to one kind
/// of use, with the verdict `policy` gives it.
fn algorithm_component(
    (algorithm, parameters, primitive): AssetKey<'_>,
    sightings: Sightings<'_>,
    policy: &Policy,
    used_refs: &mut BTreeSet<String>,
) -> (String, Component) {
    let name = algorithm.map_or_else(
        || "unknown".to_owned(),
        |algorithm| algorithm.variant_name(parameters),
    );
    // A use that is not the algorithm's usual one goes into the
    // reference, so the reference of an asset does not depend on
    // which other assets the scan found.
    let usual = algorithm.and_then(|algorithm| algorithm.default_primitive(parameters));
    let ref_name = match primitive {
        Some(primitive) if Some(primitive) != usual => format!("{name}-{primitive}"),
        _ => name.clone(),
    };
    let bom_ref = unique_ref(ALGORITHM_REFS, &ref_name, used_refs);
    let verdict = policy.verdict(algorithm, parameters);
    let nist =
        transition(policy, algorithm, parameters).or_else(|| note(policy, algorithm, parameters));
    let mut component = Component::new(
        Classification::CryptographicAsset,
        &name,
        "",
        Some(bom_ref.clone()),
    );
    component.version = None;
    component.crypto_properties = Some(crypto_properties(
        algorithm,
        parameters,
        primitive,
        &sightings.functions,
    ));
    component.properties = Some(properties(Some(verdict), nist, &sightings));
    component.evidence = Some(evidence(sightings.occurrences));
    (bom_ref, component)
}

/// The component of the keys built from bytes for one algorithm at one
/// size, with the verdict `policy` gives that algorithm.
fn key_component(
    (algorithm, parameters, bits): KeyKey<'_>,
    sightings: Sightings<'_>,
    policy: &Policy,
    used_refs: &mut BTreeSet<String>,
) -> (String, Component) {
    let algorithm_name = algorithm.map_or_else(
        || "unknown".to_owned(),
        |algorithm| algorithm.variant_name(parameters),
    );
    // The size is spelled out, so that it cannot read as part of a name
    // that holds a number, as `AES-128` does.
    let ref_name = match bits {
        Some(bits) => format!("{algorithm_name}-{bits}-bits"),
        None => algorithm_name.clone(),
    };
    let bom_ref = unique_ref(KEY_REFS, &ref_name, used_refs);
    let mut component = Component::new(
        Classification::CryptographicAsset,
        &key_name(&algorithm_name, bits),
        "",
        Some(bom_ref.clone()),
    );
    component.version = None;
    component.crypto_properties = Some(key_properties(bits));
    let verdict = policy.verdict(algorithm, parameters);
    let transition = transition(policy, algorithm, parameters);
    component.properties = Some(properties(Some(verdict), transition, &sightings));
    component.evidence = Some(evidence(sightings.occurrences));
    (bom_ref, component)
}

/// The component of one protocol at one version, with the verdict `policy`
/// gives it; `None` is for the calls whose protocol could not be read.
fn protocol_component(
    protocol: Option<&Protocol>,
    sightings: Sightings<'_>,
    policy: &Policy,
    used_refs: &mut BTreeSet<String>,
) -> (String, Component) {
    let (name, ref_name) = match protocol {
        Some(protocol) => (protocol.to_string(), protocol.to_string()),
        None => ("unknown protocol".to_owned(), "unknown".to_owned()),
    };
    let bom_ref = unique_ref(PROTOCOL_REFS, &ref_name, used_refs);
    let mut component = Component::new(
        Classification::CryptographicAsset,
        &name,
        "",
        Some(bom_ref.clone()),
    );
    component.version = None;
    component.crypto_properties = Some(protocol_properties(protocol));
    let verdict = policy.protocol_verdict(protocol);
    let transition = protocol
        .and_then(|protocol| policy.protocol_concern(protocol))
        .and_then(|concern| concern.nist_transition())
        .map(transition_property);
    component.properties = Some(properties(Some(verdict), transition, &sightings));
    component.evidence = Some(evidence(sightings.occurrences));
    (bom_ref, component)
}

/// The component of one library at one version; its package URL is its
/// bom-ref.
///
/// A library carries no verdict: the build file says it is there, not
/// which of its algorithms the application uses.
fn library_component(library: &Library, sightings: Sightings<'_>) -> (String, Component) {
    let purl = library.purl();
    let mut component = Component::new(
        Classification::Library,
        &library.artifact,
        "",
        Some(purl.clone()),
    );
    component.version = library.version.as_deref().map(NormalizedString::new);
    component.group = Some(NormalizedString::new(&library.group));
    component.purl = Purl::from_str(&purl).ok();
    component.description = library.description.as_deref().map(NormalizedString::new);
    component.properties = Some(properties(None, None, &sightings));
    component.evidence = Some(evidence(sightings.occurrences));
    (purl, component)
}

/// What the bom-ref of every algorithm starts with.
const ALGORITHM_REFS: &str = "crypto/algorithm/";

/// What the bom-ref of every key starts with.
const KEY_REFS: &str = "crypto/key/";

/// What the bom-ref of every protocol starts with.
const PROTOCOL_REFS: &str = "crypto/protocol/";

/// A bom-ref for the asset called `name`, starting with `prefix`, that no
/// earlier asset holds.
///
/// Two assets can still come to one reference: an analyzer may report a
/// family, mode or padding this model has a value for as free-form text
/// instead, a password-based name implies its key derivation without
/// stating it, SM2 encryption names its hash but not its KDF, and names
/// that differ only in punctuation or case shorten to the same text. A
/// duplicate bom-ref would make the document invalid, so later ones take
/// a numeric suffix.
fn unique_ref(prefix: &str, name: &str, used: &mut BTreeSet<String>) -> String {
    let base = format!("{prefix}{}", slug(name));
    let mut candidate = base.clone();
    let mut suffix = 1_u32;
    while !used.insert(candidate.clone()) {
        suffix = suffix.saturating_add(1);
        candidate = format!("{base}-{suffix}");
    }
    candidate
}

/// What NIST says about the end of `algorithm`'s use, where `policy` rates
/// it quantum-vulnerable.
fn transition(
    policy: &Policy,
    algorithm: Option<&Algorithm>,
    parameters: &Parameters,
) -> Option<Property> {
    let concern = policy.concern(algorithm?, parameters)?;
    concern.nist_transition().map(transition_property)
}

fn transition_property(text: &str) -> Property {
    Property::new("shorline:nist-transition", text)
}

/// What NIST says about the hash `algorithm` uses, where `policy` rates it
/// fine.
fn note(
    policy: &Policy,
    algorithm: Option<&Algorithm>,
    parameters: &Parameters,
) -> Option<Property> {
    policy
        .nist_note(algorithm?, parameters)
        .map(|text| Property::new("shorline:nist-note", text))
}

/// What Shorline concluded about an asset or a library, as name and value
/// pairs. `nist` is the property with what NIST says of it.
fn properties(
    verdict: Option<Verdict>,
    nist: Option<Property>,
    sightings: &Sightings<'_>,
) -> Properties {
    let mut properties = Vec::new();
    if let Some(verdict) = verdict {
        properties.push(Property::new("shorline:verdict", &verdict.to_string()));
    }
    properties.extend(nist);
    if let Some(confidence) = sightings.confidence {
        properties.push(Property::new(
            "shorline:confidence",
            &confidence.to_string(),
        ));
    }
    for rule in &sightings.rules {
        properties.push(Property::new("shorline:rule", rule.as_str()));
    }
    for scope in &sightings.scopes {
        properties.push(Property::new("shorline:scope", scope));
    }
    Properties(properties)
}

fn evidence(occurrences: BTreeSet<OccurrenceKey>) -> ComponentEvidence {
    ComponentEvidence {
        licenses: None,
        copyright: None,
        occurrences: Some(Occurrences(
            occurrences.into_iter().map(occurrence).collect(),
        )),
        callstack: None,
        identity: None,
    }
}

fn occurrence((location, line, symbol, snippet): OccurrenceKey) -> Occurrence {
    let mut occurrence = Occurrence::new(&location);
    occurrence.line = line;
    occurrence.symbol = symbol;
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

fn crypto_properties(
    algorithm: Option<&Algorithm>,
    parameters: &Parameters,
    primitive: Option<Primitive>,
    functions: &BTreeSet<Function>,
) -> CryptoProperties {
    // The core names for primitives and functions are CycloneDX's own.
    let primitive = primitive.map_or(CryptoPrimitive::Unknown, |primitive| {
        CryptoPrimitive::new_unchecked(primitive.as_str())
    });
    let functions: Vec<CryptoFunction> = functions
        .iter()
        .map(|function| CryptoFunction::new_unchecked(function.as_str()))
        .collect();
    CryptoProperties {
        asset_type: CryptoAssetType::Algorithm,
        algorithm_properties: Some(AlgorithmProperties {
            primitive: Some(primitive),
            parameter_set_identifier: parameters
                .parameter_set
                .clone()
                .or_else(|| parameters.length()),
            curve: parameters.curve.clone(),
            // Under integrated encryption the mode is its block cipher's,
            // which only the name records, not the scheme's own.
            mode: parameters
                .mode
                .as_ref()
                .filter(|_| parameters.cipher.is_none())
                .map(mode),
            padding: parameters.padding.as_ref().map(padding),
            crypto_functions: (!functions.is_empty()).then_some(functions),
            nist_quantum_security_level: nist_quantum_security_level(algorithm, parameters),
            ..AlgorithmProperties::default()
        }),
        certificate_properties: None,
        related_crypto_material_properties: None,
        protocol_properties: None,
        oid: None,
    }
}

/// What CycloneDX records of a key built from bytes: that it is a secret
/// key, and its size in bits when the code shows it.
fn key_properties(bits: Option<u32>) -> CryptoProperties {
    CryptoProperties {
        asset_type: CryptoAssetType::RelatedCryptoMaterial,
        algorithm_properties: None,
        certificate_properties: None,
        related_crypto_material_properties: Some(RelatedCryptoMaterialProperties {
            material_type: Some(RelatedCryptoMaterialType::SecretKey),
            size: bits.map(i64::from),
            ..RelatedCryptoMaterialProperties::default()
        }),
        protocol_properties: None,
        oid: None,
    }
}

/// What CycloneDX records of a protocol: its type, and its version when
/// the name gives one.
fn protocol_properties(protocol: Option<&Protocol>) -> CryptoProperties {
    let protocol_type = match protocol {
        // The JDK takes `SSL` for TLS.
        Some(
            Protocol::Ssl
            | Protocol::Tls
            | Protocol::Tls10
            | Protocol::Tls11
            | Protocol::Tls12
            | Protocol::Tls13,
        ) => ProtocolType::Tls,
        // SSL and DTLS versions, which CycloneDX has no type for, another
        // name, or a protocol added after this writer.
        Some(_) => ProtocolType::Other,
        None => ProtocolType::Unknown,
    };
    CryptoProperties {
        asset_type: CryptoAssetType::Protocol,
        algorithm_properties: None,
        certificate_properties: None,
        related_crypto_material_properties: None,
        protocol_properties: Some(ProtocolProperties {
            protocol_type: Some(protocol_type),
            version: protocol.and_then(Protocol::version).map(str::to_owned),
            ..ProtocolProperties::default()
        }),
        oid: None,
    }
}

fn mode(mode: &Mode) -> CryptoMode {
    match mode {
        Mode::Cbc => CryptoMode::Cbc,
        Mode::Ecb => CryptoMode::Ecb,
        Mode::Ccm => CryptoMode::Ccm,
        Mode::Gcm => CryptoMode::Gcm,
        Mode::Cfb => CryptoMode::Cfb,
        Mode::Ofb => CryptoMode::Ofb,
        Mode::Ctr => CryptoMode::Ctr,
        // EAX, OCB, GCM-SIV, CMAC and GMAC, which CycloneDX has no value
        // for, a free-form name, or a mode added after this writer.
        _ => CryptoMode::Other,
    }
}

fn padding(padding: &Padding) -> CryptoPadding {
    match padding {
        Padding::NoPadding => CryptoPadding::Raw,
        Padding::Pkcs1 => CryptoPadding::Pkcs1v15,
        Padding::Oaep => CryptoPadding::Oaep,
        Padding::Pkcs5 => CryptoPadding::Pkcs5,
        Padding::Pkcs7 => CryptoPadding::Pkcs7,
        // PSS and X9.31, which CycloneDX has no value for, a free-form
        // name, or a padding added after this writer.
        _ => CryptoPadding::Other,
    }
}

/// The NIST quantum security category of an algorithm at its parameters.
///
/// 0 means a quantum computer breaks the algorithm outright. 1 to 5 are the
/// categories NIST defines against AES and SHA-2 at their standard sizes,
/// and assigns to each ML-KEM, ML-DSA and SLH-DSA parameter set.
/// `None` means this writer makes no claim: the size is unknown or
/// non-standard, the family has no category this model can derive, or the
/// key comes from a password, which can be weaker than any key size.
fn nist_quantum_security_level(
    algorithm: Option<&Algorithm>,
    parameters: &Parameters,
) -> Option<u32> {
    if parameters.derivation.is_some() {
        return None;
    }
    match algorithm? {
        Algorithm::Rsa
        | Algorithm::Dsa
        | Algorithm::Ec
        | Algorithm::Ecdsa
        | Algorithm::EdDsa
        | Algorithm::Ecnr
        | Algorithm::Dh
        | Algorithm::Ecdh
        | Algorithm::Xdh
        | Algorithm::Mqv
        | Algorithm::Ecmqv
        | Algorithm::ElGamal
        | Algorithm::Ecies
        | Algorithm::Dhies
        | Algorithm::Sm2 => Some(0),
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
        Algorithm::MlKem => match parameters.key_size? {
            512 => Some(1),
            768 => Some(3),
            1024 => Some(5),
            _ => None,
        },
        Algorithm::MlDsa => match parameters.key_size? {
            44 => Some(2),
            65 => Some(3),
            87 => Some(5),
            _ => None,
        },
        // The sets of FIPS 205, small and fast, over SHA-2 and SHAKE.
        Algorithm::SlhDsa => match parameters.parameter_set.as_deref()? {
            "SHA2-128s" | "SHA2-128f" | "SHAKE-128s" | "SHAKE-128f" => Some(1),
            "SHA2-192s" | "SHA2-192f" | "SHAKE-192s" | "SHAKE-192f" => Some(3),
            "SHA2-256s" | "SHA2-256f" | "SHAKE-256s" | "SHAKE-256f" => Some(5),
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
    use shorline_core::{Digest, Kdf, KeyDerivation};

    use super::*;

    #[test]
    fn a_name_taken_twice_gets_a_numbered_ref() {
        let mut used = BTreeSet::new();
        assert_eq!(
            unique_ref(ALGORITHM_REFS, "RSA-2048", &mut used),
            "crypto/algorithm/rsa-2048"
        );
        assert_eq!(
            unique_ref(ALGORITHM_REFS, "rsa 2048", &mut used),
            "crypto/algorithm/rsa-2048-2"
        );
        assert_eq!(
            unique_ref(ALGORITHM_REFS, "RSA_2048", &mut used),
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
        assert_eq!(level(Algorithm::Ec, &Parameters::default()), Some(0));
        assert_eq!(level(Algorithm::ElGamal, &Parameters::default()), Some(0));
        assert_eq!(level(Algorithm::Sm2, &Parameters::default()), Some(0));
        for algorithm in [
            Algorithm::Ecnr,
            Algorithm::Xdh,
            Algorithm::Mqv,
            Algorithm::Ecmqv,
            Algorithm::Ecies,
            Algorithm::Dhies,
        ] {
            assert_eq!(level(algorithm, &Parameters::default()), Some(0));
        }
        // The block cipher inside does not lift it.
        let aes = Parameters::default().with_cipher(Algorithm::Aes);
        assert_eq!(level(Algorithm::Ecies, &aes), Some(0));
        let kdf = Parameters::default().with_kdf(Kdf::X963);
        assert_eq!(level(Algorithm::Ecdh, &kdf), Some(0));
        assert_eq!(level(Algorithm::Aes, &bits(128)), Some(1));
        assert_eq!(level(Algorithm::Aes, &bits(256)), Some(5));
        assert_eq!(level(Algorithm::Aes, &bits(100)), None);
        assert_eq!(level(Algorithm::Aes, &Parameters::default()), None);
        assert_eq!(level(Algorithm::Sha2, &bits(384)), Some(4));
        assert_eq!(
            level(Algorithm::Sha2, &bits(256).with_truncated_from(512)),
            Some(2)
        );
        assert_eq!(
            level(Algorithm::Sha2, &bits(224).with_truncated_from(512)),
            None
        );
        assert_eq!(level(Algorithm::Sha1, &bits(160)), None);
        assert_eq!(level(Algorithm::MlKem, &bits(768)), Some(3));
        assert_eq!(level(Algorithm::MlDsa, &bits(87)), Some(5));
        assert_eq!(level(Algorithm::MlDsa, &Parameters::default()), None);
        let set = |name| Parameters::default().with_parameter_set(name);
        assert_eq!(level(Algorithm::SlhDsa, &set("SHA2-128s")), Some(1));
        assert_eq!(level(Algorithm::SlhDsa, &set("SHAKE-192f")), Some(3));
        assert_eq!(level(Algorithm::SlhDsa, &set("SHAKE-256s")), Some(5));
        assert_eq!(level(Algorithm::SlhDsa, &set("SHA2-512s")), None);
        assert_eq!(level(Algorithm::SlhDsa, &Parameters::default()), None);
        assert_eq!(nist_quantum_security_level(None, &bits(256)), None);
    }

    #[test]
    fn a_key_from_a_password_gets_no_quantum_security_level() {
        let pbe = Parameters::default()
            .with_key_size(256)
            .with_digest(Digest::new(Algorithm::Sha2).with_bits(256))
            .with_derivation(KeyDerivation::Pbkdf2);
        assert_eq!(
            nist_quantum_security_level(Some(&Algorithm::Aes), &pbe),
            None
        );
    }
}
