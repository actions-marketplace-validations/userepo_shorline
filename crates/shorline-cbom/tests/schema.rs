//! The CBOM writer's documents against the official CycloneDX 1.6 JSON schema.
//!
//! The schema files under `schema/` are vendored, so the tests need no network.

#![allow(clippy::unwrap_used, reason = "test crate")]

use serde_json::Value;
use shorline_cbom::{BomOptions, write_cyclonedx_json};
use shorline_core::{
    Algorithm, Confidence, Finding, FindingKind, LineNumber, Location, Parameters, RuleId,
};

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// What the official schema says is wrong with `document`; empty when it is valid.
///
/// The validator resolves the two schemas the main one refers to from the
/// vendored copies and never fetches anything.
fn schema_errors(document: &Value) -> Vec<String> {
    let registry = jsonschema::Registry::new()
        .add(
            "http://cyclonedx.org/schema/spdx.schema.json",
            parse(include_str!("schema/spdx.schema.json")),
        )
        .unwrap()
        .add(
            "http://cyclonedx.org/schema/jsf-0.82.schema.json",
            parse(include_str!("schema/jsf-0.82.schema.json")),
        )
        .unwrap()
        .prepare()
        .unwrap();
    let schema = parse(include_str!("schema/bom-1.6.schema.json"));
    let validator = jsonschema::options()
        .offline()
        .should_validate_formats(true)
        .with_registry(&registry)
        .build(&schema)
        .unwrap();
    validator
        .iter_errors(document)
        .map(|error| format!("{}: {error}", error.instance_path()))
        .collect()
}

fn document(findings: &[Finding], options: &BomOptions) -> Value {
    let mut out = Vec::new();
    write_cyclonedx_json(findings, options, &mut out).unwrap();
    serde_json::from_slice(&out).unwrap()
}

fn finding(line: u32, algorithm: Algorithm, parameters: Parameters) -> Finding {
    let location = Location::new("src/Crypto.java").with_line(LineNumber::new(line).unwrap());
    Finding::new(
        RuleId::new("java/jca/get-instance"),
        FindingKind::SourceCall,
        location,
        Confidence::High,
    )
    .with_algorithm(algorithm)
    .with_parameters(parameters)
}

/// One finding for every algorithm family, at parameters that exercise each field the writer sets.
fn every_family() -> Vec<Finding> {
    let plain = Parameters::default;
    let bits = |bits| Parameters::default().with_key_size(bits);
    let curve = |name: &str| Parameters::default().with_curve(name);
    let mut findings = vec![
        finding(1, Algorithm::Rsa, bits(2048)),
        finding(2, Algorithm::Dsa, bits(1024)),
        finding(3, Algorithm::Ecdsa, curve("secp256r1")),
        finding(4, Algorithm::EdDsa, curve("Ed25519")),
        finding(5, Algorithm::Dh, bits(2048)),
        finding(6, Algorithm::Ecdh, curve("X25519").with_key_size(256)),
        finding(7, Algorithm::Md5, plain()),
        finding(8, Algorithm::Sha1, plain()),
        finding(9, Algorithm::Sha2, bits(256)),
        finding(10, Algorithm::Sha3, bits(512)),
        finding(11, Algorithm::Aes, bits(128)),
        finding(12, Algorithm::TripleDes, plain()),
        finding(13, Algorithm::Des, plain()),
        finding(14, Algorithm::Rc4, plain()),
        finding(15, Algorithm::ChaCha20, plain()),
        finding(16, Algorithm::Hmac, plain()),
        finding(17, Algorithm::MlKem, plain()),
        finding(18, Algorithm::MlDsa, plain()),
        finding(19, Algorithm::SlhDsa, plain()),
        finding(20, Algorithm::Other("Blowfish".to_owned()), plain()),
    ];
    let unresolved = Finding::new(
        RuleId::new("java/jca/get-instance"),
        FindingKind::SourceCall,
        Location::new("src/Dynamic.java"),
        Confidence::Medium,
    )
    .with_snippet("Cipher.getInstance(transformation)");
    findings.push(unresolved);
    findings
}

fn full_options() -> BomOptions {
    BomOptions {
        component_name: "payments-service".to_owned(),
        component_version: Some("4.2.0".to_owned()),
        serial_number: Some("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79".to_owned()),
        timestamp: Some("2026-12-03T10:00:00Z".to_owned()),
    }
}

#[test]
fn an_empty_document_passes_the_official_schema() {
    let errors = schema_errors(&document(&[], &BomOptions::default()));

    assert_eq!(errors, Vec::<String>::new());
}

#[test]
fn a_document_with_every_family_passes_the_official_schema() {
    let document = document(&every_family(), &full_options());

    assert_eq!(document["components"].as_array().unwrap().len(), 21);
    assert_eq!(schema_errors(&document), Vec::<String>::new());
}

#[test]
fn a_stamped_document_passes_the_official_schema() {
    let options = BomOptions::stamped("app").unwrap();

    let errors = schema_errors(&document(&every_family(), &options));

    assert_eq!(errors, Vec::<String>::new());
}

/// Guards the guard: a validator that accepted everything would pass the tests above.
#[test]
fn the_schema_rejects_a_document_it_should_reject() {
    let valid = document(&every_family(), &full_options());

    let mut wrong_enum = valid.clone();
    wrong_enum["components"][0]["cryptoProperties"]["assetType"] = "nonsense".into();
    assert_ne!(schema_errors(&wrong_enum), Vec::<String>::new());

    let mut wrong_format = valid.clone();
    wrong_format["metadata"]["timestamp"] = "yesterday".into();
    assert_ne!(schema_errors(&wrong_format), Vec::<String>::new());

    let mut wrong_reference = valid.clone();
    wrong_reference["signature"] = "not a signature object".into();
    assert_ne!(schema_errors(&wrong_reference), Vec::<String>::new());

    let mut extra_field = valid;
    extra_field["metadata"]["component"]["shorline"] = true.into();
    assert_ne!(schema_errors(&extra_field), Vec::<String>::new());
}
