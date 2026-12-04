//! The CBOM writer's documents for hand-built findings.

#![allow(clippy::unwrap_used, reason = "test crate")]

use shorline_cbom::{BomOptions, WriteError, write_cyclonedx_json};
use shorline_core::{
    Algorithm, Confidence, Finding, FindingKind, LineNumber, Location, Parameters, RuleId,
};

fn finding(rule: &str, path: &str, line: u32, algorithm: Option<Algorithm>) -> Finding {
    let location = Location::new(path).with_line(LineNumber::new(line).unwrap());
    let finding = Finding::new(
        RuleId::new(rule),
        FindingKind::SourceCall,
        location,
        Confidence::High,
    );
    if let Some(algorithm) = algorithm {
        finding.with_algorithm(algorithm)
    } else {
        finding
    }
}

/// The document as text, with this crate's version masked so a release does not churn snapshots.
fn render(findings: &[Finding], options: &BomOptions) -> String {
    let mut out = Vec::new();
    write_cyclonedx_json(findings, options, &mut out).unwrap();
    String::from_utf8(out)
        .unwrap()
        .replace(env!("CARGO_PKG_VERSION"), "[version]")
}

#[test]
fn an_empty_scan_is_a_valid_minimal_document() {
    insta::assert_snapshot!(render(&[], &BomOptions::default()));
}

#[test]
fn findings_group_by_algorithm_variant() {
    let rsa = Parameters::default().with_key_size(2048);
    let p256 = Parameters::default().with_curve("secp256r1");
    let findings = [
        finding(
            "java/jca/signature-get-instance",
            "src/Sign.java",
            12,
            Some(Algorithm::Ecdsa),
        )
        .with_parameters(p256),
        finding(
            "java/jca/key-pair-generator-get-instance",
            "src/Keys.java",
            30,
            Some(Algorithm::Rsa),
        )
        .with_parameters(rsa.clone()),
        finding(
            "java/jca/cipher-get-instance",
            "src/Crypt.java",
            8,
            Some(Algorithm::Rsa),
        )
        .with_parameters(rsa.clone()),
        // Seen twice at the same place: one occurrence.
        finding(
            "java/jca/cipher-get-instance",
            "src/Crypt.java",
            8,
            Some(Algorithm::Rsa),
        )
        .with_parameters(rsa),
        finding(
            "java/jca/message-digest-get-instance",
            "src/Hash.java",
            5,
            Some(Algorithm::Sha1),
        ),
        finding(
            "java/jca/cipher-get-instance",
            "src/Crypt.java",
            21,
            Some(Algorithm::Aes),
        )
        .with_parameters(Parameters::default().with_key_size(256)),
        finding("java/jca/cipher-get-instance", "src/Dynamic.java", 44, None)
            .with_snippet("Cipher.getInstance(transformation)"),
        finding(
            "java/jca/cipher-get-instance",
            "src/Legacy.java",
            3,
            Some(Algorithm::Other("Blowfish".to_owned())),
        ),
    ];
    let options = BomOptions {
        component_name: "payments-service".to_owned(),
        component_version: Some("4.2.0".to_owned()),
        serial_number: Some("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79".to_owned()),
        timestamp: Some("2026-12-03T10:00:00Z".to_owned()),
    };

    insta::assert_snapshot!(render(&findings, &options));
}

#[test]
fn a_bad_serial_number_is_refused() {
    let options = BomOptions {
        serial_number: Some("not-a-urn".to_owned()),
        ..BomOptions::default()
    };

    let error = write_cyclonedx_json(&[], &options, Vec::new()).unwrap_err();

    assert!(
        matches!(
            error,
            WriteError::InvalidOption {
                option: "serial number",
                ..
            }
        ),
        "{error}"
    );
}

#[test]
fn a_bad_timestamp_is_refused() {
    let options = BomOptions {
        timestamp: Some("yesterday".to_owned()),
        ..BomOptions::default()
    };

    let error = write_cyclonedx_json(&[], &options, Vec::new()).unwrap_err();

    assert!(
        matches!(
            error,
            WriteError::InvalidOption {
                option: "timestamp",
                ..
            }
        ),
        "{error}"
    );
}

#[test]
fn a_finding_kind_the_writer_does_not_know_is_refused() {
    let location = Location::new("pom.xml");
    let dependency = Finding::new(
        RuleId::new("java/deps/bouncycastle"),
        FindingKind::Dependency,
        location,
        Confidence::Low,
    );

    let error =
        write_cyclonedx_json(&[dependency], &BomOptions::default(), Vec::new()).unwrap_err();

    assert_eq!(
        error.to_string(),
        "unsupported finding kind `dependency` from rule java/deps/bouncycastle"
    );
}

#[test]
fn stamped_options_carry_a_serial_number_and_a_timestamp() {
    let options = BomOptions::stamped("app").unwrap();

    let document = render(&[], &options);

    assert!(
        document.contains("\"serialNumber\": \"urn:uuid:"),
        "{document}"
    );
    assert!(document.contains("\"timestamp\": \""), "{document}");
}
