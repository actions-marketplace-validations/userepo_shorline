//! The CBOM writer's documents for hand-built findings.

#![allow(clippy::unwrap_used, reason = "test crate")]

use std::collections::BTreeSet;

use serde_json::{Value, json};
use shorline_cbom::{BomOptions, WriteError, asset_name, write_cyclonedx_json};
use shorline_core::{
    Algorithm, Confidence, Digest, Finding, FindingKind, Function, Library, LineNumber, Location,
    Mode, Padding, Parameters, Policy, Primitive, Protocol, RuleId,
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

/// The components of the document written for `findings`.
fn components(findings: &[Finding], options: &BomOptions) -> Vec<Value> {
    let document: Value = serde_json::from_str(&render(findings, options)).unwrap();
    document
        .get("components")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

/// The one component written for `findings`.
fn component(findings: &[Finding]) -> Value {
    let mut components = components(findings, &BomOptions::default());
    assert_eq!(components.len(), 1, "{components:?}");
    components.remove(0)
}

/// The values of every property called `name`, in document order.
fn property(component: &Value, name: &str) -> Vec<String> {
    let text = |property: &Value, field: &str| {
        property
            .get(field)
            .and_then(Value::as_str)
            .unwrap()
            .to_owned()
    };
    component
        .get("properties")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .filter(|property| text(property, "name") == name)
        .map(|property| text(property, "value"))
        .collect()
}

fn sha256() -> Digest {
    Digest::new(Algorithm::Sha2).with_bits(256)
}

#[test]
fn an_empty_scan_is_a_valid_minimal_document() {
    insta::assert_snapshot!(render(&[], &BomOptions::default()));
}

#[test]
fn findings_group_into_one_component_per_asset() {
    let signing = [Function::Sign, Function::Verify];
    let ciphering = [Function::Encrypt, Function::Decrypt];
    let aes_256_gcm = || {
        finding("java/jca/cipher", "src/Crypt.java", 8, Some(Algorithm::Aes))
            .with_parameters(
                Parameters::default()
                    .with_key_size(256)
                    .with_mode(Mode::Gcm),
            )
            .with_functions(ciphering)
            .with_symbol("Cipher.getInstance")
            .with_snippet("Cipher.getInstance(\"AES_256/GCM/NoPadding\")")
    };
    let findings = [
        finding(
            "java/jca/signature",
            "src/Sign.java",
            12,
            Some(Algorithm::Ecdsa),
        )
        .with_parameters(Parameters::default().with_digest(sha256()))
        .with_primitive(Primitive::Signature)
        .with_functions(signing)
        .with_symbol("Signature.getInstance")
        .with_snippet("Signature.getInstance(\"SHA256withECDSA\")"),
        finding(
            "java/jca/key-pair-generator",
            "src/Keys.java",
            30,
            Some(Algorithm::Rsa),
        )
        .with_functions([Function::Keygen])
        .with_symbol("KeyPairGenerator.getInstance")
        .with_snippet("KeyPairGenerator.getInstance(\"RSA\")"),
        // The same asset as the key pair above, seen through another rule.
        finding(
            "java/jca/key-factory",
            "src/Keys.java",
            41,
            Some(Algorithm::Rsa),
        )
        .with_symbol("KeyFactory.getInstance")
        .with_snippet("KeyFactory.getInstance(\"RSA\")"),
        // RSA again, put to another use: a component of its own.
        finding(
            "java/jca/signature",
            "src/Sign.java",
            20,
            Some(Algorithm::Rsa),
        )
        .with_primitive(Primitive::Signature)
        .with_functions(signing)
        .with_symbol("Signature.getInstance")
        .with_snippet("Signature.getInstance(\"NONEwithRSA\")"),
        aes_256_gcm(),
        // Seen twice at the same place: one occurrence.
        aes_256_gcm(),
        finding(
            "java/jca/message-digest",
            "src/Hash.java",
            5,
            Some(Algorithm::Sha1),
        )
        .with_primitive(Primitive::Hash)
        .with_functions([Function::Digest])
        .with_symbol("MessageDigest.getInstance")
        .with_snippet("MessageDigest.getInstance(\"SHA-1\")"),
        Finding::new(
            RuleId::new("java/jca/cipher"),
            FindingKind::SourceCall,
            Location::new("src/Dynamic.java").with_line(LineNumber::new(44).unwrap()),
            Confidence::Medium,
        )
        .with_functions(ciphering)
        .with_symbol("Cipher.getInstance")
        .with_snippet("Cipher.getInstance(transformation)"),
        finding(
            "java/jca/cipher",
            "src/Legacy.java",
            3,
            Some(Algorithm::Other("TWOFISH/CBC/PKCS5PADDING".to_owned())),
        )
        .with_functions(ciphering)
        .with_symbol("Cipher.getInstance")
        .with_snippet("Cipher.getInstance(\"Twofish/CBC/PKCS5Padding\")"),
    ];
    let options = BomOptions::default()
        .with_component_name("payments-service")
        .with_component_version("4.2.0")
        .with_serial_number("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79")
        .with_timestamp("2026-12-03T10:00:00Z");

    insta::assert_snapshot!(render(&findings, &options));
}

#[test]
fn a_quantum_vulnerable_asset_carries_its_verdict_and_the_transition_dates() {
    let rsa = finding("java/jca/cipher", "A.java", 1, Some(Algorithm::Rsa));

    let component = component(&[rsa]);

    assert_eq!(
        component["properties"],
        json!([
            { "name": "shorline:verdict", "value": "quantum-vulnerable" },
            {
                "name": "shorline:nist-transition",
                "value": "deprecated after 2030, disallowed after 2035 (NIST IR 8547)"
            },
            { "name": "shorline:confidence", "value": "high" },
            { "name": "shorline:rule", "value": "java/jca/cipher" },
        ])
    );
}

#[test]
fn dsa_carries_what_nist_says_of_it_not_the_common_dates() {
    let dsa = finding("java/jca/signature", "A.java", 1, Some(Algorithm::Dsa));

    let component = component(&[dsa]);

    assert_eq!(
        property(&component, "shorline:verdict"),
        ["quantum-vulnerable"]
    );
    assert_eq!(
        property(&component, "shorline:nist-transition"),
        ["no longer approved for new signatures (FIPS 186-5)"]
    );
}

#[test]
fn a_way_of_using_rsa_that_nist_no_longer_approves_carries_its_own_text() {
    for (padding, name, text) in [
        (
            Padding::X931,
            "RSA-X9.31",
            "no longer approved for new signatures (FIPS 186-5)",
        ),
        (
            Padding::Pkcs1,
            "RSA-PKCS1",
            "no longer approved for key transport (SP 800-131A)",
        ),
        (
            Padding::Oaep,
            "RSA-OAEP",
            "deprecated after 2030, disallowed after 2035 (NIST IR 8547)",
        ),
    ] {
        let rsa = finding("r", "A.java", 1, Some(Algorithm::Rsa))
            .with_parameters(Parameters::default().with_padding(padding));
        let component = component(&[rsa]);
        assert_eq!(component["name"], name);
        assert_eq!(
            property(&component, "shorline:verdict"),
            ["quantum-vulnerable"]
        );
        assert_eq!(property(&component, "shorline:nist-transition"), [text]);
    }
}

#[test]
fn an_algorithm_nist_does_not_approve_carries_no_dates() {
    let elgamal = finding("java/jca/cipher", "A.java", 1, Some(Algorithm::ElGamal));

    let component = component(&[elgamal]);

    assert_eq!(
        property(&component, "shorline:verdict"),
        ["quantum-vulnerable"]
    );
    assert_eq!(
        property(&component, "shorline:nist-transition"),
        ["not among the quantum-vulnerable algorithms NIST approves (NIST IR 8547)"]
    );
}

#[test]
fn only_a_quantum_vulnerable_asset_carries_transition_dates() {
    for (algorithm, verdict) in [
        (Some(Algorithm::Aes), "fine"),
        (Some(Algorithm::Md5), "weak-now"),
        (None, "unknown"),
    ] {
        let component = component(&[finding("r", "A.java", 1, algorithm)]);
        assert_eq!(property(&component, "shorline:verdict"), [verdict]);
        assert_eq!(
            property(&component, "shorline:nist-transition"),
            Vec::<String>::new(),
            "{verdict}"
        );
    }
}

#[test]
fn only_a_fine_algorithm_over_sha1_carries_the_note() {
    let over = |algorithm, hash| {
        finding("r", "A.java", 1, Some(algorithm))
            .with_parameters(Parameters::default().with_digest(Digest::new(hash)))
    };
    let hmac = component(&[over(Algorithm::Hmac, Algorithm::Sha1)]);
    assert_eq!(
        hmac["properties"],
        json!([
            { "name": "shorline:verdict", "value": "fine" },
            {
                "name": "shorline:nist-note",
                "value": "NIST retires SHA-1 by the end of 2030."
            },
            { "name": "shorline:confidence", "value": "high" },
            { "name": "shorline:rule", "value": "r" },
        ])
    );

    let mut key = over(Algorithm::Hmac, Algorithm::Sha1);
    key.kind = FindingKind::KeyMaterial;
    for (other, verdict) in [
        (over(Algorithm::Hmac, Algorithm::Sha2), "fine"),
        (over(Algorithm::Rsa, Algorithm::Sha1), "weak-now"),
        // The call that uses the key carries the note.
        (key, "fine"),
    ] {
        let component = component(&[other]);
        assert_eq!(property(&component, "shorline:verdict"), [verdict]);
        assert_eq!(
            property(&component, "shorline:nist-note"),
            Vec::<String>::new(),
            "{component}"
        );
    }
}

#[test]
fn the_verdict_follows_the_policy_in_the_options() {
    let rsa = finding("r", "A.java", 1, Some(Algorithm::Rsa))
        .with_parameters(Parameters::default().with_key_size(2048));
    let strict = BomOptions::default().with_policy(Policy::default().with_min_modulus_bits(3072));

    let by_default = components(std::slice::from_ref(&rsa), &BomOptions::default());
    let strictly = components(&[rsa], &strict);

    assert_eq!(
        property(&by_default[0], "shorline:verdict"),
        ["quantum-vulnerable"]
    );
    assert_eq!(property(&strictly[0], "shorline:verdict"), ["weak-now"]);
}

#[test]
fn a_signature_over_a_broken_hash_is_weak_now() {
    let sha1_with_rsa = finding("r", "A.java", 1, Some(Algorithm::Rsa))
        .with_parameters(Parameters::default().with_digest(Digest::new(Algorithm::Sha1)))
        .with_primitive(Primitive::Signature);

    let component = component(&[sha1_with_rsa]);

    assert_eq!(component["name"], "SHA1withRSA");
    assert_eq!(property(&component, "shorline:verdict"), ["weak-now"]);
}

#[test]
fn an_asset_records_its_highest_confidence_and_each_rule_once() {
    let at = |confidence, rule, path, line| {
        let mut finding = finding(rule, path, line, Some(Algorithm::Aes));
        finding.confidence = confidence;
        finding
    };
    let findings = [
        at(Confidence::Low, "java/jca/key-generator", "A.java", 1),
        at(Confidence::High, "java/jca/mac", "B.java", 2),
        at(Confidence::Medium, "java/jca/cipher", "C.java", 3),
        at(Confidence::Low, "java/jca/cipher", "D.java", 4),
        at(Confidence::Default, "java/jca/cipher", "E.java", 5),
    ];

    let component = component(&findings);

    assert_eq!(property(&component, "shorline:confidence"), ["high"]);
    for (weaker, expected) in [
        (Confidence::Default, "default"),
        (Confidence::Medium, "medium"),
        (Confidence::Low, "low"),
    ] {
        let others = [
            at(Confidence::Low, "java/jca/cipher", "A.java", 1),
            at(weaker, "java/jca/cipher", "B.java", 2),
            at(Confidence::Low, "java/jca/cipher", "C.java", 3),
        ];
        let component = self::component(&others);
        assert_eq!(property(&component, "shorline:confidence"), [expected]);
    }
    assert_eq!(
        property(&component, "shorline:rule"),
        ["java/jca/cipher", "java/jca/key-generator", "java/jca/mac"]
    );
    assert_eq!(
        component["evidence"]["occurrences"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
}

#[test]
fn a_call_and_a_name_constant_of_one_algorithm_are_one_asset() {
    let mut call = finding("java/jca/cipher", "A.java", 7, Some(Algorithm::Aes))
        .with_symbol("Cipher.getInstance")
        .with_snippet("Cipher.getInstance(\"AES\")");
    call.confidence = Confidence::Medium;
    let constant = Finding::new(
        RuleId::new("java/name-constant"),
        FindingKind::NameConstant,
        Location::new("B.java").with_line(LineNumber::new(3).unwrap()),
        Confidence::Low,
    )
    .with_algorithm(Algorithm::Aes)
    .with_symbol("Names.CIPHER")
    .with_snippet("static final String CIPHER = \"AES\";");

    let component = component(&[constant, call]);

    assert_eq!(property(&component, "shorline:confidence"), ["medium"]);
    assert_eq!(
        property(&component, "shorline:rule"),
        ["java/jca/cipher", "java/name-constant"]
    );
    let symbols: Vec<&str> = component["evidence"]["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|occurrence| occurrence["symbol"].as_str().unwrap())
        .collect();
    assert_eq!(symbols, ["Cipher.getInstance", "Names.CIPHER"]);
}

#[test]
fn an_asset_lists_what_any_of_its_findings_can_do() {
    let aes = |line, functions: &[Function]| {
        finding("r", "A.java", line, Some(Algorithm::Aes)).with_functions(functions.to_vec())
    };
    let findings = [
        aes(1, &[Function::Keygen]),
        aes(2, &[Function::Encrypt, Function::Decrypt]),
        aes(3, &[Function::Encrypt]),
        aes(4, &[]),
    ];

    let component = component(&findings);

    assert_eq!(
        component["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"],
        json!(["keygen", "encrypt", "decrypt"])
    );
}

#[test]
fn an_asset_with_nothing_more_known_leaves_the_optional_fields_out() {
    let component = component(&[finding("r", "A.java", 1, Some(Algorithm::Aes))]);

    let properties = &component["cryptoProperties"]["algorithmProperties"];
    assert_eq!(properties["cryptoFunctions"], Value::Null);
    assert_eq!(properties["mode"], Value::Null);
    assert_eq!(properties["padding"], Value::Null);
    let occurrence = &component["evidence"]["occurrences"][0];
    assert_eq!(occurrence["symbol"], Value::Null);
    assert_eq!(occurrence["additionalContext"], Value::Null);
}

#[test]
fn each_truncated_sha2_is_its_own_asset_with_its_own_parameter_set() {
    let hash = |line, parameters| {
        finding(
            "java/jca/message-digest",
            "A.java",
            line,
            Some(Algorithm::Sha2),
        )
        .with_parameters(parameters)
    };
    let sized = |bits| Parameters::default().with_key_size(bits);
    let findings = [
        hash(1, sized(256).with_truncated_from(512)),
        hash(2, sized(224).with_truncated_from(512)),
        hash(3, sized(256)),
    ];

    let components = components(&findings, &BomOptions::default());

    let summary: Vec<(&str, &str, &str, Option<u64>)> = components
        .iter()
        .map(|component| {
            let properties = &component["cryptoProperties"]["algorithmProperties"];
            (
                component["bom-ref"].as_str().unwrap(),
                component["name"].as_str().unwrap(),
                properties["parameterSetIdentifier"].as_str().unwrap(),
                properties["nistQuantumSecurityLevel"].as_u64(),
            )
        })
        .collect();
    // The security level follows the digest length, as for SHA-224 and SHA-256.
    assert_eq!(
        summary,
        [
            ("crypto/algorithm/sha-256", "SHA-256", "256", Some(2)),
            (
                "crypto/algorithm/sha-512-224",
                "SHA-512/224",
                "512/224",
                None
            ),
            (
                "crypto/algorithm/sha-512-256",
                "SHA-512/256",
                "512/256",
                Some(2)
            ),
        ]
    );
}

#[test]
fn a_parameter_set_that_is_text_is_the_identifier() {
    let component = component(&[finding("r", "A.java", 1, Some(Algorithm::SlhDsa))
        .with_parameters(Parameters::default().with_parameter_set("SHAKE-192f"))]);

    assert_eq!(component["name"], "SLH-DSA-SHAKE-192f");
    assert_eq!(component["bom-ref"], "crypto/algorithm/slh-dsa-shake-192f");
    let properties = &component["cryptoProperties"]["algorithmProperties"];
    assert_eq!(properties["parameterSetIdentifier"], "SHAKE-192f");
    assert_eq!(properties["nistQuantumSecurityLevel"], 3);
}

#[test]
fn the_same_algorithm_put_to_two_uses_is_two_assets() {
    let findings = [
        finding(
            "java/jca/key-pair-generator",
            "A.java",
            1,
            Some(Algorithm::Rsa),
        ),
        finding("java/jca/signature", "A.java", 2, Some(Algorithm::Rsa))
            .with_primitive(Primitive::Signature),
    ];

    let components = components(&findings, &BomOptions::default());

    let summary: Vec<(&str, &str, &str)> = components
        .iter()
        .map(|component| {
            (
                component["bom-ref"].as_str().unwrap(),
                component["name"].as_str().unwrap(),
                component["cryptoProperties"]["algorithmProperties"]["primitive"]
                    .as_str()
                    .unwrap(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("crypto/algorithm/rsa", "RSA", "pke"),
            ("crypto/algorithm/rsa-signature", "RSA", "signature"),
        ]
    );
}

#[test]
fn a_reference_does_not_depend_on_what_else_was_found() {
    let signing = finding("java/jca/signature", "A.java", 2, Some(Algorithm::Rsa))
        .with_primitive(Primitive::Signature);
    let unresolved_mac = finding("java/jca/mac", "A.java", 3, None).with_primitive(Primitive::Mac);
    let sha256_with_rsa = finding("java/jca/signature", "A.java", 4, Some(Algorithm::Rsa))
        .with_parameters(Parameters::default().with_digest(sha256()))
        .with_primitive(Primitive::Signature);

    // Each alone, with no other asset to tell it apart from.
    let alone = |finding: Finding| {
        component(&[finding])["bom-ref"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    assert_eq!(alone(signing), "crypto/algorithm/rsa-signature");
    assert_eq!(alone(unresolved_mac), "crypto/algorithm/unknown-mac");
    // A use the name already says takes no suffix.
    assert_eq!(alone(sha256_with_rsa), "crypto/algorithm/sha256withrsa");
}

#[test]
fn a_primitive_no_one_named_is_unknown() {
    let ec = component(&[finding("r", "A.java", 1, Some(Algorithm::Ec))]);
    let unresolved = component(&[finding("r", "A.java", 1, None)]);

    for component in [ec, unresolved] {
        assert_eq!(
            component["cryptoProperties"]["algorithmProperties"]["primitive"],
            "unknown"
        );
    }
}

#[test]
fn integrated_encryption_leaves_out_the_mode_of_its_block_cipher() {
    let parameters = Parameters::default()
        .with_cipher(Algorithm::Aes)
        .with_mode(Mode::Cbc);
    let component =
        component(&[finding("r", "A.java", 1, Some(Algorithm::Ecies)).with_parameters(parameters)]);

    assert_eq!(component["name"], "ECIESwithAES-CBC");
    let properties = &component["cryptoProperties"]["algorithmProperties"];
    assert_eq!(properties["primitive"], "pke");
    assert_eq!(properties["mode"], Value::Null);
}

#[test]
fn mode_and_padding_take_the_values_cyclonedx_has_for_them() {
    let cipher = |mode: Mode, padding: Padding| {
        let parameters = Parameters::default().with_mode(mode).with_padding(padding);
        let component = component(&[
            finding("r", "A.java", 1, Some(Algorithm::Aes)).with_parameters(parameters)
        ]);
        let properties = &component["cryptoProperties"]["algorithmProperties"];
        (
            properties["mode"].as_str().unwrap().to_owned(),
            properties["padding"].as_str().unwrap().to_owned(),
        )
    };
    let pair = |mode: &str, padding: &str| (mode.to_owned(), padding.to_owned());

    assert_eq!(cipher(Mode::Cbc, Padding::Pkcs5), pair("cbc", "pkcs5"));
    assert_eq!(cipher(Mode::Ecb, Padding::Pkcs7), pair("ecb", "pkcs7"));
    assert_eq!(cipher(Mode::Gcm, Padding::NoPadding), pair("gcm", "raw"));
    assert_eq!(cipher(Mode::Ccm, Padding::Pkcs1), pair("ccm", "pkcs1v15"));
    assert_eq!(cipher(Mode::Cfb, Padding::Oaep), pair("cfb", "oaep"));
    assert_eq!(cipher(Mode::Ofb, Padding::Pss), pair("ofb", "other"));
    assert_eq!(cipher(Mode::Ofb, Padding::X931), pair("ofb", "other"));
    assert_eq!(
        cipher(Mode::Ctr, Padding::Other("ISO10126Padding".to_owned())),
        pair("ctr", "other")
    );
    assert_eq!(
        cipher(Mode::Other("CTS".to_owned()), Padding::NoPadding),
        pair("other", "raw")
    );
}

#[test]
fn an_occurrence_names_the_api_and_carries_the_source_text() {
    let signature = finding("r", "src/Sign.java", 12, Some(Algorithm::Ecdsa))
        .with_symbol("Signature.getInstance")
        .with_snippet("Signature.getInstance(\"SHA256withECDSA\")");

    let component = component(&[signature]);

    assert_eq!(
        component["evidence"]["occurrences"],
        json!([{
            "location": "src/Sign.java",
            "line": 12,
            "symbol": "Signature.getInstance",
            "additionalContext": "Signature.getInstance(\"SHA256withECDSA\")",
        }])
    );
}

#[test]
fn every_primitive_and_function_is_written_under_its_own_name() {
    for primitive in Primitive::ALL {
        let component =
            component(&[finding("r", "A.java", 1, Some(Algorithm::Aes)).with_primitive(primitive)]);
        assert_eq!(
            component["cryptoProperties"]["algorithmProperties"]["primitive"],
            primitive.as_str()
        );
    }
    let all: BTreeSet<Function> = Function::ALL.into_iter().collect();
    let component =
        component(&[finding("r", "A.java", 1, Some(Algorithm::Aes)).with_functions(all.clone())]);
    let written: Vec<&str> = all.iter().map(|function| function.as_str()).collect();
    assert_eq!(
        component["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"],
        json!(written)
    );
}

#[test]
fn a_bad_serial_number_is_refused() {
    let options = BomOptions::default().with_serial_number("not-a-urn");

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
    let options = BomOptions::default().with_timestamp("yesterday");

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

/// A dependency on `library`, declared in `path` at `line`.
fn dependency(path: &str, line: u32, library: Library) -> Finding {
    let location = Location::new(path).with_line(LineNumber::new(line).unwrap());
    let symbol = library.to_string();
    Finding::new(
        RuleId::new("java/maven/dependency"),
        FindingKind::Dependency,
        location,
        Confidence::Low,
    )
    .with_symbol(symbol)
    .with_library(library)
}

fn bcprov(version: Option<&str>, scope: &str) -> Library {
    let library = Library::maven("org.bouncycastle", "bcprov-jdk18on")
        .with_scope(scope)
        .with_description("BouncyCastle: general-purpose provider");
    match version {
        Some(version) => library.with_version(version),
        None => library,
    }
}

#[test]
fn a_library_is_a_component_named_by_its_package_url() {
    let findings = [
        dependency("app/pom.xml", 40, bcprov(Some("1.86"), "compile")),
        finding("java/jca/cipher", "src/Crypt.java", 8, Some(Algorithm::Aes)),
    ];

    insta::assert_snapshot!(render(&findings, &BomOptions::default()));
}

#[test]
fn declarations_of_one_library_at_one_version_are_one_component() {
    let findings = [
        dependency("b/pom.xml", 12, bcprov(Some("1.86"), "test")),
        dependency("a/pom.xml", 30, bcprov(Some("1.86"), "compile")),
        dependency("a/pom.xml", 30, bcprov(Some("1.86"), "compile")),
        dependency("c/pom.xml", 5, bcprov(Some("1.78"), "compile")),
        dependency("d/pom.xml", 9, bcprov(None, "provided")),
    ];

    let components = components(&findings, &BomOptions::default());

    let refs: Vec<&str> = components
        .iter()
        .map(|component| component["bom-ref"].as_str().unwrap())
        .collect();
    assert_eq!(
        refs,
        [
            "pkg:maven/org.bouncycastle/bcprov-jdk18on",
            "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78",
            "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.86",
        ]
    );
    let unversioned = &components[0];
    assert_eq!(unversioned.get("version"), None);
    assert_eq!(property(unversioned, "shorline:scope"), ["provided"]);
    let current = &components[2];
    assert_eq!(current["type"], "library");
    assert_eq!(current["group"], "org.bouncycastle");
    assert_eq!(current["name"], "bcprov-jdk18on");
    assert_eq!(current["version"], "1.86");
    assert_eq!(current["purl"], current["bom-ref"]);
    assert_eq!(
        current["description"],
        "BouncyCastle: general-purpose provider"
    );
    assert_eq!(property(current, "shorline:scope"), ["compile", "test"]);
    assert_eq!(property(current, "shorline:confidence"), ["low"]);
    assert_eq!(
        property(current, "shorline:rule"),
        ["java/maven/dependency"]
    );
    assert_eq!(property(current, "shorline:verdict"), Vec::<String>::new());
    let locations: Vec<&str> = current["evidence"]["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|occurrence| occurrence["location"].as_str().unwrap())
        .collect();
    assert_eq!(locations, ["a/pom.xml", "b/pom.xml"]);
}

#[test]
fn a_version_range_stays_one_valid_package_url() {
    let findings = [dependency(
        "pom.xml",
        3,
        bcprov(Some("[1.78,2.0)"), "compile"),
    )];

    let component = component(&findings);

    assert_eq!(
        component["bom-ref"],
        "pkg:maven/org.bouncycastle/bcprov-jdk18on@%5B1.78%2C2.0%29"
    );
    assert_eq!(component["version"], "[1.78,2.0)");
}

#[test]
fn a_dependency_finding_with_no_library_is_refused() {
    let location = Location::new("pom.xml");
    let dependency = Finding::new(
        RuleId::new("java/maven/dependency"),
        FindingKind::Dependency,
        location,
        Confidence::Low,
    );

    let error =
        write_cyclonedx_json(&[dependency], &BomOptions::default(), Vec::new()).unwrap_err();

    assert!(
        matches!(error, WriteError::MissingLibrary { .. }),
        "{error}"
    );
    assert_eq!(
        error.to_string(),
        "dependency finding from rule java/maven/dependency names no library"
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

#[test]
fn asset_name_is_the_name_of_the_component() {
    for algorithm in [
        Algorithm::Rsa,
        Algorithm::Other("EC\r\nP-256\tx\ry\nz".to_owned()),
    ] {
        let finding = finding("r", "A.java", 1, Some(algorithm));
        let written = component(std::slice::from_ref(&finding));
        assert_eq!(written["name"], asset_name(&finding).as_str());
    }
    assert_eq!(asset_name(&finding("r", "A.java", 1, None)), "unknown");
}

/// A key built from bytes for `algorithm`, of `bits` bits when given.
fn key(line: u32, algorithm: Option<Algorithm>, bits: Option<u32>) -> Finding {
    let mut key = finding("java/jca/secret-key-spec", "src/Keys.java", line, algorithm)
        .with_symbol("new SecretKeySpec");
    key.kind = FindingKind::KeyMaterial;
    match bits {
        Some(bits) => key.with_material_bits(bits),
        None => key,
    }
}

#[test]
fn keys_are_secret_key_components_by_algorithm_and_size() {
    let call = finding("java/jca/cipher", "src/Keys.java", 3, Some(Algorithm::Aes));
    let findings = [
        key(5, Some(Algorithm::Aes), Some(128)),
        key(9, Some(Algorithm::Aes), Some(128)),
        key(12, Some(Algorithm::Aes), Some(256)),
        key(15, Some(Algorithm::Aes), None),
        key(18, Some(Algorithm::Des), Some(64)),
        key(21, None, None),
        call,
    ];

    let components = components(&findings, &BomOptions::default());

    let summary: Vec<(&str, &str, Value, usize)> = components
        .iter()
        .map(|component| {
            (
                component["bom-ref"].as_str().unwrap(),
                component["name"].as_str().unwrap(),
                component["cryptoProperties"].clone(),
                component["evidence"]["occurrences"]
                    .as_array()
                    .unwrap()
                    .len(),
            )
        })
        .collect();
    let secret_key = |size: Option<u32>| {
        let mut properties = json!({ "type": "secret-key" });
        if let Some(size) = size {
            properties["size"] = json!(size);
        }
        json!({
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": properties,
        })
    };
    assert_eq!(
        summary,
        [
            // The call's algorithm is a component of its own, apart from the keys.
            (
                "crypto/algorithm/aes",
                "AES",
                json!({
                    "assetType": "algorithm",
                    "algorithmProperties": { "primitive": "block-cipher" },
                }),
                1
            ),
            ("crypto/key/aes", "AES key", secret_key(None), 1),
            (
                "crypto/key/aes-128-bits",
                "AES key, 128 bits",
                secret_key(Some(128)),
                2
            ),
            (
                "crypto/key/aes-256-bits",
                "AES key, 256 bits",
                secret_key(Some(256)),
                1
            ),
            (
                "crypto/key/des-64-bits",
                "DES key, 64 bits",
                secret_key(Some(64)),
                1
            ),
            ("crypto/key/unknown", "unknown key", secret_key(None), 1),
        ]
    );
    // A key has the verdict of the algorithm it is for.
    let verdicts: Vec<String> = components
        .iter()
        .flat_map(|component| property(component, "shorline:verdict"))
        .collect();
    assert_eq!(
        verdicts,
        ["fine", "fine", "fine", "fine", "weak-now", "unknown"]
    );
    let aes_128 = &components[2];
    assert_eq!(property(aes_128, "shorline:confidence"), ["high"]);
    assert_eq!(
        property(aes_128, "shorline:rule"),
        ["java/jca/secret-key-spec"]
    );
    assert_eq!(
        aes_128["evidence"]["occurrences"][0],
        json!({ "location": "src/Keys.java", "line": 5, "symbol": "new SecretKeySpec" })
    );
}

#[test]
fn every_asset_hangs_off_the_application_keys_too() {
    let findings = [key(5, Some(Algorithm::Aes), Some(128))];
    let document: Value = serde_json::from_str(&render(&findings, &BomOptions::default())).unwrap();
    assert_eq!(
        document["dependencies"],
        json!([{ "ref": "root-component", "dependsOn": ["crypto/key/aes-128-bits"] }])
    );
}

#[test]
fn the_reference_of_a_key_does_not_depend_on_the_other_keys() {
    // A name that holds a number, and a size that reads the same.
    let named = || {
        let mut key = key(1, Some(Algorithm::Aes), None);
        key.parameters = Parameters::default().with_key_size(128);
        key
    };
    let sized = || key(2, Some(Algorithm::Aes), Some(128));
    let refs = |findings: &[Finding]| -> Vec<String> {
        components(findings, &BomOptions::default())
            .iter()
            .map(|component| component["bom-ref"].as_str().unwrap().to_owned())
            .collect()
    };

    assert_eq!(refs(&[named()]), ["crypto/key/aes-128"]);
    assert_eq!(refs(&[sized()]), ["crypto/key/aes-128-bits"]);
    assert_eq!(
        refs(&[named(), sized()]),
        ["crypto/key/aes-128", "crypto/key/aes-128-bits"]
    );
}

#[test]
fn asset_name_names_a_key_as_its_component_does() {
    for key in [
        key(1, Some(Algorithm::Aes), Some(128)),
        key(1, Some(Algorithm::Hmac), None),
        key(1, None, Some(256)),
    ] {
        let written = component(std::slice::from_ref(&key));
        assert_eq!(written["name"], asset_name(&key).as_str());
    }
    assert_eq!(
        asset_name(&key(1, None, Some(256))),
        "unknown key, 256 bits"
    );
}

/// A call that selects `protocol`, or one whose name could not be read.
fn context(line: u32, protocol: Option<Protocol>) -> Finding {
    let mut context = finding("java/jsse/ssl-context", "src/Tls.java", line, None)
        .with_symbol("SSLContext.getInstance");
    context.kind = FindingKind::Protocol;
    context.protocol = protocol;
    context
}

#[test]
fn a_protocol_is_a_component_with_its_type_and_version() {
    let findings = [
        context(3, Some(Protocol::Tls11)),
        context(4, Some(Protocol::Tls11)),
        context(5, Some(Protocol::Tls)),
        context(6, Some(Protocol::Ssl)),
        context(7, Some(Protocol::Ssl3)),
        context(8, Some(Protocol::Dtls12)),
        context(9, Some(Protocol::Other("GMTLS".to_owned()))),
        context(10, None),
        // An algorithm that could not be read is another asset.
        finding("java/jca/cipher", "src/Tls.java", 11, None),
    ];

    let components = components(&findings, &BomOptions::default());

    let summary: Vec<(&str, &str, Value, String)> = components
        .iter()
        .map(|component| {
            (
                component["bom-ref"].as_str().unwrap(),
                component["name"].as_str().unwrap(),
                component["cryptoProperties"]["protocolProperties"].clone(),
                property(component, "shorline:verdict").concat(),
            )
        })
        .collect();
    let unknown = || "unknown".to_owned();
    let weak = || "weak-now".to_owned();
    assert_eq!(
        summary,
        [
            (
                "crypto/algorithm/unknown",
                "unknown",
                Value::Null,
                unknown()
            ),
            (
                "crypto/protocol/dtls-1-2",
                "DTLS 1.2",
                json!({ "type": "other", "version": "1.2" }),
                unknown()
            ),
            (
                "crypto/protocol/gmtls",
                "GMTLS",
                json!({ "type": "other" }),
                unknown()
            ),
            (
                "crypto/protocol/ssl",
                "SSL",
                json!({ "type": "tls" }),
                unknown()
            ),
            (
                "crypto/protocol/ssl-3-0",
                "SSL 3.0",
                json!({ "type": "other", "version": "3.0" }),
                weak()
            ),
            (
                "crypto/protocol/tls",
                "TLS",
                json!({ "type": "tls" }),
                unknown()
            ),
            (
                "crypto/protocol/tls-1-1",
                "TLS 1.1",
                json!({ "type": "tls", "version": "1.1" }),
                weak()
            ),
            (
                "crypto/protocol/unknown",
                "unknown protocol",
                json!({ "type": "unknown" }),
                unknown()
            ),
        ]
    );
}

#[test]
fn a_protocol_lists_every_call_that_selects_it() {
    let findings = [
        context(3, Some(Protocol::Tls11)),
        context(4, Some(Protocol::Tls11)),
    ];
    let retired = component(&findings);
    assert_eq!(retired["cryptoProperties"]["assetType"], "protocol");
    assert_eq!(
        property(&retired, "shorline:rule"),
        ["java/jsse/ssl-context"]
    );
    assert_eq!(
        retired["evidence"]["occurrences"],
        json!([
            { "location": "src/Tls.java", "line": 3, "symbol": "SSLContext.getInstance" },
            { "location": "src/Tls.java", "line": 4, "symbol": "SSLContext.getInstance" },
        ])
    );
    assert_eq!(asset_name(&findings[0]), "TLS 1.1");
    assert_eq!(asset_name(&context(5, None)), "unknown protocol");
}
