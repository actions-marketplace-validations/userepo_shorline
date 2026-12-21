//! The CBOM writer's documents against the official CycloneDX 1.6 JSON schema.
//!
//! The schema files under `schema/` are vendored, so the tests need no network.

#![allow(clippy::unwrap_used, reason = "test crate")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use shorline_cbom::{BomOptions, write_cyclonedx_json};
use shorline_core::{
    Algorithm, Confidence, Digest, Finding, FindingKind, Function, Kdf, KeyDerivation, Library,
    LineNumber, Location, Mode, Padding, Parameters, Primitive, RuleId, walk,
};
use shorline_java::{
    Analyzer, ClassFiles, GradleAnalyzer, GradleFile, MavenAnalyzer, Pom, is_gradle_file, is_pom,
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
///
/// 52 assets: 50 families, a free-form name, and a call with no algorithm.
fn every_family() -> Vec<Finding> {
    let plain = Parameters::default;
    let bits = |bits| Parameters::default().with_key_size(bits);
    let curve = |name: &str| Parameters::default().with_curve(name);
    let over = |hash| Parameters::default().with_digest(Digest::new(hash));
    let mut findings = vec![
        finding(1, Algorithm::Rsa, bits(2048)),
        finding(2, Algorithm::Dsa, bits(1024)),
        finding(3, Algorithm::Ecdsa, curve("secp256r1")),
        finding(4, Algorithm::EdDsa, curve("Ed25519")),
        finding(5, Algorithm::Dh, bits(2048)),
        finding(6, Algorithm::Ecdh, curve("secp256r1").with_key_size(256)),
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
        finding(20, Algorithm::Other("TWOFISH".to_owned()), plain()),
        finding(21, Algorithm::Ec, curve("secp384r1")),
        finding(22, Algorithm::Rc2, bits(40)),
        finding(23, Algorithm::Poly1305, plain()),
        finding(24, Algorithm::ElGamal, plain()),
        finding(25, Algorithm::Sm2, plain()),
        finding(26, Algorithm::Ecnr, plain()),
        finding(27, Algorithm::Mqv, bits(2048)),
        finding(28, Algorithm::Ecmqv, curve("secp256r1")),
        finding(29, Algorithm::Ecies, curve("secp256r1")),
        finding(30, Algorithm::Dhies, bits(2048)),
        finding(31, Algorithm::Hkdf, over(Algorithm::Sha2)),
        finding(32, Algorithm::Kdf1, over(Algorithm::Sha1)),
        finding(33, Algorithm::Kdf2, over(Algorithm::Sha1)),
        finding(34, Algorithm::ConcatKdf, over(Algorithm::Sha2)),
        finding(35, Algorithm::X942Kdf, over(Algorithm::Sha1)),
        finding(36, Algorithm::Pbkdf1, over(Algorithm::Md5)),
        finding(37, Algorithm::Pbkdf2, over(Algorithm::Sha1)),
        finding(38, Algorithm::Pkcs12Kdf, over(Algorithm::Sha1)),
        finding(39, Algorithm::EvpBytesToKey, plain()),
        finding(40, Algorithm::Argon2, plain()),
        finding(41, Algorithm::Scrypt, plain()),
        finding(42, Algorithm::Bcrypt, plain()),
        finding(43, Algorithm::Mgf1, over(Algorithm::Sha1)),
        finding(44, Algorithm::Blowfish, bits(128)),
        finding(45, Algorithm::Cast5, plain()),
        finding(46, Algorithm::Idea, plain()),
        finding(47, Algorithm::Skipjack, plain()),
        finding(48, Algorithm::Tea, plain()),
        finding(49, Algorithm::Xtea, plain()),
        finding(50, Algorithm::Rc5, plain()),
        finding(51, Algorithm::Xdh, curve("X25519")),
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

/// One finding for every value of every enumeration the writer maps to CycloneDX's.
///
/// 38 assets: 11 primitives, 13 modes, 8 paddings, a signature over SHA-1, a
/// key from a password, SHA-512 cut to 224 and to 256 bits, key agreement
/// through a KDF, and integrated encryption with a block cipher.
fn every_value() -> Vec<Finding> {
    let mut line = 0;
    let mut aes = |parameters: Parameters| {
        line += 1;
        finding(line, Algorithm::Aes, parameters)
    };
    let mut findings = Vec::new();
    for primitive in Primitive::ALL {
        findings.push(
            aes(Parameters::default())
                .with_primitive(primitive)
                .with_functions(Function::ALL)
                .with_symbol("Cipher.getInstance"),
        );
    }
    for mode in [
        Mode::Cbc,
        Mode::Ecb,
        Mode::Ccm,
        Mode::Gcm,
        Mode::Cfb,
        Mode::Ofb,
        Mode::Ctr,
        Mode::Eax,
        Mode::Ocb,
        Mode::GcmSiv,
        Mode::Cmac,
        Mode::Gmac,
        Mode::Other("CTS".to_owned()),
    ] {
        findings.push(aes(Parameters::default().with_mode(mode)));
    }
    for padding in [
        Padding::NoPadding,
        Padding::Pkcs1,
        Padding::Oaep,
        Padding::Pkcs5,
        Padding::Pkcs7,
        Padding::Pss,
        Padding::X931,
        Padding::Other("ISO10126Padding".to_owned()),
    ] {
        findings.push(aes(Parameters::default().with_padding(padding)));
    }
    let sha1 = Parameters::default().with_digest(Digest::new(Algorithm::Sha1));
    findings.push(finding(90, Algorithm::Rsa, sha1).with_primitive(Primitive::Signature));
    let pbe = Parameters::default()
        .with_key_size(256)
        .with_digest(Digest::new(Algorithm::Sha2).with_bits(256))
        .with_derivation(KeyDerivation::Pbkdf2);
    findings.push(finding(91, Algorithm::Aes, pbe));
    for bits in [224, 256] {
        let truncated = Parameters::default()
            .with_key_size(bits)
            .with_truncated_from(512);
        findings.push(finding(92, Algorithm::Sha2, truncated));
    }
    let kdf = Parameters::default()
        .with_digest(Digest::new(Algorithm::Sha2).with_bits(256))
        .with_kdf(Kdf::X963);
    findings.push(finding(93, Algorithm::Ecdh, kdf.clone()));
    let with_cipher = kdf.with_cipher(Algorithm::Aes).with_mode(Mode::Cbc);
    findings.push(finding(94, Algorithm::Ecies, with_cipher));
    findings
}

fn full_options() -> BomOptions {
    BomOptions::default()
        .with_component_name("payments-service")
        .with_component_version("4.2.0")
        .with_serial_number("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79")
        .with_timestamp("2026-12-03T10:00:00Z")
}

#[test]
fn an_empty_document_passes_the_official_schema() {
    let errors = schema_errors(&document(&[], &BomOptions::default()));

    assert_eq!(errors, Vec::<String>::new());
}

#[test]
fn a_document_with_every_family_passes_the_official_schema() {
    let document = document(&every_family(), &full_options());

    assert_eq!(document["components"].as_array().unwrap().len(), 52);
    assert_eq!(schema_errors(&document), Vec::<String>::new());
}

#[test]
fn a_document_with_every_value_the_writer_maps_passes_the_official_schema() {
    let document = document(&every_value(), &full_options());

    assert_eq!(document["components"].as_array().unwrap().len(), 38);
    assert_eq!(schema_errors(&document), Vec::<String>::new());
}

/// The whole path: Java source, the rules, the writer, the official schema.
#[test]
fn the_document_for_the_java_fixtures_passes_the_official_schema() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../shorline-java/tests/fixtures");
    let analyzer = Analyzer::new().unwrap();
    let mut findings = Vec::new();
    let files = walk(&root).unwrap().files;
    let class_files: ClassFiles = files
        .iter()
        .filter_map(|file| analyzer.class_file(file, || fs::read(root.join(file))))
        .collect();
    for file in files {
        let source = fs::read(root.join(&file)).unwrap();
        findings.extend(
            analyzer
                .scan(&file, &source, &class_files)
                .unwrap()
                .findings,
        );
    }
    for rule in analyzer.rule_ids() {
        assert!(
            findings.iter().any(|finding| &finding.rule_id == rule),
            "no fixture exercises {rule}"
        );
    }

    let document = document(&findings, &full_options());

    assert_eq!(schema_errors(&document), Vec::<String>::new());
    let components = document["components"].as_array().unwrap();
    for name in [
        "SHA256withRSA",
        "AES-GCM",
        "RSA-OAEP",
        "HMAC-SHA256",
        "PBEWithMD5AndDES",
        "AES-EAX",
        "AES-CMAC",
        "Poly1305",
        "SHA-512/256",
        "RSA-3072",
        "EC-secp256r1",
        "RSA-PSS",
        "SHA256withRSA-PSS",
        "AES-GMAC",
        "ElGamal",
        "SM2",
        "EC-secp256k1",
        "SM2withSM3",
        "SM2withSHA256",
        "ECMQV",
        "ECNR",
        "X25519",
        "XDH",
        "3DES-RFC3217",
        "ECIES",
        "DHIES",
        "unknown",
        "AES key, 128 bits",
        "HMAC-SHA256 key",
        "3DES key, 192 bits",
        "unknown key",
        "TLS 1.1",
        "SSL",
        "unknown protocol",
        "PBKDF2-HMAC-SHA1",
        "EVP_BytesToKey-MD5",
        "HKDF-SHA256",
        "bcrypt",
        "MGF1-SHA1",
    ] {
        assert!(
            components.iter().any(|component| component["name"] == name),
            "no component named {name}"
        );
    }
}

/// Libraries at a version, at none, and at a range, beside algorithms.
#[test]
fn a_document_with_libraries_passes_the_official_schema() {
    let library = |version: Option<&str>, scope: &str| {
        let library = Library::maven("org.bouncycastle", "bcprov-jdk18on")
            .with_scope(scope)
            .with_description("BouncyCastle: general-purpose provider");
        let library = match version {
            Some(version) => library.with_version(version),
            None => library,
        };
        let location = Location::new("app/pom.xml").with_line(LineNumber::new(7).unwrap());
        Finding::new(
            RuleId::new("java/maven/dependency"),
            FindingKind::Dependency,
            location,
            Confidence::Low,
        )
        .with_symbol(library.to_string())
        .with_library(library)
    };
    let mut findings = every_family();
    findings.push(library(Some("1.86"), "compile"));
    findings.push(library(Some("1.86"), "test"));
    findings.push(library(None, "compile"));
    findings.push(library(Some("[1.78,2.0)"), "provided"));
    findings.push(library(Some("${bc.version}"), "compile"));

    let document = document(&findings, &full_options());

    assert_eq!(document["components"].as_array().unwrap().len(), 52 + 4);
    assert_eq!(schema_errors(&document), Vec::<String>::new());
}

/// The whole path for build files: every Maven fixture tree, the library
/// table, the writer, the official schema.
#[test]
fn the_document_for_the_maven_fixtures_passes_the_official_schema() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../shorline-java/tests/maven");
    // Each tree, `<form>/<match or no-match>`, is a scan of its own; one
    // document holds them all.
    let mut trees: BTreeMap<PathBuf, Vec<Pom>> = BTreeMap::new();
    for file in walk(&root).unwrap().files {
        assert!(is_pom(&file), "{}", file.display());
        let tree: PathBuf = file.components().take(2).collect();
        let relative = file.strip_prefix(&tree).unwrap();
        let pom = Pom::parse(relative, &fs::read(root.join(&file)).unwrap()).unwrap();
        trees.entry(tree).or_default().push(pom);
    }
    let analyzer = MavenAnalyzer::new().unwrap();
    let findings: Vec<Finding> = trees
        .values()
        .flat_map(|poms| analyzer.findings(poms))
        .collect();
    assert_eq!(trees.len(), 14);

    let document = document(&findings, &full_options());

    assert_eq!(schema_errors(&document), Vec::<String>::new());
    let components = document["components"].as_array().unwrap();
    assert!(
        components.iter().any(|component| component["bom-ref"]
            == "pkg:maven/org.bouncycastle/bcpkix-jdk18on@%5B1.78%2C2.0%29"),
        "{components:?}"
    );
}

/// The same for Gradle: every fixture tree of build scripts, catalogs and
/// lockfiles.
#[test]
fn the_document_for_the_gradle_fixtures_passes_the_official_schema() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../shorline-java/tests/gradle");
    let analyzer = GradleAnalyzer::new().unwrap();
    let mut trees: BTreeMap<PathBuf, Vec<GradleFile>> = BTreeMap::new();
    // The trees also hold files a scan leaves alone, such as
    // `buildscript-gradle.lockfile`.
    for file in walk(&root).unwrap().files {
        let tree: PathBuf = file.components().take(2).collect();
        let relative = file.strip_prefix(&tree).unwrap();
        if is_gradle_file(relative) {
            let read = analyzer
                .read(relative, &fs::read(root.join(&file)).unwrap())
                .unwrap();
            trees.entry(tree).or_default().push(read);
        }
    }
    let findings: Vec<Finding> = trees
        .values()
        .flat_map(|files| analyzer.findings(files))
        .collect();
    assert_eq!(trees.len(), 12);

    let document = document(&findings, &full_options());

    assert_eq!(schema_errors(&document), Vec::<String>::new());
    let components = document["components"].as_array().unwrap();
    let bcprov = components
        .iter()
        .find(|component| component["bom-ref"] == "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78")
        .unwrap();
    let scopes: Vec<&str> = bcprov["properties"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|property| property["name"] == "shorline:scope")
        .map(|property| property["value"].as_str().unwrap())
        .collect();
    for scope in [
        "api",
        "compileClasspath",
        "implementation",
        "runtimeClasspath",
    ] {
        assert!(scopes.contains(&scope), "{scopes:?}");
    }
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
