//! Names that JDK 25 and BouncyCastle 1.85 offer for public-key families,
//! weak ciphers and KEMs, each run through a scan in the call that takes it.

#![allow(clippy::unwrap_used, reason = "test crate")]

use std::fmt::Write as _;
use std::path::Path;

use shorline_core::{LineNumber, Policy, Primitive};
use shorline_java::Analyzer;

/// The API, the name as the provider registers it, the name a report
/// gives it, and its verdict.
const NAMES: [(&str, &str, &str, &str); 154] = [
    (
        "KeyAgreement",
        "DHUWITHSHA1CKDF",
        "DHwithSHA1CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHUWITHSHA1KDF",
        "DHwithSHA1KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHUWITHSHA224CKDF",
        "DHwithSHA224CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHUWITHSHA224KDF",
        "DHwithSHA224KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHUWITHSHA256CKDF",
        "DHwithSHA256CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHUWITHSHA256KDF",
        "DHwithSHA256KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHUWITHSHA384CKDF",
        "DHwithSHA384CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHUWITHSHA384KDF",
        "DHwithSHA384KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHUWITHSHA512CKDF",
        "DHwithSHA512CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHUWITHSHA512KDF",
        "DHwithSHA512KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHWITHSHA1KDF",
        "DHwithSHA1KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHWITHSHA224KDF",
        "DHwithSHA224KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHWITHSHA256KDF",
        "DHwithSHA256KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHWITHSHA384KDF",
        "DHwithSHA384KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "DHWITHSHA512KDF",
        "DHwithSHA512KDF",
        "quantum-vulnerable",
    ),
    ("KeyAgreement", "ECCDH", "ECDH", "quantum-vulnerable"),
    ("KeyAgreement", "ECCDHU", "ECDH", "quantum-vulnerable"),
    (
        "KeyAgreement",
        "ECCDHUWITHSHA1CKDF",
        "ECDHwithSHA1CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHUWITHSHA1KDF",
        "ECDHwithSHA1KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHUWITHSHA224CKDF",
        "ECDHwithSHA224CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHUWITHSHA224KDF",
        "ECDHwithSHA224KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHUWITHSHA256CKDF",
        "ECDHwithSHA256CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHUWITHSHA256KDF",
        "ECDHwithSHA256KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHUWITHSHA384CKDF",
        "ECDHwithSHA384CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHUWITHSHA384KDF",
        "ECDHwithSHA384KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHUWITHSHA512CKDF",
        "ECDHwithSHA512CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHUWITHSHA512KDF",
        "ECDHwithSHA512KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHWITHSHA1CKDF",
        "ECDHwithSHA1CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHWITHSHA1KDF",
        "ECDHwithSHA1KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHWITHSHA224KDF",
        "ECDHwithSHA224KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHWITHSHA256CKDF",
        "ECDHwithSHA256CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHWITHSHA256KDF",
        "ECDHwithSHA256KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHWITHSHA384CKDF",
        "ECDHwithSHA384CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHWITHSHA384KDF",
        "ECDHwithSHA384KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHWITHSHA512CKDF",
        "ECDHwithSHA512CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECCDHWITHSHA512KDF",
        "ECDHwithSHA512KDF",
        "quantum-vulnerable",
    ),
    ("KeyAgreement", "ECDHC", "ECDH", "quantum-vulnerable"),
    (
        "KeyAgreement",
        "ECDHWITHSHA1KDF",
        "ECDHwithSHA1KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECDHWITHSHA224KDF",
        "ECDHwithSHA224KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECDHWITHSHA256KDF",
        "ECDHwithSHA256KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECDHWITHSHA384KDF",
        "ECDHwithSHA384KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECDHWITHSHA512KDF",
        "ECDHwithSHA512KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECKAEGWITHRIPEMD160KDF",
        "ECDHwithRIPEMD160KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECKAEGWITHSHA1KDF",
        "ECDHwithSHA1KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECKAEGWITHSHA224KDF",
        "ECDHwithSHA224KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECKAEGWITHSHA256KDF",
        "ECDHwithSHA256KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECKAEGWITHSHA384KDF",
        "ECDHwithSHA384KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECKAEGWITHSHA512KDF",
        "ECDHwithSHA512KDF",
        "quantum-vulnerable",
    ),
    ("KeyAgreement", "ECMQV", "ECMQV", "quantum-vulnerable"),
    (
        "KeyAgreement",
        "ECMQVWITHSHA1CKDF",
        "ECMQVwithSHA1CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECMQVWITHSHA1KDF",
        "ECMQVwithSHA1KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECMQVWITHSHA224CKDF",
        "ECMQVwithSHA224CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECMQVWITHSHA224KDF",
        "ECMQVwithSHA224KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECMQVWITHSHA256CKDF",
        "ECMQVwithSHA256CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECMQVWITHSHA256KDF",
        "ECMQVwithSHA256KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECMQVWITHSHA384CKDF",
        "ECMQVwithSHA384CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECMQVWITHSHA384KDF",
        "ECMQVwithSHA384KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECMQVWITHSHA512CKDF",
        "ECMQVwithSHA512CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "ECMQVWITHSHA512KDF",
        "ECMQVwithSHA512KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "MQVWITHSHA1CKDF",
        "MQVwithSHA1CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "MQVWITHSHA1KDF",
        "MQVwithSHA1KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "MQVWITHSHA224CKDF",
        "MQVwithSHA224CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "MQVWITHSHA224KDF",
        "MQVwithSHA224KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "MQVWITHSHA256CKDF",
        "MQVwithSHA256CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "MQVWITHSHA256KDF",
        "MQVwithSHA256KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "MQVWITHSHA384CKDF",
        "MQVwithSHA384CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "MQVWITHSHA384KDF",
        "MQVwithSHA384KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "MQVWITHSHA512CKDF",
        "MQVwithSHA512CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "MQVWITHSHA512KDF",
        "MQVwithSHA512KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X25519UWITHSHA256KDF",
        "ECDHwithSHA256KDF-X25519",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X25519WITHSHA256CKDF",
        "ECDHwithSHA256CKDF-X25519",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X25519withSHA256HKDF",
        "ECDHwithSHA256HKDF-X25519",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X25519WITHSHA256KDF",
        "ECDHwithSHA256KDF-X25519",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X25519WITHSHA384CKDF",
        "ECDHwithSHA384CKDF-X25519",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X25519WITHSHA512CKDF",
        "ECDHwithSHA512CKDF-X25519",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X448UWITHSHA512KDF",
        "ECDHwithSHA512KDF-X448",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X448WITHSHA256CKDF",
        "ECDHwithSHA256CKDF-X448",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X448WITHSHA384CKDF",
        "ECDHwithSHA384CKDF-X448",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X448WITHSHA512CKDF",
        "ECDHwithSHA512CKDF-X448",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X448withSHA512HKDF",
        "ECDHwithSHA512HKDF-X448",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X448WITHSHA512KDF",
        "ECDHwithSHA512KDF-X448",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "XDHwithSHA256HKDF",
        "ECDHwithSHA256HKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "XDHwithSHA384HKDF",
        "ECDHwithSHA384HKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "XDHwithSHA512HKDF",
        "ECDHwithSHA512HKDF",
        "quantum-vulnerable",
    ),
    ("Cipher", "ARC4", "RC4", "weak-now"),
    ("Cipher", "DESEDERFC3211WRAP", "3DES-RFC3211", "weak-now"),
    ("Cipher", "DESEDERFC3217WRAP", "3DES-RFC3217", "weak-now"),
    ("Cipher", "DESedeWrap", "3DES-RFC3217", "weak-now"),
    ("Cipher", "DESRFC3211WRAP", "DES-RFC3211", "weak-now"),
    ("Cipher", "RC2WRAP", "RC2-RFC3217", "weak-now"),
    (
        "Cipher",
        "SM2WITHBLAKE2B",
        "SM2withBLAKE2B",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "SM2WITHBLAKE2S",
        "SM2withBLAKE2S",
        "quantum-vulnerable",
    ),
    ("Cipher", "SM2WITHMD5", "SM2withMD5", "quantum-vulnerable"),
    (
        "Cipher",
        "SM2WITHRIPEMD160",
        "SM2withRIPEMD160",
        "quantum-vulnerable",
    ),
    ("Cipher", "SM2WITHSHA1", "SM2withSHA1", "quantum-vulnerable"),
    (
        "Cipher",
        "SM2WITHSHA224",
        "SM2withSHA224",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "SM2WITHSHA256",
        "SM2withSHA256",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "SM2WITHSHA384",
        "SM2withSHA384",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "SM2WITHSHA512",
        "SM2withSHA512",
        "quantum-vulnerable",
    ),
    ("Cipher", "SM2WITHSM3", "SM2withSM3", "quantum-vulnerable"),
    (
        "Cipher",
        "SM2WITHWHIRLPOOL",
        "SM2withWHIRLPOOL",
        "quantum-vulnerable",
    ),
    ("Cipher", "TDEA", "3DES", "weak-now"),
    ("Cipher", "TDEAWRAP", "3DES-RFC3217", "weak-now"),
    ("KeyFactory", "ECDHC", "ECDH", "quantum-vulnerable"),
    ("KeyFactory", "ECMQV", "ECMQV", "quantum-vulnerable"),
    ("KeyFactory", "EllipticCurve", "EC", "quantum-vulnerable"),
    ("KeyPairGenerator", "ECDHC", "ECDH", "quantum-vulnerable"),
    (
        "KeyPairGenerator",
        "ECDHWITHSHA1KDF",
        "ECDHwithSHA1KDF",
        "quantum-vulnerable",
    ),
    ("KeyPairGenerator", "ECMQV", "ECMQV", "quantum-vulnerable"),
    (
        "KeyPairGenerator",
        "EllipticCurve",
        "EC",
        "quantum-vulnerable",
    ),
    ("Signature", "SHA1WITHECNR", "SHA1withECNR", "weak-now"),
    (
        "Signature",
        "SHA224WITHECNR",
        "SHA224withECNR",
        "quantum-vulnerable",
    ),
    (
        "Signature",
        "SHA256WITHECNR",
        "SHA256withECNR",
        "quantum-vulnerable",
    ),
    (
        "Signature",
        "SHA384WITHECNR",
        "SHA384withECNR",
        "quantum-vulnerable",
    ),
    (
        "Signature",
        "SHA512WITHECNR",
        "SHA512withECNR",
        "quantum-vulnerable",
    ),
    ("Cipher", "DHIES", "DHIESwithSHA1", "quantum-vulnerable"),
    (
        "Cipher",
        "DHIESWITHAES-CBC",
        "DHIESwithSHA1andAES-CBC",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "DHIESWITHDESEDE-CBC",
        "DHIESwithSHA1andDESede-CBC",
        "weak-now",
    ),
    ("Cipher", "ECIES", "ECIESwithSHA1", "quantum-vulnerable"),
    (
        "Cipher",
        "ECIESwithAES-CBC",
        "ECIESwithSHA1andAES-CBC",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "ECIESWITHDESEDE-CBC",
        "ECIESwithSHA1andDESede-CBC",
        "weak-now",
    ),
    (
        "Cipher",
        "ECIESWITHSHA1",
        "ECIESwithSHA1",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "ECIESwithSHA1andAES-CBC",
        "ECIESwithSHA1andAES-CBC",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "ECIESWITHSHA1ANDDESEDE-CBC",
        "ECIESwithSHA1andDESede-CBC",
        "weak-now",
    ),
    (
        "Cipher",
        "ECIESWITHSHA256",
        "ECIESwithSHA256",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "ECIESWITHSHA256ANDAES-CBC",
        "ECIESwithSHA256andAES-CBC",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "ECIESwithSHA256andDESEDE-CBC",
        "ECIESwithSHA256andDESede-CBC",
        "weak-now",
    ),
    (
        "Cipher",
        "ECIESWITHSHA384",
        "ECIESwithSHA384",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "ECIESWITHSHA384ANDAES-CBC",
        "ECIESwithSHA384andAES-CBC",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "ECIESwithSHA384andDESEDE-CBC",
        "ECIESwithSHA384andDESede-CBC",
        "weak-now",
    ),
    (
        "Cipher",
        "ECIESwithSHA512",
        "ECIESwithSHA512",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "ECIESWITHSHA512ANDAES-CBC",
        "ECIESwithSHA512andAES-CBC",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "ECIESWITHSHA512ANDDESEDE-CBC",
        "ECIESwithSHA512andDESede-CBC",
        "weak-now",
    ),
    (
        "Cipher",
        "ETSIKEMWITHSHA256",
        "ECIESwithSHA256",
        "quantum-vulnerable",
    ),
    ("Cipher", "IES", "DHIESwithSHA1", "quantum-vulnerable"),
    (
        "Cipher",
        "IESwithAES-CBC",
        "DHIESwithSHA1andAES-CBC",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "IESWITHDESEDE-CBC",
        "DHIESwithSHA1andDESede-CBC",
        "weak-now",
    ),
    ("Cipher", "RSA-KTS-KEM-KWS", "RSA", "quantum-vulnerable"),
    ("Cipher", "XIES", "ECIESwithSHA1", "quantum-vulnerable"),
    (
        "Cipher",
        "XIESwithAES-CBC",
        "ECIESwithSHA1andAES-CBC",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "XIESwithSHA1",
        "ECIESwithSHA1",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "XIESWITHSHA1ANDAES-CBC",
        "ECIESwithSHA1andAES-CBC",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "XIESwithSHA256",
        "ECIESwithSHA256",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "XIESwithSHA256andAES-CBC",
        "ECIESwithSHA256andAES-CBC",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "XIESWITHSHA384",
        "ECIESwithSHA384",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "XIESwithSHA384andAES-CBC",
        "ECIESwithSHA384andAES-CBC",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "XIESWITHSHA512",
        "ECIESwithSHA512",
        "quantum-vulnerable",
    ),
    (
        "Cipher",
        "XIESwithSHA512andAES-CBC",
        "ECIESwithSHA512andAES-CBC",
        "quantum-vulnerable",
    ),
    ("KeyPairGenerator", "ECIES", "ECIES", "quantum-vulnerable"),
    ("KEM", "DHKEM", "ECDH", "quantum-vulnerable"),
    ("KEM", "ML-KEM", "ML-KEM", "fine"),
    ("KEM", "ML-KEM-512", "ML-KEM-512", "fine"),
    ("KEM", "ML-KEM-768", "ML-KEM-768", "fine"),
    ("KEM", "ML-KEM-1024", "ML-KEM-1024", "fine"),
];

#[test]
fn each_provider_name_gets_its_name_and_verdict_in_a_call() {
    let mut source = String::from(
        "package org.harborline.names;

         import java.security.KeyFactory;
         import java.security.KeyPairGenerator;
         import java.security.Signature;
         import javax.crypto.Cipher;
         import javax.crypto.KEM;
         import javax.crypto.KeyAgreement;

         final class Names {
    void calls() throws Exception {
",
    );
    let first_line = source.lines().count() + 1;
    for (api, name, _, _) in NAMES {
        writeln!(source, "        {api}.getInstance(\"{name}\");").unwrap();
    }
    source.push_str(
        "    }
}
",
    );

    let scan = Analyzer::new()
        .unwrap()
        .scan(Path::new("Names.java"), source.as_bytes())
        .unwrap();
    assert!(!scan.syntax_errors);
    assert_eq!(scan.findings.len(), NAMES.len());

    for (offset, (api, name, reported, verdict)) in NAMES.into_iter().enumerate() {
        let line = u32::try_from(first_line + offset).unwrap();
        let found: Vec<_> = scan
            .findings
            .iter()
            .filter(|finding| finding.location.line.map(LineNumber::get) == Some(line))
            .collect();
        let [finding] = found.as_slice() else {
            panic!("{api} {name}: {} findings", found.len());
        };
        assert_eq!(finding.variant_name(), reported, "{api} {name}");
        let given = Policy::default().verdict(finding.algorithm.as_ref(), &finding.parameters);
        assert_eq!(given.to_string(), verdict, "{api} {name}");
        let primitive = match api {
            "KeyAgreement" => Some(Primitive::KeyAgree),
            "Signature" => Some(Primitive::Signature),
            "KEM" => Some(Primitive::Kem),
            "Cipher" if name.contains("KEM") => Some(Primitive::Kem),
            "Cipher" if reported.starts_with("SM2") || reported.contains("IES") => {
                Some(Primitive::Pke)
            }
            _ => None,
        };
        if primitive.is_some() {
            assert_eq!(finding.resolved_primitive(), primitive, "{api} {name}");
        }
    }
}
