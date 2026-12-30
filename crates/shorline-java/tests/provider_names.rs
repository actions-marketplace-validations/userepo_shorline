//! Names that JDK 25 and BouncyCastle 1.85 offer for public-key families,
//! weak ciphers, KEMs, secret key factories and algorithm parameters, each
//! run through a scan in the call that takes it.

#![allow(clippy::unwrap_used, reason = "test crate")]

use std::fmt::Write as _;
use std::path::Path;

use shorline_core::{LineNumber, Policy, Primitive};
use shorline_java::{Analyzer, ClassFiles};

/// The API, the name as the provider registers it, the name a report
/// gives it, and its verdict.
static NAMES: [(&str, &str, &str, &str); 260] = [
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
        "X25519withSHA256KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X25519WITHSHA256CKDF",
        "X25519withSHA256CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X25519withSHA256HKDF",
        "X25519withSHA256HKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X25519WITHSHA256KDF",
        "X25519withSHA256KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X25519WITHSHA384CKDF",
        "X25519withSHA384CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X25519WITHSHA512CKDF",
        "X25519withSHA512CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X448UWITHSHA512KDF",
        "X448withSHA512KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X448WITHSHA256CKDF",
        "X448withSHA256CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X448WITHSHA384CKDF",
        "X448withSHA384CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X448WITHSHA512CKDF",
        "X448withSHA512CKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X448withSHA512HKDF",
        "X448withSHA512HKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "X448WITHSHA512KDF",
        "X448withSHA512KDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "XDHwithSHA256HKDF",
        "XDHwithSHA256HKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "XDHwithSHA384HKDF",
        "XDHwithSHA384HKDF",
        "quantum-vulnerable",
    ),
    (
        "KeyAgreement",
        "XDHwithSHA512HKDF",
        "XDHwithSHA512HKDF",
        "quantum-vulnerable",
    ),
    ("Cipher", "ARC4", "RC4", "weak-now"),
    ("Cipher", "BLOWFISH", "Blowfish", "weak-now"),
    ("Cipher", "CAST5", "CAST5", "weak-now"),
    ("Cipher", "IDEA", "IDEA", "weak-now"),
    ("Cipher", "RC5", "RC5", "weak-now"),
    ("Cipher", "RC5-32", "RC5", "weak-now"),
    ("Cipher", "RC5-64", "RC5-64", "unknown"),
    ("Cipher", "SKIPJACK", "Skipjack", "weak-now"),
    ("Cipher", "TEA", "TEA", "weak-now"),
    ("Cipher", "XTEA", "XTEA", "weak-now"),
    ("Cipher", "NOEKEON", "NOEKEON", "unknown"),
    ("Mac", "BLOWFISHCMAC", "Blowfish-CMAC", "weak-now"),
    ("Mac", "IDEAMAC", "IDEAMAC", "unknown"),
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
    // The names SunJCE registers for a `SecretKeyFactory`, with its aliases
    // `TripleDES` and `PBE` but not its OID aliases. `PBE` gets no verdict:
    // it means `PBEWithMD5AndDES` only to SunJCE.
    ("SecretKeyFactory", "DES", "DES", "weak-now"),
    ("SecretKeyFactory", "DESede", "3DES", "weak-now"),
    ("SecretKeyFactory", "TripleDES", "3DES", "weak-now"),
    ("SecretKeyFactory", "PBE", "PBE", "unknown"),
    (
        "SecretKeyFactory",
        "PBEWithMD5AndDES",
        "PBEWithMD5AndDES",
        "weak-now",
    ),
    (
        "SecretKeyFactory",
        "PBEWithMD5AndTripleDES",
        "PBEWithMD5AndTripleDES",
        "weak-now",
    ),
    (
        "SecretKeyFactory",
        "PBEWithSHA1AndDESede",
        "PBEWithSHA1AndDESede",
        "weak-now",
    ),
    (
        "SecretKeyFactory",
        "PBEWithSHA1AndRC2_128",
        "PBEWithSHA1AndRC2_128",
        "weak-now",
    ),
    (
        "SecretKeyFactory",
        "PBEWithSHA1AndRC2_40",
        "PBEWithSHA1AndRC2_40",
        "weak-now",
    ),
    (
        "SecretKeyFactory",
        "PBEWithSHA1AndRC4_128",
        "PBEWithSHA1AndRC4_128",
        "weak-now",
    ),
    (
        "SecretKeyFactory",
        "PBEWithSHA1AndRC4_40",
        "PBEWithSHA1AndRC4_40",
        "weak-now",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA1AndAES_128",
        "PBEWithHmacSHA1AndAES_128",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA1AndAES_256",
        "PBEWithHmacSHA1AndAES_256",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA224AndAES_128",
        "PBEWithHmacSHA224AndAES_128",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA224AndAES_256",
        "PBEWithHmacSHA224AndAES_256",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA256AndAES_128",
        "PBEWithHmacSHA256AndAES_128",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA256AndAES_256",
        "PBEWithHmacSHA256AndAES_256",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA384AndAES_128",
        "PBEWithHmacSHA384AndAES_128",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA384AndAES_256",
        "PBEWithHmacSHA384AndAES_256",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA512/224AndAES_128",
        "PBEWithHmacSHA512/224AndAES_128",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA512/224AndAES_256",
        "PBEWithHmacSHA512/224AndAES_256",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA512/256AndAES_128",
        "PBEWithHmacSHA512/256AndAES_128",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA512/256AndAES_256",
        "PBEWithHmacSHA512/256AndAES_256",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA512AndAES_128",
        "PBEWithHmacSHA512AndAES_128",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBEWithHmacSHA512AndAES_256",
        "PBEWithHmacSHA512AndAES_256",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WithHmacSHA1",
        "PBKDF2-HMAC-SHA1",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WithHmacSHA224",
        "PBKDF2-HMAC-SHA224",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WithHmacSHA256",
        "PBKDF2-HMAC-SHA256",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WithHmacSHA384",
        "PBKDF2-HMAC-SHA384",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WithHmacSHA512/224",
        "PBKDF2-HMAC-SHA512/224",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WithHmacSHA512/256",
        "PBKDF2-HMAC-SHA512/256",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WithHmacSHA512",
        "PBKDF2-HMAC-SHA512",
        "fine",
    ),
    // The other names BouncyCastle registers for one.
    ("SecretKeyFactory", "PBKDF2", "PBKDF2", "fine"),
    ("SecretKeyFactory", "PBKDF2WITHASCII", "PBKDF2", "fine"),
    ("SecretKeyFactory", "PBKDF2WITH8BIT", "PBKDF2", "fine"),
    (
        "SecretKeyFactory",
        "PBKDF2WITHHMACSHA1ANDUTF8",
        "PBKDF2-HMAC-SHA1",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WITHHMACSHA1AND8BIT",
        "PBKDF2-HMAC-SHA1",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WITHHMACSHA512-224",
        "PBKDF2-HMAC-SHA512/224",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WITHHMACSHA512-256",
        "PBKDF2-HMAC-SHA512/256",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WITHHMACSHA3-224",
        "PBKDF2-HMAC-SHA3-224",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WITHHMACSHA3-256",
        "PBKDF2-HMAC-SHA3-256",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WITHHMACSHA3-384",
        "PBKDF2-HMAC-SHA3-384",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WITHHMACSHA3-512",
        "PBKDF2-HMAC-SHA3-512",
        "fine",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WITHHMACGOST3411",
        "PBKDF2WITHHMACGOST3411",
        "unknown",
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WITHHMACSM3",
        "PBKDF2WITHHMACSM3",
        "unknown",
    ),
    (
        "SecretKeyFactory",
        "PBKDF-OPENSSL",
        "PBKDF-OPENSSL",
        "unknown",
    ),
    ("SecretKeyFactory", "SCRYPT", "scrypt", "fine"),
    ("SecretKeyFactory", "ARGON2", "Argon2", "fine"),
    ("SecretKeyFactory", "HKDF-SHA256", "HKDF-SHA256", "fine"),
    // SunJCE's names for a `KDF`.
    ("KDF", "HKDF-SHA256", "HKDF-SHA256", "fine"),
    ("KDF", "HKDF-SHA384", "HKDF-SHA384", "fine"),
    ("KDF", "HKDF-SHA512", "HKDF-SHA512", "fine"),
    // The names JDK 25 registers for the parameters of an algorithm. GCM runs
    // over any block cipher and PBES2 over any cipher, so neither names one.
    ("AlgorithmParameters", "AES", "AES", "fine"),
    ("AlgorithmParameters", "Blowfish", "Blowfish", "weak-now"),
    (
        "AlgorithmParameters",
        "ChaCha20-Poly1305",
        "ChaCha20-Poly1305",
        "fine",
    ),
    ("AlgorithmParameters", "DES", "DES", "weak-now"),
    ("AlgorithmParameters", "DESede", "3DES", "weak-now"),
    ("AlgorithmParameters", "TripleDES", "3DES", "weak-now"),
    ("AlgorithmParameters", "RC2", "RC2", "weak-now"),
    ("AlgorithmParameters", "DH", "DH", "quantum-vulnerable"),
    (
        "AlgorithmParameters",
        "DiffieHellman",
        "DH",
        "quantum-vulnerable",
    ),
    ("AlgorithmParameters", "DSA", "DSA", "quantum-vulnerable"),
    ("AlgorithmParameters", "EC", "EC", "quantum-vulnerable"),
    (
        "AlgorithmParameters",
        "EllipticCurve",
        "EC",
        "quantum-vulnerable",
    ),
    (
        "AlgorithmParameters",
        "OAEP",
        "RSA-OAEP",
        "quantum-vulnerable",
    ),
    (
        "AlgorithmParameters",
        "PSS",
        "RSA-PSS",
        "quantum-vulnerable",
    ),
    (
        "AlgorithmParameters",
        "RSASSA-PSS",
        "RSA-PSS",
        "quantum-vulnerable",
    ),
    ("AlgorithmParameters", "GCM", "GCM", "unknown"),
    ("AlgorithmParameters", "PBE", "PBE", "unknown"),
    ("AlgorithmParameters", "PBES2", "PBES2", "unknown"),
    (
        "AlgorithmParameters",
        "PBEWithMD5AndDES",
        "PBEWithMD5AndDES",
        "weak-now",
    ),
    (
        "AlgorithmParameters",
        "PBEWithMD5AndTripleDES",
        "PBEWithMD5AndTripleDES",
        "weak-now",
    ),
    (
        "AlgorithmParameters",
        "PBEWithSHA1AndDESede",
        "PBEWithSHA1AndDESede",
        "weak-now",
    ),
    (
        "AlgorithmParameters",
        "PBEWithSHA1AndRC2_128",
        "PBEWithSHA1AndRC2_128",
        "weak-now",
    ),
    (
        "AlgorithmParameters",
        "PBEWithSHA1AndRC2_40",
        "PBEWithSHA1AndRC2_40",
        "weak-now",
    ),
    (
        "AlgorithmParameters",
        "PBEWithSHA1AndRC4_128",
        "PBEWithSHA1AndRC4_128",
        "weak-now",
    ),
    (
        "AlgorithmParameters",
        "PBEWithSHA1AndRC4_40",
        "PBEWithSHA1AndRC4_40",
        "weak-now",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA1AndAES_128",
        "PBEWithHmacSHA1AndAES_128",
        "fine",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA1AndAES_256",
        "PBEWithHmacSHA1AndAES_256",
        "fine",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA224AndAES_128",
        "PBEWithHmacSHA224AndAES_128",
        "fine",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA224AndAES_256",
        "PBEWithHmacSHA224AndAES_256",
        "fine",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA256AndAES_128",
        "PBEWithHmacSHA256AndAES_128",
        "fine",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA256AndAES_256",
        "PBEWithHmacSHA256AndAES_256",
        "fine",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA384AndAES_128",
        "PBEWithHmacSHA384AndAES_128",
        "fine",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA384AndAES_256",
        "PBEWithHmacSHA384AndAES_256",
        "fine",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA512AndAES_128",
        "PBEWithHmacSHA512AndAES_128",
        "fine",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA512AndAES_256",
        "PBEWithHmacSHA512AndAES_256",
        "fine",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA512/224AndAES_128",
        "PBEWithHmacSHA512/224AndAES_128",
        "fine",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA512/224AndAES_256",
        "PBEWithHmacSHA512/224AndAES_256",
        "fine",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA512/256AndAES_128",
        "PBEWithHmacSHA512/256AndAES_128",
        "fine",
    ),
    (
        "AlgorithmParameters",
        "PBEWithHmacSHA512/256AndAES_256",
        "PBEWithHmacSHA512/256AndAES_256",
        "fine",
    ),
    (
        "AlgorithmParameterGenerator",
        "DH",
        "DH",
        "quantum-vulnerable",
    ),
    (
        "AlgorithmParameterGenerator",
        "DiffieHellman",
        "DH",
        "quantum-vulnerable",
    ),
    (
        "AlgorithmParameterGenerator",
        "DSA",
        "DSA",
        "quantum-vulnerable",
    ),
];

#[test]
fn each_provider_name_gets_its_name_and_verdict_in_a_call() {
    let mut source = String::from(
        "package org.harborline.names;

         import java.security.AlgorithmParameterGenerator;
         import java.security.AlgorithmParameters;
         import java.security.KeyFactory;
         import java.security.KeyPairGenerator;
         import java.security.Signature;
         import javax.crypto.Cipher;
         import javax.crypto.KDF;
         import javax.crypto.KEM;
         import javax.crypto.KeyAgreement;
         import javax.crypto.Mac;
         import javax.crypto.SecretKeyFactory;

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
        .scan(
            Path::new("Names.java"),
            source.as_bytes(),
            &ClassFiles::default(),
        )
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
            "KDF" => Some(Primitive::Kdf),
            "SecretKeyFactory" if verdict == "fine" && !name.starts_with("PBEWith") => {
                Some(Primitive::Kdf)
            }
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
