//! Algorithms, and the parameters and roles that narrow them.

use std::fmt;
use std::str::FromStr;

/// A name that is not one of the values a type can be read from.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown {what} `{name}`")]
pub struct UnknownName {
    what: &'static str,
    name: String,
}

impl UnknownName {
    fn new(what: &'static str, name: &str) -> Self {
        Self {
            what,
            name: name.to_owned(),
        }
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
    /// An elliptic-curve key whose use, signing or key agreement, is not known.
    Ec,
    /// The Elliptic Curve Digital Signature Algorithm.
    Ecdsa,
    /// The Edwards-curve Digital Signature Algorithm.
    EdDsa,
    /// The elliptic-curve Nyberg-Rueppel signature.
    Ecnr,
    /// Finite-field Diffie-Hellman key agreement.
    Dh,
    /// Elliptic-curve Diffie-Hellman key agreement, other than X25519 and X448.
    Ecdh,
    /// Key agreement with X25519 or X448 (RFC 7748). Java's name for either
    /// is XDH. The curve says which one it is, where that is known.
    Xdh,
    /// Finite-field MQV key agreement, which combines static and ephemeral keys.
    Mqv,
    /// Elliptic-curve MQV key agreement.
    Ecmqv,
    /// Taher Elgamal's public-key encryption over a finite field.
    ElGamal,
    /// The Elliptic Curve Integrated Encryption Scheme: ECDH, a KDF, a
    /// MAC and sometimes a block cipher, as public-key encryption.
    Ecies,
    /// The same scheme over finite-field Diffie-Hellman.
    Dhies,
    /// The Chinese SM2 elliptic-curve scheme, which signs, encrypts and
    /// agrees keys.
    Sm2,
    /// The MD2 hash.
    Md2,
    /// The MD4 hash.
    Md4,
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
    /// The RC2 block cipher.
    Rc2,
    /// The Blowfish block cipher.
    Blowfish,
    /// The CAST5 block cipher, also called CAST-128.
    Cast5,
    /// The IDEA block cipher.
    Idea,
    /// The Skipjack block cipher.
    Skipjack,
    /// The TEA block cipher.
    Tea,
    /// The XTEA block cipher, TEA's successor.
    Xtea,
    /// The RC5 block cipher with its usual 64-bit block, RC5-32. With a
    /// 128-bit block, as RC5-64, it is another cipher, with no family here.
    Rc5,
    /// The RC4 stream cipher.
    Rc4,
    /// The ChaCha20 stream cipher.
    ChaCha20,
    /// A keyed-hash message authentication code.
    Hmac,
    /// The Poly1305 one-time authenticator, alone or keyed through a block cipher.
    Poly1305,
    /// The HKDF key-derivation function (RFC 5869), which uses its hash
    /// through HMAC.
    Hkdf,
    /// The KDF1 key-derivation function of ISO/IEC 18033-2.
    Kdf1,
    /// The KDF2 key-derivation function of ISO/IEC 18033-2, which is also
    /// the KDF of ANSI X9.63.
    Kdf2,
    /// The concatenation KDF of NIST SP 800-56A.
    ConcatKdf,
    /// The KDF of ANSI X9.42, which RFC 2631 uses with Diffie-Hellman.
    X942Kdf,
    /// PBKDF1 from PKCS #5 v1.5, a plain hash applied to a password over
    /// and over.
    Pbkdf1,
    /// PBKDF2 from PKCS #5 v2, which uses its hash through HMAC.
    Pbkdf2,
    /// The password-based key derivation of PKCS #12, over a plain hash.
    Pkcs12Kdf,
    /// OpenSSL's own password-based key derivation, over a plain hash.
    EvpBytesToKey,
    /// The Argon2 password hash (RFC 9106).
    Argon2,
    /// The scrypt password-based key-derivation function (RFC 7914).
    Scrypt,
    /// The bcrypt password hash.
    Bcrypt,
    /// The MGF1 mask generation function of PKCS #1.
    Mgf1,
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
    /// Every family this model knows, which is every variant but [`Algorithm::Other`].
    pub fn families() -> impl Iterator<Item = Self> {
        [
            Self::Rsa,
            Self::Dsa,
            Self::Ec,
            Self::Ecdsa,
            Self::EdDsa,
            Self::Ecnr,
            Self::Dh,
            Self::Ecdh,
            Self::Xdh,
            Self::Mqv,
            Self::Ecmqv,
            Self::ElGamal,
            Self::Ecies,
            Self::Dhies,
            Self::Sm2,
            Self::Md2,
            Self::Md4,
            Self::Md5,
            Self::Sha1,
            Self::Sha2,
            Self::Sha3,
            Self::Aes,
            Self::TripleDes,
            Self::Des,
            Self::Rc2,
            Self::Blowfish,
            Self::Cast5,
            Self::Idea,
            Self::Skipjack,
            Self::Tea,
            Self::Xtea,
            Self::Rc5,
            Self::Rc4,
            Self::ChaCha20,
            Self::Hmac,
            Self::Poly1305,
            Self::Hkdf,
            Self::Kdf1,
            Self::Kdf2,
            Self::ConcatKdf,
            Self::X942Kdf,
            Self::Pbkdf1,
            Self::Pbkdf2,
            Self::Pkcs12Kdf,
            Self::EvpBytesToKey,
            Self::Argon2,
            Self::Scrypt,
            Self::Bcrypt,
            Self::Mgf1,
            Self::MlKem,
            Self::MlDsa,
            Self::SlhDsa,
        ]
        .into_iter()
    }

    /// The family's name narrowed by `parameters`, such as `RSA-2048` or `AES-256-GCM`.
    ///
    /// The parts appear in a fixed order: family, curve, key size, mode, padding.
    /// There are two exceptions. Integrated encryption's block cipher follows
    /// the family with its mode, the mode being the cipher's. X25519 and X448
    /// stand in the place of their family: `X25519`, `X448withSHA512KDF`.
    ///
    /// - SHA-2 and SHA-3 take the names their standards give each digest
    ///   length: `SHA-256`, `SHA3-256`, and `SHA-512/256` for SHA-512 cut
    ///   down to 256 bits.
    /// - A signature scheme with a digest is named digest first, as Java
    ///   does: `SHA256withECDSA`. An HMAC is named `HMAC-SHA256`.
    /// - A key-derivation function and MGF1 are named with their hash last,
    ///   `HKDF-SHA256`, and PBKDF2 says that it uses HMAC:
    ///   `PBKDF2-HMAC-SHA256`.
    /// - A padding of none is a part like any other: `RSA-NoPadding`.
    /// - A cipher keyed from a password takes Java's name for the scheme,
    ///   key size included: `PBEWithHmacSHA256AndAES_256`.
    /// - A scheme that runs a key-derivation function over its secret is
    ///   named as BouncyCastle names it: key agreement with its hash and
    ///   KDF after it, `ECDHwithSHA256KDF`, and SM2 encryption with its
    ///   hash alone, `SM2withSM3`.
    /// - Integrated encryption is named as BouncyCastle names it too, the
    ///   block cipher it encrypts with after the hash:
    ///   `ECIESwithSHA256andAES-CBC`, or `ECIESwithAES-CBC` when no hash is
    ///   known. 3DES there is `DESede`, as in the provider's names.
    ///
    /// Parameters that differ give names that differ, with three exceptions:
    ///
    /// - Free-form text, a curve, a parameter set or a hash, mode or padding
    ///   this model has no value for, is shown as it is spelled, and can
    ///   spell what another value also shows.
    /// - A password-based name leaves the derivation out, as Java's names
    ///   do. Each Java name implies one derivation, so the same digest and
    ///   cipher under another derivation get the same name.
    /// - Outside key agreement, a name with a hash leaves the KDF out, as
    ///   BouncyCastle's names do. Each such scheme runs one KDF.
    #[must_use]
    pub fn variant_name(&self, parameters: &Parameters) -> String {
        let length = parameters.length();
        let family = match (self, &length) {
            (Self::Sha2, Some(_)) => "SHA".to_owned(),
            (Self::Sha3, Some(_)) => "SHA3".to_owned(),
            _ => self.to_string(),
        };
        let mut curve = parameters.curve.as_deref();
        let family = match curve {
            Some(function @ ("X25519" | "X448")) if *self == Self::Xdh => {
                curve = None;
                function.to_owned()
            }
            _ => family,
        };
        let mut name = match (
            parameters.derivation,
            parameters.kdf,
            &parameters.digest,
            self,
        ) {
            (Some(derivation), _, _, _) => self.password_based_name(derivation, parameters),
            (None, Some(kdf), digest, _) => {
                let hash = digest.as_ref().map(Digest::compact_name);
                let agrees =
                    self.default_primitive(&Parameters::default()) == Some(Primitive::KeyAgree);
                let kdf = if agrees || hash.is_none() {
                    kdf.to_string()
                } else {
                    String::new()
                };
                format!("{family}with{}{kdf}", hash.unwrap_or_default())
            }
            (None, None, Some(digest), Self::Pbkdf2) => {
                format!("{family}-HMAC-{}", digest.compact_name())
            }
            (None, None, Some(digest), _) if self.is_named_before_its_hash() => {
                format!("{family}-{}", digest.compact_name())
            }
            (None, None, Some(digest), _) => format!("{}with{family}", digest.compact_name()),
            (None, None, None, _) => family,
        };
        if let Some(cipher) = &parameters.cipher {
            let has_hash = parameters.digest.is_some() || parameters.kdf.is_some();
            name.push_str(if has_hash { "and" } else { "with" });
            match cipher {
                Self::TripleDes => name.push_str("DESede"),
                cipher => name.push_str(&cipher.to_string()),
            }
            if let Some(mode) = &parameters.mode {
                name.push('-');
                name.push_str(&mode.to_string());
            }
        }
        let mut push = |part: &str| {
            name.push('-');
            name.push_str(part);
        };
        if let Some(curve) = curve {
            push(curve);
        }
        if let Some(set) = &parameters.parameter_set {
            push(set);
        }
        // A password-based name holds the key size already.
        if let Some(length) = &length
            && parameters.derivation.is_none()
        {
            push(length);
        }
        if let Some(mode) = &parameters.mode
            && parameters.cipher.is_none()
        {
            push(&mode.to_string());
        }
        if let Some(padding) = &parameters.padding {
            push(&padding.to_string());
        }
        name
    }

    /// Whether a name puts the hash after the family, as `HMAC-SHA256`
    /// does, and not before it as `SHA256withRSA` does.
    fn is_named_before_its_hash(&self) -> bool {
        matches!(
            self.default_primitive(&Parameters::default()),
            Some(Primitive::Kdf | Primitive::Other)
        ) || *self == Self::Hmac
    }

    /// Java's name for this cipher keyed from a password: `PBEWith<digest>And<cipher>`.
    ///
    /// The digest is written as Java writes it, `Hmac` first when PBKDF2
    /// uses it through HMAC. 3DES is `DESede`, as the PKCS #12 names have
    /// it, but `TripleDES` in the JDK's own scheme, the one name that uses
    /// that spelling. A key size follows the cipher: `AES_256`, `RC2_40`.
    fn password_based_name(&self, derivation: KeyDerivation, parameters: &Parameters) -> String {
        let mut cipher = match (self, derivation) {
            (Self::TripleDes, KeyDerivation::Other) => "TripleDES".to_owned(),
            (Self::TripleDes, _) => "DESede".to_owned(),
            _ => self.to_string(),
        };
        if let Some(length) = parameters.length() {
            cipher = format!("{cipher}_{length}");
        }
        match &parameters.digest {
            Some(digest) if derivation == KeyDerivation::Pbkdf2 => {
                format!("PBEWithHmac{}And{cipher}", digest.compact_name())
            }
            Some(digest) => format!("PBEWith{}And{cipher}", digest.compact_name()),
            None => format!("PBEWith{cipher}"),
        }
    }

    /// What the family does at `parameters` when a call site does not say;
    /// `None` when the family can do several things.
    ///
    /// - RSA encrypts, unless the parameters name a digest, or PSS or X9.31
    ///   as the padding, which only a signature has. A call that signs with
    ///   RSA and names none of them says so through
    ///   [`Finding::primitive`](crate::Finding::primitive).
    /// - SM2 with a KDF encrypts, and SM2 with a digest and no KDF signs.
    /// - A block cipher in an authenticated mode, such as GCM, is
    ///   authenticated encryption. So is ChaCha20 with Poly1305.
    /// - A block cipher in CMAC or GMAC is a MAC.
    /// - A password hash, such as bcrypt, is a key-derivation function.
    /// - MGF1 is [`Primitive::Other`]: it makes a mask, not a key.
    #[must_use]
    pub fn default_primitive(&self, parameters: &Parameters) -> Option<Primitive> {
        let mode = parameters.mode.as_ref();
        match self {
            Self::Rsa
                if parameters.digest.is_some()
                    || matches!(parameters.padding, Some(Padding::Pss | Padding::X931)) =>
            {
                Some(Primitive::Signature)
            }
            Self::Sm2 if parameters.kdf.is_some() => Some(Primitive::Pke),
            Self::Sm2 if parameters.digest.is_some() => Some(Primitive::Signature),
            Self::Aes
            | Self::TripleDes
            | Self::Des
            | Self::Rc2
            | Self::Blowfish
            | Self::Cast5
            | Self::Idea
            | Self::Skipjack
            | Self::Tea
            | Self::Xtea
            | Self::Rc5 => Some(match mode {
                Some(mode) if is_authenticated(mode) => Primitive::Ae,
                Some(Mode::Cmac | Mode::Gmac) => Primitive::Mac,
                _ => Primitive::BlockCipher,
            }),
            Self::ChaCha20 if mode.is_some_and(is_poly1305) => Some(Primitive::Ae),
            Self::Rsa | Self::ElGamal | Self::Ecies | Self::Dhies => Some(Primitive::Pke),
            Self::Dsa | Self::Ecdsa | Self::EdDsa | Self::Ecnr | Self::MlDsa | Self::SlhDsa => {
                Some(Primitive::Signature)
            }
            Self::Dh | Self::Ecdh | Self::Xdh | Self::Mqv | Self::Ecmqv => {
                Some(Primitive::KeyAgree)
            }
            Self::Md2 | Self::Md4 | Self::Md5 | Self::Sha1 | Self::Sha2 | Self::Sha3 => {
                Some(Primitive::Hash)
            }
            Self::Rc4 | Self::ChaCha20 => Some(Primitive::StreamCipher),
            Self::Hmac | Self::Poly1305 => Some(Primitive::Mac),
            Self::Hkdf
            | Self::Kdf1
            | Self::Kdf2
            | Self::ConcatKdf
            | Self::X942Kdf
            | Self::Pbkdf1
            | Self::Pbkdf2
            | Self::Pkcs12Kdf
            | Self::EvpBytesToKey
            | Self::Argon2
            | Self::Scrypt
            | Self::Bcrypt => Some(Primitive::Kdf),
            Self::Mgf1 => Some(Primitive::Other),
            Self::MlKem => Some(Primitive::Kem),
            Self::Ec | Self::Sm2 | Self::Other(_) => None,
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Rsa => "RSA",
            Self::Dsa => "DSA",
            Self::Ec => "EC",
            Self::Ecdsa => "ECDSA",
            Self::EdDsa => "EdDSA",
            Self::Ecnr => "ECNR",
            Self::Dh => "DH",
            Self::Ecdh => "ECDH",
            Self::Xdh => "XDH",
            Self::Mqv => "MQV",
            Self::Ecmqv => "ECMQV",
            Self::ElGamal => "ElGamal",
            Self::Ecies => "ECIES",
            Self::Dhies => "DHIES",
            Self::Sm2 => "SM2",
            Self::Md2 => "MD2",
            Self::Md4 => "MD4",
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha2 => "SHA-2",
            Self::Sha3 => "SHA-3",
            Self::Aes => "AES",
            Self::TripleDes => "3DES",
            Self::Des => "DES",
            Self::Rc2 => "RC2",
            Self::Blowfish => "Blowfish",
            Self::Cast5 => "CAST5",
            Self::Idea => "IDEA",
            Self::Skipjack => "Skipjack",
            Self::Tea => "TEA",
            Self::Xtea => "XTEA",
            Self::Rc5 => "RC5",
            Self::Rc4 => "RC4",
            Self::ChaCha20 => "ChaCha20",
            Self::Hmac => "HMAC",
            Self::Poly1305 => "Poly1305",
            Self::Hkdf => "HKDF",
            Self::Kdf1 => "KDF1",
            Self::Kdf2 => "KDF2",
            Self::ConcatKdf => "ConcatKDF",
            Self::X942Kdf => "X942KDF",
            Self::Pbkdf1 => "PBKDF1",
            Self::Pbkdf2 => "PBKDF2",
            Self::Pkcs12Kdf => "PKCS12KDF",
            Self::EvpBytesToKey => "EVP_BytesToKey",
            Self::Argon2 => "Argon2",
            Self::Scrypt => "scrypt",
            Self::Bcrypt => "bcrypt",
            Self::Mgf1 => "MGF1",
            Self::MlKem => "ML-KEM",
            Self::MlDsa => "ML-DSA",
            Self::SlhDsa => "SLH-DSA",
            Self::Other(name) => name,
        };
        f.write_str(name)
    }
}

/// Reads a family from the name its `Display` writes, such as `RSA` or `SHA-2`.
///
/// A name that is no family is an error, not [`Algorithm::Other`]: tables
/// that name families should fail on a typo.
impl FromStr for Algorithm {
    type Err = UnknownName;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::families()
            .find(|family| family.to_string() == name)
            .ok_or_else(|| UnknownName::new("algorithm family", name))
    }
}

/// Whether `mode` is Poly1305, which this model knows only by name.
fn is_poly1305(mode: &Mode) -> bool {
    matches!(mode, Mode::Other(name) if name.eq_ignore_ascii_case("Poly1305"))
}

/// Whether a block cipher in `mode` authenticates what it encrypts.
fn is_authenticated(mode: &Mode) -> bool {
    matches!(
        mode,
        Mode::Gcm | Mode::Ccm | Mode::Eax | Mode::Ocb | Mode::GcmSiv
    )
}

/// A length as names write it; see [`Parameters::length`].
fn length_text(bits: Option<u32>, truncated_from: Option<u32>) -> Option<String> {
    match (truncated_from, bits) {
        (Some(from), Some(bits)) => Some(format!("{from}/{bits}")),
        (Some(from), None) => Some(format!("{from}/t")),
        (None, bits) => bits.map(|bits| bits.to_string()),
    }
}

/// A hash function at a digest length, such as SHA-256, used inside another scheme.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct Digest {
    /// The hash family.
    pub algorithm: Algorithm,
    /// The digest length in bits, when the name gives one.
    pub bits: Option<u32>,
    /// For a hash cut down from a longer one, the length it was cut from:
    /// 512 for SHA-512/256.
    pub truncated_from: Option<u32>,
}

impl Digest {
    /// A digest of the family `algorithm`, at no stated length.
    #[must_use]
    pub fn new(algorithm: Algorithm) -> Self {
        Self {
            algorithm,
            bits: None,
            truncated_from: None,
        }
    }

    /// The same digest at a length in bits.
    #[must_use]
    pub fn with_bits(mut self, bits: u32) -> Self {
        self.bits = Some(bits);
        self
    }

    /// The same digest cut down from a longer one of `bits` bits.
    #[must_use]
    pub fn with_truncated_from(mut self, bits: u32) -> Self {
        self.truncated_from = Some(bits);
        self
    }

    /// The name without the hyphen Java leaves out: `SHA256`, `SHA1`,
    /// `SHA3-256`, `SHA512/256`.
    fn compact_name(&self) -> String {
        match (&self.algorithm, length_text(self.bits, self.truncated_from)) {
            (Algorithm::Sha1, _) => "SHA1".to_owned(),
            (Algorithm::Sha2, Some(length)) => format!("SHA{length}"),
            (Algorithm::Sha2, None) => "SHA2".to_owned(),
            (Algorithm::Sha3, Some(length)) => format!("SHA3-{length}"),
            (algorithm, _) => algorithm.to_string(),
        }
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let length = Parameters {
            key_size: self.bits,
            truncated_from: self.truncated_from,
            ..Parameters::default()
        };
        f.write_str(&self.algorithm.variant_name(&length))
    }
}

/// How a block cipher is chained over a message.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Mode {
    /// Cipher block chaining.
    Cbc,
    /// Electronic codebook.
    Ecb,
    /// Counter with CBC-MAC.
    Ccm,
    /// Galois/counter mode.
    Gcm,
    /// Cipher feedback.
    Cfb,
    /// Output feedback.
    Ofb,
    /// Counter mode.
    Ctr,
    /// Counter mode with an OMAC tag, an authenticated mode.
    Eax,
    /// Offset codebook, an authenticated mode.
    Ocb,
    /// GCM that resists nonce reuse (RFC 8452), an authenticated mode.
    GcmSiv,
    /// Cipher-based MAC: the cipher computes a tag and encrypts nothing.
    Cmac,
    /// Galois MAC: GCM's tag over data it does not encrypt.
    Gmac,
    /// A mode this model has no name for, by the name the source gave it.
    Other(String),
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Cbc => "CBC",
            Self::Ecb => "ECB",
            Self::Ccm => "CCM",
            Self::Gcm => "GCM",
            Self::Cfb => "CFB",
            Self::Ofb => "OFB",
            Self::Ctr => "CTR",
            Self::Eax => "EAX",
            Self::Ocb => "OCB",
            Self::GcmSiv => "GCM-SIV",
            Self::Cmac => "CMAC",
            Self::Gmac => "GMAC",
            Self::Other(name) => name,
        })
    }
}

/// How a cipher's key is derived from a password.
///
/// This is for a cipher whose name says so, such as `PBEWithMD5AndDES`. A
/// derivation that code runs by itself is an [`Algorithm`], such as
/// [`Algorithm::Pbkdf2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum KeyDerivation {
    /// PBKDF1 from PKCS #5 v1.5, a plain hash applied over and over.
    Pbkdf1,
    /// The key derivation of PKCS #12, also over a plain hash.
    Pkcs12,
    /// PBKDF2 from PKCS #5 v2, which uses its hash through HMAC.
    Pbkdf2,
    /// A provider's own scheme, such as the JDK's for `PBEWithMD5AndTripleDES`.
    Other,
}

impl fmt::Display for KeyDerivation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pbkdf1 => "PBKDF1",
            Self::Pkcs12 => "PKCS12",
            Self::Pbkdf2 => "PBKDF2",
            Self::Other => "other",
        })
    }
}

/// The key-derivation function that turns a shared secret into a key.
///
/// Each displays as the end of BouncyCastle's key-agreement names, such as
/// `ECDHwithSHA256KDF`: `KDF`, `CKDF` or `HKDF`.
///
/// This is for a KDF inside another scheme. One that code runs by itself is
/// an [`Algorithm`], such as [`Algorithm::Hkdf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Kdf {
    /// The KDF of ANSI X9.63, also called KDF2.
    X963,
    /// The concatenation KDF of NIST SP 800-56A.
    Concatenation,
    /// HKDF, from RFC 5869.
    Hkdf,
}

impl fmt::Display for Kdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::X963 => "KDF",
            Self::Concatenation => "CKDF",
            Self::Hkdf => "HKDF",
        })
    }
}

/// How a message is padded before a cipher or signature scheme processes it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Padding {
    /// The call asks for no padding.
    NoPadding,
    /// PKCS #1 v1.5.
    Pkcs1,
    /// Optimal asymmetric encryption padding.
    Oaep,
    /// PKCS #5.
    Pkcs5,
    /// PKCS #7.
    Pkcs7,
    /// The probabilistic signature scheme.
    Pss,
    /// The signature format of ANSI X9.31.
    X931,
    /// A padding this model has no name for, by the name the source gave it.
    Other(String),
}

impl fmt::Display for Padding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoPadding => "NoPadding",
            Self::Pkcs1 => "PKCS1",
            Self::Oaep => "OAEP",
            Self::Pkcs5 => "PKCS5",
            Self::Pkcs7 => "PKCS7",
            Self::Pss => "PSS",
            Self::X931 => "X9.31",
            Self::Other(name) => name,
        })
    }
}

/// The details of a call site that decide a finding's verdict.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct Parameters {
    /// Key size in bits: the modulus for RSA, DH and ElGamal, the key length for
    /// symmetric ciphers, the digest length for hashes. For ML-KEM and
    /// ML-DSA, the number in the parameter set's name, as in ML-KEM-768.
    pub key_size: Option<u32>,
    /// For a hash cut down from a longer one, the length it was cut from:
    /// 512 for SHA-512/256, whose `key_size` is 256.
    pub truncated_from: Option<u32>,
    /// The parameter set, where its name is more than a number: `SHA2-128s`
    /// for SLH-DSA. A set that is a number is in `key_size`.
    pub parameter_set: Option<String>,
    /// The named curve, such as `secp256r1` or `X25519`.
    pub curve: Option<String>,
    /// The chaining mode of a block cipher.
    pub mode: Option<Mode>,
    /// The padding scheme.
    pub padding: Option<Padding>,
    /// The hash a signature scheme, an HMAC, a password-based key or a KDF
    /// is built on.
    pub digest: Option<Digest>,
    /// How the key is derived from a password; `None` for a key that is not.
    pub derivation: Option<KeyDerivation>,
    /// The KDF that turns a shared secret into a key, after key agreement
    /// or inside public-key encryption; `None` when none runs or none is
    /// known.
    pub kdf: Option<Kdf>,
    /// The block cipher integrated encryption encrypts the message with;
    /// `None` when it has none or none is known. Its mode is in `mode`.
    pub cipher: Option<Algorithm>,
}

impl Parameters {
    /// The key size as names write it: `256`, or `512/256` for a hash cut
    /// down from SHA-512. `None` when neither is known.
    ///
    /// A truncation with no length reads `512/t`, as FIPS 180-4 names the
    /// whole set.
    #[must_use]
    pub fn length(&self) -> Option<String> {
        length_text(self.key_size, self.truncated_from)
    }

    /// The same parameters with a key size in bits.
    #[must_use]
    pub fn with_key_size(mut self, bits: u32) -> Self {
        self.key_size = Some(bits);
        self
    }

    /// The same parameters for a hash cut down from a longer one of `bits` bits.
    #[must_use]
    pub fn with_truncated_from(mut self, bits: u32) -> Self {
        self.truncated_from = Some(bits);
        self
    }

    /// The same parameters with a parameter set whose name is more than a
    /// number.
    #[must_use]
    pub fn with_parameter_set(mut self, set: impl Into<String>) -> Self {
        self.parameter_set = Some(set.into());
        self
    }

    /// The same parameters with a named curve.
    #[must_use]
    pub fn with_curve(mut self, curve: impl Into<String>) -> Self {
        self.curve = Some(curve.into());
        self
    }

    /// The same parameters with a chaining mode.
    #[must_use]
    pub fn with_mode(mut self, mode: Mode) -> Self {
        self.mode = Some(mode);
        self
    }

    /// The same parameters with a padding scheme.
    #[must_use]
    pub fn with_padding(mut self, padding: Padding) -> Self {
        self.padding = Some(padding);
        self
    }

    /// The same parameters with the hash the scheme is built on.
    #[must_use]
    pub fn with_digest(mut self, digest: Digest) -> Self {
        self.digest = Some(digest);
        self
    }

    /// The same parameters with a key derived from a password.
    #[must_use]
    pub fn with_derivation(mut self, derivation: KeyDerivation) -> Self {
        self.derivation = Some(derivation);
        self
    }

    /// The same parameters with a KDF over the shared secret.
    #[must_use]
    pub fn with_kdf(mut self, kdf: Kdf) -> Self {
        self.kdf = Some(kdf);
        self
    }

    /// The same parameters with the block cipher that encrypts the message.
    #[must_use]
    pub fn with_cipher(mut self, cipher: Algorithm) -> Self {
        self.cipher = Some(cipher);
        self
    }
}

/// What kind of cryptography a call performs, in CycloneDX's terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Primitive {
    /// A digital signature.
    Signature,
    /// Public-key encryption.
    Pke,
    /// Key agreement.
    KeyAgree,
    /// A hash function.
    Hash,
    /// A message authentication code.
    Mac,
    /// A block cipher.
    BlockCipher,
    /// A stream cipher.
    StreamCipher,
    /// A key-encapsulation mechanism.
    Kem,
    /// Authenticated encryption.
    Ae,
    /// A key-derivation function, password hashing included.
    Kdf,
    /// Something CycloneDX has no primitive for, such as a mask generation
    /// function.
    Other,
}

impl Primitive {
    /// Every primitive.
    pub const ALL: [Self; 11] = [
        Self::Signature,
        Self::Pke,
        Self::KeyAgree,
        Self::Hash,
        Self::Mac,
        Self::BlockCipher,
        Self::StreamCipher,
        Self::Kem,
        Self::Ae,
        Self::Kdf,
        Self::Other,
    ];

    /// The name CycloneDX gives the primitive, such as `key-agree`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Signature => "signature",
            Self::Pke => "pke",
            Self::KeyAgree => "key-agree",
            Self::Hash => "hash",
            Self::Mac => "mac",
            Self::BlockCipher => "block-cipher",
            Self::StreamCipher => "stream-cipher",
            Self::Kem => "kem",
            Self::Ae => "ae",
            Self::Kdf => "kdf",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for Primitive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Primitive {
    type Err = UnknownName;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|primitive| primitive.as_str() == name)
            .ok_or_else(|| UnknownName::new("primitive", name))
    }
}

/// One thing a call can do with an algorithm, in CycloneDX's terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Function {
    /// Generates a key or a key pair.
    Keygen,
    /// Encrypts.
    Encrypt,
    /// Decrypts.
    Decrypt,
    /// Computes a digest.
    Digest,
    /// Computes an authentication tag.
    Tag,
    /// Derives a key, or hashes a password.
    KeyDerive,
    /// Signs.
    Sign,
    /// Verifies a signature.
    Verify,
    /// Encapsulates a key.
    Encapsulate,
    /// Decapsulates a key.
    Decapsulate,
}

impl Function {
    /// Every function.
    pub const ALL: [Self; 10] = [
        Self::Keygen,
        Self::Encrypt,
        Self::Decrypt,
        Self::Digest,
        Self::Tag,
        Self::KeyDerive,
        Self::Sign,
        Self::Verify,
        Self::Encapsulate,
        Self::Decapsulate,
    ];

    /// The name CycloneDX gives the function, such as `keygen`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keygen => "keygen",
            Self::Encrypt => "encrypt",
            Self::Decrypt => "decrypt",
            Self::Digest => "digest",
            Self::Tag => "tag",
            Self::KeyDerive => "keyderive",
            Self::Sign => "sign",
            Self::Verify => "verify",
            Self::Encapsulate => "encapsulate",
            Self::Decapsulate => "decapsulate",
        }
    }
}

impl fmt::Display for Function {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Function {
    type Err = UnknownName;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|function| function.as_str() == name)
            .ok_or_else(|| UnknownName::new("function", name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bits(bits: u32) -> Parameters {
        Parameters::default().with_key_size(bits)
    }

    #[test]
    fn hash_variants_take_their_standard_names() {
        assert_eq!(Algorithm::Sha2.variant_name(&bits(256)), "SHA-256");
        assert_eq!(Algorithm::Sha3.variant_name(&bits(512)), "SHA3-512");
        assert_eq!(
            Algorithm::Sha2.variant_name(&Parameters::default()),
            "SHA-2"
        );
        assert_eq!(Algorithm::Aes.variant_name(&bits(128)), "AES-128");
    }

    #[test]
    fn a_variant_name_carries_every_parameter_in_a_fixed_order() {
        let curve_and_size = Parameters::default()
            .with_curve("secp256r1")
            .with_key_size(256);
        assert_eq!(
            Algorithm::Ecdsa.variant_name(&curve_and_size),
            "ECDSA-secp256r1-256"
        );

        let cipher = bits(256).with_mode(Mode::Cbc).with_padding(Padding::Pkcs5);
        assert_eq!(Algorithm::Aes.variant_name(&cipher), "AES-256-CBC-PKCS5");
    }

    #[test]
    fn a_parameter_set_that_is_text_ends_the_name() {
        let small = Parameters::default().with_parameter_set("SHA2-128s");
        assert_eq!(Algorithm::SlhDsa.variant_name(&small), "SLH-DSA-SHA2-128s");
        // It is no length: nothing rates it by its size.
        assert_eq!(small.length(), None);
    }

    #[test]
    fn a_padding_of_none_is_named_so_it_differs_from_no_stated_padding() {
        let unpadded = Parameters::default().with_padding(Padding::NoPadding);
        assert_eq!(Algorithm::Rsa.variant_name(&unpadded), "RSA-NoPadding");
        assert_eq!(Algorithm::Rsa.variant_name(&Parameters::default()), "RSA");
    }

    #[test]
    fn a_scheme_with_a_digest_is_named_as_java_names_it() {
        let sha256 = Digest::new(Algorithm::Sha2).with_bits(256);
        let with_sha256 = Parameters::default().with_digest(sha256);
        assert_eq!(
            Algorithm::Ecdsa.variant_name(&with_sha256),
            "SHA256withECDSA"
        );
        assert_eq!(Algorithm::Hmac.variant_name(&with_sha256), "HMAC-SHA256");

        let with_sha1 = Parameters::default().with_digest(Digest::new(Algorithm::Sha1));
        assert_eq!(Algorithm::Rsa.variant_name(&with_sha1), "SHA1withRSA");

        let sha3 = Digest::new(Algorithm::Sha3).with_bits(384);
        let with_sha3 = Parameters::default().with_digest(sha3);
        assert_eq!(Algorithm::Rsa.variant_name(&with_sha3), "SHA3-384withRSA");
    }

    #[test]
    fn a_digest_displays_under_its_standard_name() {
        let sha256 = Digest::new(Algorithm::Sha2).with_bits(256);
        assert_eq!(sha256.to_string(), "SHA-256");
        assert_eq!(Digest::new(Algorithm::Md5).to_string(), "MD5");
    }

    #[test]
    fn every_family_reads_back_from_its_own_name() {
        for family in Algorithm::families() {
            assert_eq!(family.to_string().parse::<Algorithm>(), Ok(family));
        }
        let error = "Twofish".parse::<Algorithm>().unwrap_err();
        assert_eq!(error.to_string(), "unknown algorithm family `Twofish`");
    }

    #[test]
    fn primitives_and_functions_read_back_from_their_names() {
        for primitive in Primitive::ALL {
            assert_eq!(primitive.to_string().parse::<Primitive>(), Ok(primitive));
        }
        for function in Function::ALL {
            assert_eq!(function.to_string().parse::<Function>(), Ok(function));
        }
        assert!("signing".parse::<Primitive>().is_err());
        assert!("hashing".parse::<Function>().is_err());
    }

    #[test]
    fn rsa_defaults_to_encryption_unless_its_parameters_are_a_signatures() {
        let plain = Parameters::default();
        assert_eq!(
            Algorithm::Rsa.default_primitive(&plain),
            Some(Primitive::Pke)
        );
        let sha256 = Parameters::default().with_digest(Digest::new(Algorithm::Sha2).with_bits(256));
        assert_eq!(
            Algorithm::Rsa.default_primitive(&sha256),
            Some(Primitive::Signature)
        );
        for format in [Padding::Pss, Padding::X931] {
            let signed = Parameters::default().with_padding(format);
            assert_eq!(
                Algorithm::Rsa.default_primitive(&signed),
                Some(Primitive::Signature),
                "{signed:?}"
            );
        }
        let oaep = Parameters::default().with_padding(Padding::Oaep);
        assert_eq!(
            Algorithm::Rsa.default_primitive(&oaep),
            Some(Primitive::Pke)
        );
        assert_eq!(Algorithm::Ec.default_primitive(&plain), None);
        assert_eq!(
            Algorithm::Other("Twofish".to_owned()).default_primitive(&plain),
            None
        );
    }

    #[test]
    fn elgamal_encrypts_and_sm2_can_do_several_things() {
        let plain = Parameters::default();
        assert_eq!(
            Algorithm::ElGamal.default_primitive(&plain),
            Some(Primitive::Pke)
        );
        assert_eq!(Algorithm::Sm2.default_primitive(&plain), None);
        let sm3 = plain
            .clone()
            .with_digest(Digest::new(Algorithm::Other("SM3".to_owned())));
        assert_eq!(
            Algorithm::Sm2.default_primitive(&sm3),
            Some(Primitive::Signature)
        );
        assert_eq!(Algorithm::Sm2.variant_name(&sm3), "SM3withSM2");
        assert_eq!(Algorithm::ElGamal.variant_name(&plain), "ElGamal");
        assert_eq!(Algorithm::Sm2.variant_name(&plain), "SM2");
    }

    #[test]
    fn a_scheme_with_a_kdf_is_named_as_bouncycastle_names_it() {
        let sha256 = Digest::new(Algorithm::Sha2).with_bits(256);
        let over = |kdf| {
            Parameters::default()
                .with_digest(sha256.clone())
                .with_kdf(kdf)
        };
        let cases = [
            (Algorithm::Ecdh, over(Kdf::X963), "ECDHwithSHA256KDF"),
            (Algorithm::Dh, over(Kdf::X963), "DHwithSHA256KDF"),
            (
                Algorithm::Ecmqv,
                over(Kdf::Concatenation),
                "ECMQVwithSHA256CKDF",
            ),
            (
                Algorithm::Mqv,
                over(Kdf::Concatenation),
                "MQVwithSHA256CKDF",
            ),
            (
                Algorithm::Xdh,
                over(Kdf::Hkdf).with_curve("X25519"),
                "X25519withSHA256HKDF",
            ),
            // Outside key agreement, the hash alone.
            (Algorithm::Sm2, over(Kdf::X963), "SM2withSHA256"),
            // With no hash, the KDF alone.
            (
                Algorithm::Ecdh,
                Parameters::default().with_kdf(Kdf::X963),
                "ECDHwithKDF",
            ),
            (
                Algorithm::Sm2,
                Parameters::default().with_kdf(Kdf::X963),
                "SM2withKDF",
            ),
        ];
        for (algorithm, parameters, name) in cases {
            assert_eq!(algorithm.variant_name(&parameters), name);
        }
        let sha1 = Parameters::default()
            .with_digest(Digest::new(Algorithm::Sha1))
            .with_kdf(Kdf::X963);
        assert_eq!(Algorithm::Ecdh.variant_name(&sha1), "ECDHwithSHA1KDF");
    }

    #[test]
    fn x25519_and_x448_are_named_without_their_family() {
        let on = |curve: &str| Parameters::default().with_curve(curve);
        for (parameters, name) in [
            (Parameters::default(), "XDH"),
            (on("X25519"), "X25519"),
            (on("X448"), "X448"),
            (
                on("X448")
                    .with_digest(Digest::new(Algorithm::Sha1))
                    .with_kdf(Kdf::X963),
                "X448withSHA1KDF",
            ),
            (Parameters::default().with_kdf(Kdf::X963), "XDHwithKDF"),
            (Parameters::default().with_key_size(255), "XDH-255"),
            // Any other curve is a part like the rest.
            (on("secp256r1"), "XDH-secp256r1"),
        ] {
            assert_eq!(Algorithm::Xdh.variant_name(&parameters), name);
        }
        // The name of the function replaces this family's alone.
        assert_eq!(Algorithm::Ec.variant_name(&on("X25519")), "EC-X25519");
        assert_eq!(Algorithm::Ecdh.variant_name(&on("X25519")), "ECDH-X25519");
    }

    #[test]
    fn sm2_with_a_kdf_encrypts_and_the_new_families_have_one_use() {
        let sm3 = Digest::new(Algorithm::Other("SM3".to_owned()));
        let encryption = Parameters::default()
            .with_digest(sm3.clone())
            .with_kdf(Kdf::X963);
        assert_eq!(
            Algorithm::Sm2.default_primitive(&encryption),
            Some(Primitive::Pke)
        );
        assert_eq!(
            Algorithm::Sm2.default_primitive(&Parameters::default().with_digest(sm3)),
            Some(Primitive::Signature)
        );
        let plain = Parameters::default();
        assert_eq!(
            Algorithm::Ecnr.default_primitive(&plain),
            Some(Primitive::Signature)
        );
        for algorithm in [Algorithm::Mqv, Algorithm::Ecmqv, Algorithm::Xdh] {
            assert_eq!(
                algorithm.default_primitive(&plain),
                Some(Primitive::KeyAgree)
            );
        }
    }

    #[test]
    fn a_kdf_of_its_own_is_named_with_its_hash_last() {
        let sha256 = Parameters::default().with_digest(Digest::new(Algorithm::Sha2).with_bits(256));
        let sha1 = Parameters::default().with_digest(Digest::new(Algorithm::Sha1));
        let cases = [
            (Algorithm::Hkdf, &sha256, "HKDF-SHA256"),
            (Algorithm::Kdf1, &sha1, "KDF1-SHA1"),
            (Algorithm::Kdf2, &sha1, "KDF2-SHA1"),
            (Algorithm::ConcatKdf, &sha256, "ConcatKDF-SHA256"),
            (Algorithm::X942Kdf, &sha1, "X942KDF-SHA1"),
            (Algorithm::Pbkdf1, &sha1, "PBKDF1-SHA1"),
            // The one whose name says how it uses the hash.
            (Algorithm::Pbkdf2, &sha256, "PBKDF2-HMAC-SHA256"),
            (Algorithm::Pkcs12Kdf, &sha1, "PKCS12KDF-SHA1"),
            (Algorithm::EvpBytesToKey, &sha256, "EVP_BytesToKey-SHA256"),
        ];
        let plain = Parameters::default();
        for (algorithm, parameters, name) in cases {
            assert_eq!(algorithm.variant_name(parameters), name);
            assert_eq!(algorithm.variant_name(&plain), algorithm.to_string());
            assert_eq!(
                algorithm.default_primitive(parameters),
                Some(Primitive::Kdf),
                "{name}"
            );
        }
        for (algorithm, name) in [
            (Algorithm::Argon2, "Argon2"),
            (Algorithm::Scrypt, "scrypt"),
            (Algorithm::Bcrypt, "bcrypt"),
        ] {
            assert_eq!(algorithm.variant_name(&plain), name);
            assert_eq!(algorithm.default_primitive(&plain), Some(Primitive::Kdf));
        }
        assert_eq!(Algorithm::Mgf1.variant_name(&sha1), "MGF1-SHA1");
        assert_eq!(
            Algorithm::Mgf1.default_primitive(&sha1),
            Some(Primitive::Other)
        );
    }

    #[test]
    fn a_kdf_displays_as_bouncycastle_ends_its_names() {
        assert_eq!(Kdf::X963.to_string(), "KDF");
        assert_eq!(Kdf::Concatenation.to_string(), "CKDF");
        assert_eq!(Kdf::Hkdf.to_string(), "HKDF");
    }

    #[test]
    fn integrated_encryption_is_named_with_its_hash_and_its_cipher() {
        let hashed = Parameters::default()
            .with_digest(Digest::new(Algorithm::Sha2).with_bits(256))
            .with_kdf(Kdf::X963);
        let cbc =
            |parameters: Parameters, cipher| parameters.with_cipher(cipher).with_mode(Mode::Cbc);
        let cases = [
            (Algorithm::Ecies, Parameters::default(), "ECIES"),
            (Algorithm::Dhies, Parameters::default(), "DHIES"),
            (Algorithm::Ecies, hashed.clone(), "ECIESwithSHA256"),
            (
                Algorithm::Ecies,
                cbc(hashed.clone(), Algorithm::Aes),
                "ECIESwithSHA256andAES-CBC",
            ),
            // 3DES as the provider's names spell it.
            (
                Algorithm::Dhies,
                cbc(hashed.clone(), Algorithm::TripleDes),
                "DHIESwithSHA256andDESede-CBC",
            ),
            // With no hash known, the cipher follows `with`.
            (
                Algorithm::Ecies,
                cbc(Parameters::default(), Algorithm::Aes),
                "ECIESwithAES-CBC",
            ),
            // A KDF with no hash known stands where the hash would.
            (
                Algorithm::Ecies,
                cbc(Parameters::default().with_kdf(Kdf::X963), Algorithm::Aes),
                "ECIESwithKDFandAES-CBC",
            ),
            (
                Algorithm::Ecies,
                Parameters::default().with_curve("secp256r1"),
                "ECIES-secp256r1",
            ),
            // The cipher keeps its mode beside it.
            (
                Algorithm::Ecies,
                cbc(Parameters::default(), Algorithm::Aes).with_curve("secp256r1"),
                "ECIESwithAES-CBC-secp256r1",
            ),
        ];
        for (algorithm, parameters, name) in cases {
            assert_eq!(algorithm.variant_name(&parameters), name);
            assert_eq!(
                algorithm.default_primitive(&parameters),
                Some(Primitive::Pke),
                "{name}"
            );
        }
        // The cipher sets the names apart.
        let aes = cbc(hashed.clone(), Algorithm::Aes);
        assert_ne!(aes, hashed);
        assert_eq!("ECIES".parse(), Ok(Algorithm::Ecies));
        assert_eq!("DHIES".parse(), Ok(Algorithm::Dhies));
    }

    #[test]
    fn a_block_cipher_in_an_authenticated_mode_is_authenticated_encryption() {
        let cbc = Parameters::default().with_mode(Mode::Cbc);
        let gcm = Parameters::default().with_mode(Mode::Gcm);
        assert_eq!(
            Algorithm::Aes.default_primitive(&cbc),
            Some(Primitive::BlockCipher)
        );
        assert_eq!(Algorithm::Aes.default_primitive(&gcm), Some(Primitive::Ae));
        let ccm = Parameters::default().with_mode(Mode::Ccm);
        assert_eq!(Algorithm::Aes.default_primitive(&ccm), Some(Primitive::Ae));
        assert_eq!(Algorithm::Rsa.default_primitive(&gcm), Some(Primitive::Pke));
    }

    #[test]
    fn a_block_cipher_in_a_mac_mode_is_a_mac() {
        for mode in [Mode::Cmac, Mode::Gmac] {
            let mac = Parameters::default().with_mode(mode.clone());
            for cipher in [
                Algorithm::Aes,
                Algorithm::TripleDes,
                Algorithm::Des,
                Algorithm::Rc2,
                Algorithm::Blowfish,
                Algorithm::Cast5,
                Algorithm::Idea,
                Algorithm::Skipjack,
                Algorithm::Tea,
                Algorithm::Xtea,
                Algorithm::Rc5,
            ] {
                assert_eq!(
                    cipher.default_primitive(&mac),
                    Some(Primitive::Mac),
                    "{cipher} {mode}"
                );
            }
        }
        let cmac = Parameters::default().with_mode(Mode::Cmac);
        assert_eq!(Algorithm::Aes.variant_name(&cmac), "AES-CMAC");
        assert_eq!(Algorithm::TripleDes.variant_name(&cmac), "3DES-CMAC");
        assert_eq!(Algorithm::Blowfish.variant_name(&cmac), "Blowfish-CMAC");
        assert_eq!(
            Algorithm::Rsa.default_primitive(&cmac),
            Some(Primitive::Pke)
        );
        assert_eq!(
            Algorithm::Poly1305.default_primitive(&Parameters::default()),
            Some(Primitive::Mac)
        );
    }

    #[test]
    fn bouncycastle_authenticated_modes_are_authenticated_encryption() {
        for mode in [Mode::Eax, Mode::Ocb, Mode::GcmSiv] {
            let parameters = Parameters::default().with_mode(mode.clone());
            for cipher in [
                Algorithm::Aes,
                Algorithm::TripleDes,
                Algorithm::Des,
                Algorithm::Rc2,
                Algorithm::Blowfish,
                Algorithm::Cast5,
                Algorithm::Idea,
                Algorithm::Skipjack,
                Algorithm::Tea,
                Algorithm::Xtea,
                Algorithm::Rc5,
            ] {
                assert_eq!(
                    cipher.default_primitive(&parameters),
                    Some(Primitive::Ae),
                    "{cipher} {mode}"
                );
            }
        }
        let gcm_siv = bits(256).with_mode(Mode::GcmSiv);
        assert_eq!(Algorithm::Aes.variant_name(&gcm_siv), "AES-256-GCM-SIV");
        let ofb = Parameters::default().with_mode(Mode::Ofb);
        assert_eq!(
            Algorithm::Rc2.default_primitive(&ofb),
            Some(Primitive::BlockCipher)
        );
    }

    #[test]
    fn a_cipher_keyed_from_a_password_takes_javas_name() {
        let md5 = Digest::new(Algorithm::Md5);
        let sha1 = Digest::new(Algorithm::Sha1);
        let sha256 = Digest::new(Algorithm::Sha2).with_bits(256);
        let pbe = |digest: &Digest, derivation| {
            Parameters::default()
                .with_digest(digest.clone())
                .with_derivation(derivation)
        };
        let cases = [
            (
                Algorithm::Des,
                pbe(&md5, KeyDerivation::Pbkdf1),
                "PBEWithMD5AndDES",
            ),
            (
                Algorithm::TripleDes,
                pbe(&md5, KeyDerivation::Other),
                "PBEWithMD5AndTripleDES",
            ),
            (
                Algorithm::TripleDes,
                pbe(&sha1, KeyDerivation::Pkcs12),
                "PBEWithSHA1AndDESede",
            ),
            (
                Algorithm::Rc2,
                pbe(&sha1, KeyDerivation::Pkcs12).with_key_size(40),
                "PBEWithSHA1AndRC2_40",
            ),
            (
                Algorithm::Aes,
                pbe(&sha256, KeyDerivation::Pbkdf2).with_key_size(256),
                "PBEWithHmacSHA256AndAES_256",
            ),
            (
                Algorithm::Aes,
                pbe(&sha256, KeyDerivation::Pbkdf2)
                    .with_key_size(128)
                    .with_mode(Mode::Cbc)
                    .with_padding(Padding::Pkcs5),
                "PBEWithHmacSHA256AndAES_128-CBC-PKCS5",
            ),
        ];
        for (algorithm, parameters, name) in cases {
            assert_eq!(algorithm.variant_name(&parameters), name);
        }

        // A password-derived key with no digest still differs from a plain key.
        let no_digest = bits(256).with_derivation(KeyDerivation::Pbkdf2);
        assert_eq!(Algorithm::Aes.variant_name(&no_digest), "PBEWithAES_256");

        // The cipher decides the primitive, as for a key that is not derived.
        let rc4 = pbe(&sha1, KeyDerivation::Pkcs12).with_key_size(128);
        assert_eq!(
            Algorithm::Rc4.default_primitive(&rc4),
            Some(Primitive::StreamCipher)
        );
        assert_eq!(
            Algorithm::Des.default_primitive(&pbe(&md5, KeyDerivation::Pbkdf1)),
            Some(Primitive::BlockCipher)
        );
    }

    #[test]
    fn a_truncated_sha2_is_named_with_the_length_it_was_cut_from() {
        let sha512_256 = bits(256).with_truncated_from(512);
        let sha512_224 = bits(224).with_truncated_from(512);
        assert_eq!(sha512_256.length().as_deref(), Some("512/256"));
        assert_eq!(bits(256).length().as_deref(), Some("256"));
        assert_eq!(Parameters::default().length(), None);
        let no_length = Parameters::default().with_truncated_from(512);
        assert_eq!(no_length.length().as_deref(), Some("512/t"));

        assert_eq!(Algorithm::Sha2.variant_name(&sha512_256), "SHA-512/256");
        assert_eq!(Algorithm::Sha2.variant_name(&sha512_224), "SHA-512/224");
        assert_eq!(Algorithm::Sha2.variant_name(&no_length), "SHA-512/t");
        assert_eq!(Algorithm::Sha2.variant_name(&bits(256)), "SHA-256");
        assert_eq!(
            Algorithm::Sha2.default_primitive(&sha512_256),
            Some(Primitive::Hash)
        );

        let digest = Digest::new(Algorithm::Sha2)
            .with_bits(256)
            .with_truncated_from(512);
        assert_eq!(digest.to_string(), "SHA-512/256");
        let over = Parameters::default().with_digest(digest.clone());
        assert_eq!(Algorithm::Rsa.variant_name(&over), "SHA512/256withRSA");
        assert_eq!(Algorithm::Hmac.variant_name(&over), "HMAC-SHA512/256");
        let pbe = over
            .with_key_size(128)
            .with_derivation(KeyDerivation::Pbkdf2);
        assert_eq!(
            Algorithm::Aes.variant_name(&pbe),
            "PBEWithHmacSHA512/256AndAES_128"
        );
        let no_length_digest = Digest::new(Algorithm::Sha2).with_truncated_from(512);
        assert_eq!(
            Algorithm::Rsa.variant_name(&Parameters::default().with_digest(no_length_digest)),
            "SHA512/twithRSA"
        );

        // A truncation shows wherever a length does, so parameters that
        // differ still give names that differ.
        let cut_cipher = bits(128)
            .with_truncated_from(512)
            .with_derivation(KeyDerivation::Pbkdf2);
        assert_eq!(
            Algorithm::Aes.variant_name(&cut_cipher),
            "PBEWithAES_512/128"
        );
    }

    #[test]
    fn a_key_derivation_displays_under_its_standard_name() {
        let names = [
            (KeyDerivation::Pbkdf1, "PBKDF1"),
            (KeyDerivation::Pkcs12, "PKCS12"),
            (KeyDerivation::Pbkdf2, "PBKDF2"),
            (KeyDerivation::Other, "other"),
        ];
        for (derivation, name) in names {
            assert_eq!(derivation.to_string(), name);
        }
    }

    #[test]
    fn chacha20_with_poly1305_is_authenticated_encryption() {
        let poly1305 = |name: &str| Parameters::default().with_mode(Mode::Other(name.to_owned()));
        for name in ["Poly1305", "POLY1305"] {
            assert_eq!(
                Algorithm::ChaCha20.default_primitive(&poly1305(name)),
                Some(Primitive::Ae),
                "{name}"
            );
        }
        assert_eq!(
            Algorithm::ChaCha20.default_primitive(&Parameters::default()),
            Some(Primitive::StreamCipher)
        );
        assert_eq!(
            Algorithm::ChaCha20.default_primitive(&poly1305("Poly1305-AES")),
            Some(Primitive::StreamCipher)
        );
        assert_eq!(
            Algorithm::Aes.default_primitive(&poly1305("Poly1305")),
            Some(Primitive::BlockCipher)
        );
    }
}
