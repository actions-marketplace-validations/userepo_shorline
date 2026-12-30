//! Algorithm names as Java code writes them, read into the shared model.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use shorline_core::{
    Algorithm, Digest, Kdf, KeyDerivation, Mode, Padding, Parameters, Primitive, Protocol,
};

use crate::rules::{NameSyntax, RuleError};

/// What a written name means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Named {
    pub(crate) algorithm: Algorithm,
    pub(crate) parameters: Parameters,
    /// What the name does, when the family alone does not say.
    pub(crate) primitive: Option<Primitive>,
}

impl Named {
    /// A name no table entry explains, kept as written but in upper case.
    ///
    /// Java ignores the case of an algorithm name, so two spellings of one
    /// name must come out as one algorithm.
    fn other(written: &str) -> Self {
        Self {
            algorithm: Algorithm::Other(written.to_ascii_uppercase()),
            parameters: Parameters::default(),
            primitive: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NameFile {
    #[serde(default)]
    algorithm: Vec<RawName>,
    #[serde(default)]
    curve: Vec<RawCurve>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawName {
    names: Vec<String>,
    family: String,
    key_size: Option<u32>,
    truncated_from: Option<u32>,
    parameter_set: Option<String>,
    curve: Option<String>,
    mode: Option<String>,
    padding: Option<String>,
    primitive: Option<String>,
    #[serde(default)]
    ambiguous: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCurve {
    name: String,
    #[serde(default)]
    aliases: Vec<String>,
    family: Option<String>,
    #[serde(default)]
    sizes: Vec<u32>,
}

/// Signature names that state no hash but sign a SHA-1 digest: the JDK's
/// `DSA` and `DSS`, and BouncyCastle's `DSA`, `ECDSA` and their
/// deterministic forms. In lower case.
const SHA1_BY_DEFAULT: [&str; 7] = [
    "dsa", "dss", "ecdsa", "ddsa", "detdsa", "ecddsa", "detecdsa",
];

/// The key agreements BouncyCastle names before `with<hash><KDF>`, in lower
/// case, and the table name each reads as. Cofactor (`ECCDH`), unified
/// (`DHU`, `ECCDHU`, `X25519U`, `X448U`) and BSI's ECKA-EG agreement
/// compute Diffie-Hellman secrets, so they read as DH, ECDH, X25519 or
/// X448. MQV computes another secret, and keeps its own families.
const KDF_AGREEMENTS: [(&str, &str); 13] = [
    ("dh", "dh"),
    ("dhu", "dh"),
    ("ecdh", "ecdh"),
    ("eccdh", "ecdh"),
    ("eccdhu", "ecdh"),
    ("eckaeg", "ecdh"),
    ("mqv", "mqv"),
    ("ecmqv", "ecmqv"),
    ("xdh", "xdh"),
    ("x25519", "x25519"),
    ("x25519u", "x25519"),
    ("x448", "x448"),
    ("x448u", "x448"),
];

/// The ends of BouncyCastle's key-agreement names and the KDF each names.
/// `kdf` ends the other two, so it is tried last.
const KDF_SUFFIXES: [(&str, Kdf); 3] = [
    ("hkdf", Kdf::Hkdf),
    ("ckdf", Kdf::Concatenation),
    ("kdf", Kdf::X963),
];

/// The integrated-encryption schemes BouncyCastle names before `with`, in
/// lower case, the table name each reads as, and what it does when that
/// is not encryption. XIES is ECIES over X25519 or X448, `IES` is the
/// provider's other name for DHIES, and `ETSIKEM` is ECIES run as a KEM.
const IES_SCHEMES: [(&str, &str, Option<Primitive>); 5] = [
    ("ecies", "ecies", None),
    ("xies", "ecies", None),
    ("dhies", "dhies", None),
    ("ies", "dhies", None),
    ("etsikem", "ecies", Some(Primitive::Kem)),
];

/// Which hashes a name built on one may give, which depends on whether the
/// text is known to name an algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hashes {
    /// Those in the table, for text whose use is not known, such as a
    /// constant's value. Such text is also read as a transformation only
    /// in full, with a mode or a padding this reader knows.
    Known,
    /// Any, for text known to name an algorithm, such as a call's argument.
    /// One the table lacks is kept by name, so the name still gets its
    /// algorithm's verdict. Text with a slash the table lacks is not
    /// kept: in `SM2withSM3/NONE/NoPadding`, it holds a mode and padding.
    Any,
}

/// The names Shorline understands, keyed without regard to case.
#[derive(Debug, Clone)]
pub(crate) struct NameTable {
    by_name: HashMap<String, Named>,
    /// Names that also mean something other than an algorithm, in lower case.
    ambiguous: HashSet<String>,
    /// Each spelling of a curve the table knows, in lower case, and the
    /// name reports give it.
    curves: HashMap<String, String>,
    /// The family of every key on a curve, by the name reports give the
    /// curve, where only one family runs on it.
    curve_families: HashMap<String, Algorithm>,
    /// The family, a key size that picks a curve for a key of that
    /// family, and the name reports give the curve.
    curve_sizes: Vec<(Algorithm, u32, String)>,
}

impl NameTable {
    /// Reads and checks a name table.
    pub(crate) fn parse(text: &str) -> Result<Self, RuleError> {
        let file: NameFile = toml::from_str(text).map_err(|error| RuleError::Syntax {
            table: "name table",
            source: Box::new(error),
        })?;

        let mut by_name = HashMap::new();
        let mut ambiguous = HashSet::new();
        for raw in file.algorithm {
            let first = raw.names.first().cloned().unwrap_or_default();
            let fault = |reason: String| RuleError::Name {
                name: first.clone(),
                reason,
            };
            if raw.names.is_empty() {
                return Err(fault("an entry needs at least one name".to_owned()));
            }
            let named = read_entry(&raw).map_err(fault)?;
            for name in &raw.names {
                if name.trim().is_empty() {
                    return Err(fault("a name is empty".to_owned()));
                }
                let key = name.to_ascii_lowercase();
                if by_name.insert(key, named.clone()).is_some() {
                    return Err(fault(format!("`{name}` is listed twice")));
                }
            }
            for name in &raw.ambiguous {
                if !raw.names.iter().any(|own| own.eq_ignore_ascii_case(name)) {
                    return Err(fault(format!(
                        "`{name}` is marked ambiguous but is not one of the entry's names"
                    )));
                }
                ambiguous.insert(name.to_ascii_lowercase());
            }
        }

        let mut curves = HashMap::new();
        let mut curve_families = HashMap::new();
        let mut curve_sizes = Vec::new();
        for raw in file.curve {
            let fault = |reason: String| RuleError::Name {
                name: raw.name.clone(),
                reason,
            };
            if let Some(family) = &raw.family {
                let family: Algorithm =
                    family.parse().map_err(|error| fault(format!("{error}")))?;
                for size in &raw.sizes {
                    curve_sizes.push((family.clone(), *size, raw.name.clone()));
                }
                curve_families.insert(raw.name.clone(), family);
            } else if !raw.sizes.is_empty() {
                return Err(fault("a curve's size needs its family".to_owned()));
            }
            for spelling in std::iter::once(&raw.name).chain(&raw.aliases) {
                if spelling.trim().is_empty() || spelling.trim() != spelling {
                    return Err(fault(
                        "a curve name is empty or has space around it".to_owned(),
                    ));
                }
                let key = spelling.to_ascii_lowercase();
                if curves.insert(key, raw.name.clone()).is_some() {
                    return Err(fault(format!("`{spelling}` is listed twice")));
                }
            }
        }
        Ok(Self {
            by_name,
            ambiguous,
            curves,
            curve_families,
            curve_sizes,
        })
    }

    /// Reads `written` in whichever syntax explains it: a signature first,
    /// then a plain name or a transformation.
    ///
    /// For text whose use is not known, such as a constant's value. A
    /// name built on a hash must therefore give one the table knows:
    /// `signWithRSA` is not a signature over a hash called `sign`. A
    /// transformation must be whole, with a mode or a padding this reader
    /// knows: `aes/keys` is a path, and no AES in a mode called `keys`.
    pub(crate) fn resolve_any(&self, written: &str) -> Named {
        let written = written.trim();
        self.signature(written, Hashes::Known)
            .unwrap_or_else(|| self.transformation(written, Hashes::Known))
    }

    /// Whether `written` is a name that also means something other than
    /// an algorithm, such as `EC` for a key type.
    pub(crate) fn is_ambiguous(&self, written: &str) -> bool {
        self.ambiguous
            .contains(&written.trim().to_ascii_lowercase())
    }

    /// The name reports give the curve written as `written`: the table's
    /// own spelling when it knows the curve, else the text as written.
    pub(crate) fn curve(&self, written: &str) -> String {
        let written = written.trim();
        self.curves
            .get(&written.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| written.to_owned())
    }

    /// The family a key of `algorithm` on the curve of `parameters` has,
    /// where the curve settles it and `algorithm` does not: an EC or ECDH
    /// key on X25519 or X448 is XDH, and one on Ed25519 or Ed448 is EdDSA,
    /// since EC and ECDH do not run on those curves. `None` where
    /// `algorithm` stays.
    pub(crate) fn curve_family(
        &self,
        algorithm: &Algorithm,
        parameters: &Parameters,
    ) -> Option<&Algorithm> {
        if !matches!(algorithm, Algorithm::Ec | Algorithm::Ecdh) {
            return None;
        }
        self.curve_families.get(parameters.curve.as_deref()?)
    }

    /// The curve a key of `algorithm` with the size in `parameters` is on,
    /// where the size picks it: an XDH key of 255 or 256 bits is on X25519,
    /// and one of 448 on X448, as BouncyCastle picks them. The JDK takes 255
    /// and 448 alone. `None` where `parameters` names a curve already, or no
    /// curve of the family has that size.
    pub(crate) fn sized_curve(
        &self,
        algorithm: &Algorithm,
        parameters: &Parameters,
    ) -> Option<&str> {
        if parameters.curve.is_some() {
            return None;
        }
        let size = parameters.key_size?;
        self.curve_sizes
            .iter()
            .find(|(family, bits, _)| family == algorithm && *bits == size)
            .map(|(_, _, curve)| curve.as_str())
    }

    /// Reads `written`, a name in the given syntax, known to name an
    /// algorithm: a call's argument, or a rule's own name.
    ///
    /// A name this table cannot explain comes back in upper case under
    /// [`Algorithm::Other`], so a report shows it and gives no verdict.
    pub(crate) fn resolve(&self, syntax: NameSyntax, written: &str) -> Named {
        let written = written.trim();
        match syntax {
            NameSyntax::Plain => self.plain(written, Hashes::Any),
            NameSyntax::Transformation => {
                self.as_cipher_runs_it(self.transformation(written, Hashes::Any))
            }
            NameSyntax::Signature => self
                .signature(written, Hashes::Any)
                .unwrap_or_else(|| Named::other(written)),
            NameSyntax::Key => {
                let named = self.plain(written, Hashes::Any);
                // A plain name can hold a slash, as `SHA-512/256` does,
                // so the whole name is tried first.
                let first = written
                    .split_once('/')
                    .map(|(first, _)| first.trim())
                    .filter(|first| !first.is_empty());
                match (&named.algorithm, first) {
                    (Algorithm::Other(_), Some(first)) => self.plain(first, Hashes::Any),
                    _ => named,
                }
            }
        }
    }

    fn plain(&self, written: &str, hashes: Hashes) -> Named {
        let lower = written.to_ascii_lowercase();
        self.by_name
            .get(&lower)
            .cloned()
            .or_else(|| self.hmac(&lower))
            .or_else(|| self.cipher_mac(&lower))
            .or_else(|| self.poly1305(&lower))
            .or_else(|| self.password_based(&lower))
            .or_else(|| self.key_derivation(&lower))
            .or_else(|| self.key_agreement(&lower, hashes))
            .or_else(|| self.sm2_encryption(&lower, hashes))
            .or_else(|| self.integrated_encryption(&lower, hashes))
            .unwrap_or_else(|| Named::other(written))
    }

    /// `named` with what a `Cipher` call runs where its name does not say.
    /// BouncyCastle's integrated encryption hashes with SHA-1 unless the
    /// name gives a hash: `ECIES` there is `ECIESwithSHA1`. Elsewhere,
    /// as in a key pair generator or a constant, the name states no hash.
    fn as_cipher_runs_it(&self, mut named: Named) -> Named {
        if is_integrated_encryption(&named.algorithm) && named.parameters.digest.is_none() {
            named.parameters.digest = self.digest("sha1");
            named.parameters.kdf = Some(Kdf::X963);
        }
        named
    }

    /// Integrated encryption as BouncyCastle names it:
    /// `<scheme>with<hash>`, `<scheme>with<hash>and<cipher>-<mode>` or
    /// `<scheme>with<cipher>-<mode>`, such as `ECIESwithSHA256andAES-CBC`.
    /// The hash runs in X9.63's KDF and in the MAC.
    fn integrated_encryption(&self, lower: &str, hashes: Hashes) -> Option<Named> {
        let (scheme, rest) = lower.split_once("with")?;
        let (_, base, primitive) = IES_SCHEMES.into_iter().find(|(name, ..)| *name == scheme)?;
        let (hash, cipher) = match rest.split_once("and") {
            Some((hash, cipher)) => (Some(hash), Some(cipher)),
            // `ECIESwithAES-CBC`: what ends in a mode is no hash.
            None if ends_in_mode(rest) => (None, Some(rest)),
            None => (Some(rest), None),
        };
        let mut named = self.by_name.get(base)?.clone();
        if let Some(cipher) = cipher {
            let (cipher, mode) = self.block_cipher_in_mode(cipher)?;
            named.parameters.cipher = Some(cipher);
            named.parameters.mode = Some(mode);
        }
        if let Some(hash) = hash {
            named.parameters.digest = Some(self.signed_digest(hash, hashes)?);
            named.parameters.kdf = Some(Kdf::X963);
        }
        if primitive.is_some() {
            named.primitive = primitive;
        }
        Some(named)
    }

    /// `<cipher>-<mode>`, such as `AES-CBC` or `DESEDE-CBC`: a block
    /// cipher the table names with no mode or size of its own, and a mode
    /// this reader knows.
    fn block_cipher_in_mode(&self, lower: &str) -> Option<(Algorithm, Mode)> {
        let (cipher, mode) = lower.rsplit_once('-')?;
        let mode = known_mode(mode)?;
        let named = self.by_name.get(cipher)?;
        let is_bare_block_cipher = named.parameters == Parameters::default()
            && named.algorithm.default_primitive(&named.parameters) == Some(Primitive::BlockCipher);
        is_bare_block_cipher.then(|| (named.algorithm.clone(), mode))
    }

    /// Key agreement and the KDF that turns its secret into a key, as
    /// BouncyCastle names them: `<agreement>with<hash><KDF>`, such as
    /// `ECDHwithSHA256KDF`, `ECCDHUwithSHA384CKDF` or `X25519withSHA256HKDF`.
    fn key_agreement(&self, lower: &str, hashes: Hashes) -> Option<Named> {
        let (agreement, rest) = lower.split_once("with")?;
        let (_, base) = KDF_AGREEMENTS
            .into_iter()
            .find(|(name, _)| *name == agreement)?;
        let (hash, kdf) = KDF_SUFFIXES
            .into_iter()
            .find_map(|(suffix, kdf)| Some((rest.strip_suffix(suffix)?, kdf)))?;
        let mut named = self.by_name.get(base)?.clone();
        named.parameters.digest = Some(self.signed_digest(hash, hashes)?);
        named.parameters.kdf = Some(kdf);
        Some(named)
    }

    /// SM2 encryption, `SM2with<hash>`, such as `SM2withSM3`. The hash
    /// derives the key, in X9.63's KDF, and checks the message. Hash
    /// first, as in `SM3withSM2`, is a signature.
    fn sm2_encryption(&self, lower: &str, hashes: Hashes) -> Option<Named> {
        let hash = lower.strip_prefix("sm2with")?;
        let mut named = self.by_name.get("sm2")?.clone();
        named.parameters.digest = Some(self.signed_digest(hash, hashes)?);
        named.parameters.kdf = Some(Kdf::X963);
        Some(named)
    }

    /// `HmacSHA256`, and the `HMAC-SHA256` and `HMAC/SHA256` some providers accept.
    fn hmac(&self, lower: &str) -> Option<Named> {
        let hash = lower.strip_prefix("hmac")?.trim_start_matches(['-', '/']);
        Some(Named {
            algorithm: Algorithm::Hmac,
            parameters: Parameters::default().with_digest(self.digest(hash)?),
            primitive: None,
        })
    }

    /// A MAC computed with a block cipher: `AESCMAC`, `DESEDECMAC`, `AES-GMAC`,
    /// and the same with or without the hyphen.
    fn cipher_mac(&self, lower: &str) -> Option<Named> {
        let (cipher, mode) = match lower.strip_suffix("cmac") {
            Some(cipher) => (cipher, Mode::Cmac),
            None => (lower.strip_suffix("gmac")?, Mode::Gmac),
        };
        let cipher = cipher.strip_suffix('-').unwrap_or(cipher);
        let algorithm = self.bare_family(cipher)?;
        // BouncyCastle offers CMAC over these four ciphers, and GMAC,
        // which needs a 128-bit block, over AES alone.
        let offered = if mode == Mode::Cmac {
            matches!(
                algorithm,
                Algorithm::Aes | Algorithm::Des | Algorithm::TripleDes | Algorithm::Blowfish
            )
        } else {
            *algorithm == Algorithm::Aes
        };
        offered.then(|| Named {
            algorithm: algorithm.clone(),
            parameters: Parameters::default().with_mode(mode),
            primitive: None,
        })
    }

    /// Poly1305 alone is a table name; keyed through AES it is
    /// `POLY1305-AES`, or `POLY1305AES`.
    fn poly1305(&self, lower: &str) -> Option<Named> {
        let cipher = lower.strip_prefix("poly1305")?;
        let cipher = cipher.strip_prefix('-').unwrap_or(cipher);
        // Poly1305 needs a 128-bit block, as GMAC does.
        (*self.bare_family(cipher)? == Algorithm::Aes).then(|| Named {
            algorithm: Algorithm::Poly1305,
            parameters: Parameters::default(),
            primitive: None,
        })
    }

    /// The family `lower` names when the name fixes nothing more, as
    /// `AES` and `DESede` do and `AES_256` and `AESWrap` do not.
    fn bare_family(&self, lower: &str) -> Option<&Algorithm> {
        let named = self.by_name.get(lower)?;
        (named.parameters == Parameters::default()).then_some(&named.algorithm)
    }

    /// `PBEWith<digest>And<cipher>`, a cipher keyed from a password, such
    /// as `PBEWithMD5AndDES` or `PBEWithHmacSHA256AndAES_256`.
    ///
    /// The name does not state how the key is derived: the digest, cipher
    /// and key size imply it. Names that no known scheme gives, and
    /// BouncyCastle's longer forms such as
    /// `PBEWithSHA256And256BitAES-CBC-BC`, are not read. Another spelling
    /// the table knows for the digest or cipher, such as `SHA` for `SHA1`,
    /// reads the same.
    fn password_based(&self, lower: &str) -> Option<Named> {
        let (hash, cipher) = lower.strip_prefix("pbewith")?.split_once("and")?;
        let (through_hmac, hash) = hash
            .strip_prefix("hmac")
            .map_or((false, hash), |hash| (true, hash));
        let digest = self.digest(hash)?;
        let mut named = self.password_cipher(cipher)?;
        let sized = named.parameters.key_size.is_some();
        let derivation = match (&digest.algorithm, &named.algorithm) {
            // PKCS #5 v2: `PBEWithHmacSHA256AndAES_256`, with AES at
            // 128 or 256 bits.
            (Algorithm::Sha1 | Algorithm::Sha2, Algorithm::Aes)
                if through_hmac && matches!(named.parameters.key_size, Some(128 | 256)) =>
            {
                KeyDerivation::Pbkdf2
            }
            _ if through_hmac => return None,
            // PKCS #5 v1.5: `PBEWithMD5AndDES`, `PBEWithSHA1AndRC2`.
            (
                Algorithm::Md2 | Algorithm::Md5 | Algorithm::Sha1,
                Algorithm::Des | Algorithm::Rc2,
            ) if !sized => KeyDerivation::Pbkdf1,
            // PKCS #12: `PBEWithSHA1AndRC2_40`, `PBEWithSHA1AndRC4_128`,
            // `PBEWithSHA1AndDESede`.
            (Algorithm::Sha1, Algorithm::Rc2 | Algorithm::Rc4) if sized => KeyDerivation::Pkcs12,
            (Algorithm::Sha1, Algorithm::TripleDes) if cipher == "desede" => KeyDerivation::Pkcs12,
            // The JDK's own scheme, the one name that spells 3DES this way.
            (Algorithm::Md5, Algorithm::TripleDes) if cipher == "tripledes" => KeyDerivation::Other,
            _ => return None,
        };
        named.parameters.digest = Some(digest);
        named.parameters.derivation = Some(derivation);
        Some(named)
    }

    /// A key-derivation function and its hash: `PBKDF2WithHmac<hash>` or
    /// `HKDF-<hash>`, such as `PBKDF2WithHmacSHA256`.
    ///
    /// BouncyCastle ends two PBKDF2 names with how the password becomes
    /// bytes, as in `PBKDF2WithHmacSHA1AndUTF8`, which changes no
    /// algorithm. It writes a truncated SHA-512 there as `SHA512-256`, with
    /// a hyphen. Over a hash the table lacks, the name is not read.
    fn key_derivation(&self, lower: &str) -> Option<Named> {
        let (algorithm, hash) = if let Some(hash) = lower.strip_prefix("pbkdf2withhmac") {
            let hash = hash
                .strip_suffix("andutf8")
                .or_else(|| hash.strip_suffix("and8bit"))
                .unwrap_or(hash);
            (Algorithm::Pbkdf2, hash)
        } else {
            (Algorithm::Hkdf, lower.strip_prefix("hkdf-")?)
        };
        let digest = match hash.strip_prefix("sha512-") {
            Some(bits) => self.digest(&format!("sha512/{bits}")),
            None => self.digest(hash),
        }?;
        Some(Named {
            algorithm,
            parameters: Parameters::default().with_digest(digest),
            primitive: None,
        })
    }

    /// The cipher of a password-based name: a table name with no mode of
    /// its own, or RC2 or RC4 with a key size. Which family fits which
    /// digest is for the caller to check.
    fn password_cipher(&self, lower: &str) -> Option<Named> {
        let named = self
            .by_name
            .get(lower)
            .cloned()
            .or_else(|| self.sized_rc_cipher(lower))?;
        named.parameters.mode.is_none().then_some(named)
    }

    /// RC2 or RC4 at 40 or 128 bits, as in `RC2_40`: the sizes PKCS #12
    /// gives them, written the one way only password-based names use.
    fn sized_rc_cipher(&self, lower: &str) -> Option<Named> {
        let (name, bits) = lower.rsplit_once('_')?;
        let bits = match bits {
            "40" => 40,
            "128" => 128,
            _ => return None,
        };
        let mut named = self.by_name.get(name)?.clone();
        if !matches!(named.algorithm, Algorithm::Rc2 | Algorithm::Rc4) {
            return None;
        }
        named.parameters.key_size = Some(bits);
        Some(named)
    }

    /// The hash `lower` names, when it names one.
    fn digest(&self, lower: &str) -> Option<Digest> {
        let named = self.by_name.get(lower)?;
        hash_digest(&named.algorithm, &named.parameters)
    }

    /// `algorithm`, or `algorithm/mode/padding`.
    fn transformation(&self, written: &str, hashes: Hashes) -> Named {
        // A name whose slash is its own, such as `HMAC/SHA256`, is read
        // whole: `HMAC` on its own is a name too, and `SHA256` no mode.
        let whole = self.plain(written, hashes);
        if !matches!(whole.algorithm, Algorithm::Other(_)) {
            return whole;
        }
        let mut parts = transformation_parts(written).map(str::trim);
        let (Some(name), mode_part, padding_part, None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Named::other(written);
        };
        let mut named = self.plain(name, hashes);
        if !encrypts(&named.algorithm) {
            // The whole transformation and not only its first part, so
            // the report shows the mode and padding the code asks for too.
            return Named::other(written);
        }
        // Text whose use is not known can be a path or a label that starts
        // with a cipher's name, such as `aes/keys`. Java takes a
        // transformation with a mode and a padding or with neither, so one
        // has three parts, and this reader knows its mode or its padding.
        // `PKCS1` is a key format too, so `rsa/private/pkcs1` is a path.
        if hashes == Hashes::Known
            && !padding_part.is_some_and(|padding| {
                is_padding(padding) && !padding.eq_ignore_ascii_case("pkcs1")
                    || mode_part.is_some_and(is_mode)
            })
        {
            return Named::other(written);
        }

        // BouncyCastle's integrated encryption takes a mode and a padding
        // in its name and neither picks an algorithm: the padding does
        // nothing, and the one mode it takes besides NONE, DHAES, changes
        // only what goes into its KDF. A block cipher inside it has its
        // mode in the name, as in `ECIESwithAES-CBC`.
        let (mode_part, padding_part) = match (mode_part, padding_part) {
            _ if is_integrated_encryption(&named.algorithm) => (None, None),
            // RSA has no modes, so a known padding in the mode's place is
            // the padding.
            (Some(part), None) if named.algorithm == Algorithm::Rsa && is_padding(part) => {
                (None, Some(part))
            }
            parts => parts,
        };
        if let Some(mode) = mode_part.and_then(mode) {
            // Java makes a transformation name a mode even where none
            // applies: `RSA/ECB/…` is how code asks for plain RSA, and
            // `AESWrap/ECB/NoPadding` for key wrap. A mode the name
            // already fixes stays.
            let is_block_cipher = named.algorithm.default_primitive(&Parameters::default())
                == Some(Primitive::BlockCipher);
            if named.parameters.mode.is_none() && (is_block_cipher || mode != Mode::Ecb) {
                named.parameters.mode = Some(mode);
            }
        }
        if let Some(padding) = padding_part.and_then(padding) {
            // Where nothing is padded anyway, `NoPadding` says nothing:
            // `AES/GCM/NoPadding` is `AES/GCM`, and SM2, which encrypts
            // with a key its KDF derives, pads nothing either. Elsewhere
            // it is a real choice.
            let takes_no_padding = named.parameters.mode.as_ref().is_some_and(pads_nothing)
                || named.algorithm == Algorithm::Sm2
                || named.algorithm.default_primitive(&Parameters::default())
                    == Some(Primitive::StreamCipher);
            if padding != Padding::NoPadding || !takes_no_padding {
                named.parameters.padding = Some(padding);
            }
        }
        named
    }

    /// A name of its own, such as `Ed25519`, or `<digest>with<algorithm>`.
    fn signature(&self, written: &str, hashes: Hashes) -> Option<Named> {
        let lower = written.to_ascii_lowercase();
        let Some(named) = self.by_name.get(&lower) else {
            return self.digest_with_algorithm(&lower, hashes);
        };
        let mut named = named.clone();
        // A call that signs under one of these names hashes with SHA-1,
        // though the name does not say so. In a constant, `DSA` may be a
        // key type, which has no hash.
        if hashes == Hashes::Any && SHA1_BY_DEFAULT.contains(&lower.as_str()) {
            named.parameters.digest = self.digest("sha1");
        }
        Some(named)
    }

    /// `<digest>with<algorithm>`, then an optional `and<mask function>` or
    /// `/<padding>`, then an optional `in<format>`.
    ///
    /// Two older forms read the same: `SHA1/DSA` and `DSAwithSHA1`. SM2
    /// written first is encryption, not a signature: `SM2withSHA256`. OAEP
    /// is encryption either way round.
    fn digest_with_algorithm(&self, lower: &str, hashes: Hashes) -> Option<Named> {
        let (first, second) = lower.split_once("with").or_else(|| lower.split_once('/'))?;
        let reversed = self.digest(second).is_some();
        let (digest, scheme) = if reversed {
            (second, first)
        } else {
            (first, second)
        };
        // `SHA256withECDSAinP1363Format` names how the signature is
        // encoded, which does not change the algorithm.
        let scheme = match scheme.rsplit_once("in") {
            Some((scheme, format)) if format.ends_with("format") => scheme,
            _ => scheme,
        };
        let (scheme, padding) = if let Some((scheme, mask)) = scheme.split_once("and") {
            // The mask functions PSS is used with.
            if !matches!(mask, "mgf1" | "shake128" | "shake256") {
                return None;
            }
            (scheme, Some(Padding::Pss))
        } else if let Some((scheme, padding)) = scheme.split_once('/') {
            let padding = match padding {
                "pss" => Padding::Pss,
                "x9.31" => Padding::X931,
                "iso9796-2" => Padding::Other(padding.to_ascii_uppercase()),
                _ => return None,
            };
            (scheme, Some(padding))
        } else {
            (scheme, None)
        };

        let mut named = self.by_name.get(scheme)?.clone();
        // `NONEwithRSA` signs data the caller has already hashed, or, as
        // `NONEwithEdDSA`, data the algorithm hashes itself.
        let is_hashed = digest != "none";
        match named.algorithm {
            Algorithm::Rsa if named.parameters.padding == Some(Padding::Oaep) => return None,
            Algorithm::Rsa => {}
            Algorithm::Sm2 if reversed => return None,
            Algorithm::Dsa | Algorithm::Ecdsa | Algorithm::Ecnr | Algorithm::Sm2
                if padding.is_none() => {}
            Algorithm::EdDsa if padding.is_none() && !is_hashed => {}
            _ => return None,
        }
        if padding.is_some() {
            named.parameters.padding = padding;
        }
        if is_hashed {
            named.parameters.digest = Some(self.signed_digest(digest, hashes)?);
        }
        Some(named)
    }

    /// The hash a signature's name starts with. A name the table has for
    /// something else, such as a cipher, is not one.
    fn signed_digest(&self, lower: &str, hashes: Hashes) -> Option<Digest> {
        match self.by_name.get(lower) {
            Some(named) => hash_digest(&named.algorithm, &named.parameters),
            None => (hashes == Hashes::Any && !lower.is_empty() && !lower.contains('/'))
                .then(|| Digest::new(Algorithm::Other(lower.to_ascii_uppercase()))),
        }
    }
}

/// One table entry as the model's types; the error is what is wrong with it.
fn read_entry(raw: &RawName) -> Result<Named, String> {
    let algorithm: Algorithm = raw.family.parse().map_err(|error| format!("{error}"))?;
    let mode = raw
        .mode
        .as_deref()
        .map(|text| match mode(text) {
            // The table's own spelling is the one reports show.
            Some(Mode::Other(_)) => Ok(Mode::Other(text.to_owned())),
            Some(known) => Ok(known),
            None => Err(format!("`{text}` is not a mode")),
        })
        .transpose()?;
    let padding = raw.padding.as_deref().map(table_padding).transpose()?;
    let primitive = raw
        .primitive
        .as_deref()
        .map(str::parse::<Primitive>)
        .transpose()
        .map_err(|error| error.to_string())?;

    if let Some(from) = raw.truncated_from {
        // FIPS 180-4 cuts SHA-512 down to a shorter length; nothing else
        // in the table is truncated.
        if algorithm != Algorithm::Sha2 || from != 512 {
            return Err(format!(
                "`truncated_from = {from}` is not SHA-2 cut down from SHA-512"
            ));
        }
        if raw.key_size.is_none_or(|bits| bits >= from) {
            return Err(format!(
                "`truncated_from = {from}` needs a `key_size` below it"
            ));
        }
    }

    let mut parameters = Parameters::default();
    parameters.key_size = raw.key_size;
    parameters.truncated_from = raw.truncated_from;
    parameters.parameter_set.clone_from(&raw.parameter_set);
    parameters.curve.clone_from(&raw.curve);
    parameters.mode = mode;
    parameters.padding = padding;
    Ok(Named {
        algorithm,
        parameters,
        primitive,
    })
}

/// The parts of a transformation, which its slashes separate.
///
/// The slash in a truncated SHA-2 is part of a name and separates nothing:
/// `PBEWithHmacSHA512/224AndAES_128/CBC/PKCS5Padding`,
/// `RSA/ECB/OAEPWithSHA-512/256AndMGF1Padding`. Java knows it by the `512`
/// before the slash and the `2` after it, and so does this.
fn transformation_parts(written: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(written);
    std::iter::from_fn(move || {
        let text = rest?;
        let separator = text.match_indices('/').find_map(|(at, _)| {
            let (before, after) = text.split_at_checked(at)?;
            let after = after.strip_prefix('/')?;
            let inside_a_name = before.ends_with("512") && after.starts_with('2');
            (!inside_a_name).then_some((before, after))
        });
        let (part, after) = match separator {
            Some((part, after)) => (part, Some(after)),
            None => (text, None),
        };
        rest = after;
        Some(part)
    })
}

/// The mode a transformation names; `None` when it names none.
///
/// A mode this reader has no value for is kept as written, in upper case.
fn mode(written: &str) -> Option<Mode> {
    let lower = written.to_ascii_lowercase();
    // `CFB8` and `OFB64` give the feedback size in bits after the mode.
    let feedback = |prefix: &str| {
        lower
            .strip_prefix(prefix)
            .is_some_and(|bits| bits.chars().all(|c| c.is_ascii_digit()))
    };
    Some(match lower.as_str() {
        "" | "none" => return None,
        "cbc" => Mode::Cbc,
        "ecb" => Mode::Ecb,
        "ccm" => Mode::Ccm,
        "gcm" => Mode::Gcm,
        // SIC, segmented integer counter, is BouncyCastle's name for CTR.
        "ctr" | "sic" => Mode::Ctr,
        "eax" => Mode::Eax,
        "ocb" => Mode::Ocb,
        "gcm-siv" => Mode::GcmSiv,
        _ if feedback("cfb") => Mode::Cfb,
        _ if feedback("ofb") => Mode::Ofb,
        _ => Mode::Other(written.to_ascii_uppercase()),
    })
}

/// The mode `written` names, when it is one this reader has a value for.
fn known_mode(written: &str) -> Option<Mode> {
    mode(written).filter(|mode| !matches!(mode, Mode::Other(_)))
}

/// Whether `written` is a mode this reader has a value for, or `None`, the
/// way to name none.
fn is_mode(written: &str) -> bool {
    written.eq_ignore_ascii_case("none") || known_mode(written).is_some()
}

/// Whether `written` is a padding this reader has a value for.
fn is_padding(written: &str) -> bool {
    padding(written).is_some_and(|padding| !matches!(padding, Padding::Other(_)))
}

/// Whether `lower` ends in `-<mode>`, as `aes-cbc` does.
fn ends_in_mode(lower: &str) -> bool {
    lower
        .rsplit_once('-')
        .is_some_and(|(_, mode)| known_mode(mode).is_some())
}

/// Whether `algorithm` can encrypt, and so can be the first part of a
/// transformation. A text that starts with another name and a slash, such
/// as `md5/files` or `bcrypt/test`, is a path or a label.
fn encrypts(algorithm: &Algorithm) -> bool {
    // SM2 has no primitive of its own, since it also signs.
    *algorithm == Algorithm::Sm2
        || matches!(
            algorithm.default_primitive(&Parameters::default()),
            Some(Primitive::BlockCipher | Primitive::StreamCipher | Primitive::Ae | Primitive::Pke)
        )
}

/// Whether `algorithm` is integrated encryption.
fn is_integrated_encryption(algorithm: &Algorithm) -> bool {
    matches!(algorithm, Algorithm::Ecies | Algorithm::Dhies)
}

/// Whether `mode` pads nothing unless told to: it turns the cipher into a
/// stream, handles a short last block itself as OCB does, steals
/// ciphertext, or wraps a key.
fn pads_nothing(mode: &Mode) -> bool {
    match mode {
        Mode::Gcm
        | Mode::Ccm
        | Mode::Eax
        | Mode::Ocb
        | Mode::GcmSiv
        | Mode::Ctr
        | Mode::Cfb
        | Mode::Ofb => true,
        Mode::Other(name) => matches!(name.as_str(), "CTS" | "KW" | "KWP" | "RFC3211" | "RFC3217"),
        _ => false,
    }
}

/// The padding a transformation names; `None` when it names none.
///
/// A padding this reader has no value for is kept as written, in upper case.
fn padding(written: &str) -> Option<Padding> {
    let lower = written.to_ascii_lowercase();
    Some(match lower.as_str() {
        "" => return None,
        "nopadding" => Padding::NoPadding,
        // Java takes only the first. The second is the same padding in code
        // that gets its name wrong.
        "pkcs1padding" | "pkcs1" => Padding::Pkcs1,
        "pkcs5padding" => Padding::Pkcs5,
        "pkcs7padding" => Padding::Pkcs7,
        "oaeppadding" => Padding::Oaep,
        // `OAEPWithSHA-256AndMGF1Padding` and its relatives.
        _ if lower.starts_with("oaepwith") => Padding::Oaep,
        _ => Padding::Other(written.to_ascii_uppercase()),
    })
}

/// The protocol `written` names where an `SSLContext` is asked for.
///
/// Java ignores the case of the name. `Default` is the context the JDK
/// sets up itself, which is for TLS. A name Java does not take, such as
/// `TLS 1.1`, is the protocol reports show by that name, so that one name
/// in a report is never two protocols.
pub(crate) fn protocol(written: &str) -> Protocol {
    let words: Vec<&str> = written.split_whitespace().collect();
    let name = words.join(" ").to_uppercase();
    match name.as_str() {
        "SSL" => Protocol::Ssl,
        "SSLV2" => Protocol::Ssl2,
        "SSLV3" => Protocol::Ssl3,
        "TLS" | "DEFAULT" => Protocol::Tls,
        "TLSV1" | "TLSV1.0" => Protocol::Tls10,
        "TLSV1.1" => Protocol::Tls11,
        "TLSV1.2" => Protocol::Tls12,
        "TLSV1.3" => Protocol::Tls13,
        "DTLS" => Protocol::Dtls,
        "DTLSV1" | "DTLSV1.0" => Protocol::Dtls10,
        "DTLSV1.2" => Protocol::Dtls12,
        "DTLSV1.3" => Protocol::Dtls13,
        _ => Protocol::known()
            .find(|known| known.to_string() == name)
            .unwrap_or(Protocol::Other(name)),
    }
}

/// The digest a hash makes inside a scheme built on it, when `algorithm`
/// is a hash: its family, length and any truncation.
pub(crate) fn hash_digest(algorithm: &Algorithm, parameters: &Parameters) -> Option<Digest> {
    let is_hash = matches!(
        algorithm,
        Algorithm::Md2
            | Algorithm::Md4
            | Algorithm::Md5
            | Algorithm::Sha1
            | Algorithm::Sha2
            | Algorithm::Sha3
    );
    is_hash.then(|| {
        let mut digest = Digest::new(algorithm.clone());
        digest.bits = parameters.key_size;
        digest.truncated_from = parameters.truncated_from;
        digest
    })
}

/// A mode as reports spell it, such as `GCM-SIV` or `CMAC`. A mode this
/// model has no value for is refused: tables that name modes should fail
/// on a typo.
pub(crate) fn table_mode(text: &str) -> Result<Mode, String> {
    [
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
    ]
    .into_iter()
    .find(|mode| mode.to_string() == text)
    .ok_or_else(|| format!("`{text}` is not a mode"))
}

/// A padding as the tables spell it, which is how reports show it.
pub(crate) fn table_padding(text: &str) -> Result<Padding, String> {
    // The signature formats of ISO 9796-2, which the model has no value
    // for. The first is spelled as a signature's name gives it.
    let iso = ["ISO9796-2", "ISO9796-2-PSS"].map(|name| Padding::Other(name.to_owned()));
    [
        Padding::NoPadding,
        Padding::Pkcs1,
        Padding::Oaep,
        Padding::Pkcs5,
        Padding::Pkcs7,
        Padding::Pss,
        Padding::X931,
    ]
    .into_iter()
    .chain(iso)
    .find(|padding| padding.to_string() == text)
    .ok_or_else(|| format!("`{text}` is not a padding"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> NameTable {
        NameTable::parse(crate::NAMES).unwrap()
    }

    /// The variant name a written name is reported under.
    fn reported(syntax: NameSyntax, written: &str) -> String {
        let named = table().resolve(syntax, written);
        named.algorithm.variant_name(&named.parameters)
    }

    #[test]
    fn a_key_derivation_name_gives_its_hash() {
        for (written, name) in [
            ("PBKDF2WithHmacSHA1", "PBKDF2-HMAC-SHA1"),
            ("pbkdf2withhmacsha256", "PBKDF2-HMAC-SHA256"),
            ("PBKDF2WithHmacSHA512/224", "PBKDF2-HMAC-SHA512/224"),
            // As BouncyCastle writes them.
            ("PBKDF2WITHHMACSHA512-256", "PBKDF2-HMAC-SHA512/256"),
            ("PBKDF2WITHHMACSHA3-384", "PBKDF2-HMAC-SHA3-384"),
            ("PBKDF2WITHHMACSHA1ANDUTF8", "PBKDF2-HMAC-SHA1"),
            ("PBKDF2WithHmacSHA1And8BIT", "PBKDF2-HMAC-SHA1"),
            ("PBKDF2", "PBKDF2"),
            ("PBKDF2WITHASCII", "PBKDF2"),
            ("PBKDF2WITH8BIT", "PBKDF2"),
            ("HKDF-SHA256", "HKDF-SHA256"),
            ("HKDF", "HKDF"),
            ("SCRYPT", "scrypt"),
            ("ARGON2", "Argon2"),
        ] {
            assert_eq!(reported(NameSyntax::Plain, written), name, "{written}");
        }
        // A hash with no family, or none, and text around a name.
        for written in [
            "PBKDF2WithHmacGOST3411",
            "PBKDF2WITHHMACSM3",
            "PBKDF2WithHmac",
            "PBKDF2WithHmacAES",
            "PBKDF2WithHmacSHA512-384",
            "PBKDF2WithSHA256",
            "HKDF-",
            "HKDF-AES",
            "HKDFSHA256",
            "PBKDF-OPENSSL",
        ] {
            let named = table().resolve(NameSyntax::Plain, written);
            assert_eq!(named, Named::other(written));
        }
        // With its hash, a constant is one of these names and nothing else.
        let table = table();
        for (written, ambiguous) in [
            ("PBKDF2WithHmacSHA1", false),
            ("HKDF-SHA256", false),
            ("PBKDF2", true),
            ("HKDF", true),
            ("SCRYPT", true),
            ("Argon2", true),
            ("bcrypt", true),
            ("KDF1", true),
            ("KDF2", true),
            ("ConcatKDF", true),
            ("X942KDF", true),
            ("PBKDF1", true),
            ("PKCS12KDF", true),
            ("EVP_BytesToKey", true),
            ("MGF1", true),
        ] {
            let constant = table.resolve_any(written);
            assert!(
                !matches!(constant.algorithm, Algorithm::Other(_)),
                "{written}"
            );
            assert_eq!(table.is_ambiguous(written), ambiguous, "{written}");
        }
    }

    #[test]
    fn only_what_encrypts_starts_a_transformation() {
        let table = table();
        for path in [
            "bcrypt/test",
            "bcrypt/",
            "scrypt/n/r",
            "argon2/config.json",
            "HKDF-SHA256/AES-GCM",
            "pbkdf2withhmacsha256/1000/salt",
            "mgf1/x",
            "md5/files",
            "sha1/objects",
            "ecdsa/keys",
            "ec/keys",
            "dh/params",
            // These start with a cipher's name.
            "aes/keys",
            "des/config/old",
            "blowfish/images",
            "RC5-32/notes",
            "idea/plugins",
            "IDEA/config/options",
            "tea/green",
            "rc5/release-notes",
            "rsa/keys",
            "RSA/2048",
            // `PKCS1` is a key format as well as a padding.
            "rsa/private/pkcs1",
            "rsa/keys/PKCS1",
            "aes/export/pkcs1",
            "des/legacy/pkcs1",
            // Java takes no transformation of two parts.
            "AES/GCM",
            "tea/none",
        ] {
            assert_eq!(table.resolve_any(path), Named::other(path), "{path}");
        }
        for (written, name) in [
            ("AES/CBC/PKCS5Padding", "AES-CBC-PKCS5"),
            ("RSA/ECB/PKCS1Padding", "RSA-PKCS1"),
            ("RC4/ECB/NoPadding", "RC4"),
            ("SM2/None/NoPadding", "SM2"),
            ("IDEA/CBC/PKCS5Padding", "IDEA-CBC-PKCS5"),
            // Knowing the mode or the padding is enough.
            ("AES/CBC/ISO10126Padding", "AES-CBC-ISO10126PADDING"),
            ("IDEA/PGPCFB/NoPadding", "IDEA-PGPCFB-NoPadding"),
            ("RSA/None/OAEPWithSHA-256AndMGF1Padding", "RSA-OAEP"),
            ("RSA//PKCS1Padding", "RSA-PKCS1"),
            ("RSA/ECB/PKCS1", "RSA-PKCS1"),
            ("RSA/None/ISO9796-1Padding", "RSA-ISO9796-1PADDING"),
        ] {
            let named = table.resolve_any(written);
            assert_eq!(named.algorithm.variant_name(&named.parameters), name);
        }
    }

    #[test]
    fn plain_names_read_without_regard_to_case() {
        let table = table();
        for written in ["RSA", "rsa", "Rsa", " RSA "] {
            assert_eq!(
                table.resolve(NameSyntax::Plain, written).algorithm,
                Algorithm::Rsa
            );
        }
        assert_eq!(reported(NameSyntax::Plain, "DiffieHellman"), "DH");
        assert_eq!(reported(NameSyntax::Plain, "DESede"), "3DES");
        assert_eq!(reported(NameSyntax::Plain, "ARCFOUR"), "RC4");
        assert_eq!(reported(NameSyntax::Plain, "EC"), "EC");
    }

    #[test]
    fn names_that_fix_a_size_or_a_curve_carry_it() {
        assert_eq!(reported(NameSyntax::Plain, "SHA-256"), "SHA-256");
        assert_eq!(reported(NameSyntax::Plain, "SHA3-512"), "SHA3-512");
        assert_eq!(reported(NameSyntax::Plain, "SHA-512/256"), "SHA-512/256");
        assert_eq!(reported(NameSyntax::Plain, "sha512/224"), "SHA-512/224");
        assert_eq!(reported(NameSyntax::Plain, "X25519"), "X25519");
        assert_eq!(reported(NameSyntax::Plain, "Ed448"), "EdDSA-Ed448");
        assert_eq!(reported(NameSyntax::Plain, "ML-KEM-768"), "ML-KEM-768");
    }

    #[test]
    fn an_hmac_name_carries_its_hash() {
        assert_eq!(reported(NameSyntax::Plain, "HmacSHA256"), "HMAC-SHA256");
        assert_eq!(reported(NameSyntax::Plain, "HMACSHA1"), "HMAC-SHA1");
        assert_eq!(reported(NameSyntax::Plain, "HmacMD5"), "HMAC-MD5");
        assert_eq!(reported(NameSyntax::Plain, "HmacMD4"), "HMAC-MD4");
        assert_eq!(reported(NameSyntax::Plain, "HmacSHA3-384"), "HMAC-SHA3-384");
        assert_eq!(
            reported(NameSyntax::Plain, "HmacSHA512/256"),
            "HMAC-SHA512/256"
        );
        assert_eq!(
            reported(NameSyntax::Plain, "HmacSHA512/224"),
            "HMAC-SHA512/224"
        );
        for written in ["HMAC-SHA512", "HMAC/SHA512"] {
            let named = table().resolve(NameSyntax::Plain, written);
            assert_eq!(named.algorithm, Algorithm::Hmac, "{written}");
            assert_eq!(
                named.parameters.digest,
                Some(Digest::new(Algorithm::Sha2).with_bits(512))
            );
        }
        // Not a hash, so not an HMAC this reader can name.
        assert_eq!(
            table().resolve(NameSyntax::Plain, "HmacAES").algorithm,
            Algorithm::Other("HMACAES".to_owned())
        );
    }

    #[test]
    fn an_unknown_name_is_kept_in_upper_case_whatever_its_spelling() {
        let table = table();
        for written in [" Twofish ", "twofish", "TWOFISH"] {
            assert_eq!(
                table.resolve(NameSyntax::Plain, written).algorithm,
                Algorithm::Other("TWOFISH".to_owned())
            );
        }
        let reported = |written| reported(NameSyntax::Transformation, written);
        assert_eq!(
            reported("AES/cts/Iso10126Padding"),
            "AES-CTS-ISO10126PADDING"
        );
        assert_eq!(
            reported("AES/CTS/ISO10126Padding"),
            "AES-CTS-ISO10126PADDING"
        );
        assert_eq!(
            reported("twofish/cbc/pkcs5padding"),
            reported("Twofish/CBC/PKCS5Padding")
        );
    }

    #[test]
    fn a_protocol_is_read_in_any_case_and_by_each_spelling() {
        for (written, expected) in [
            ("SSL", Protocol::Ssl),
            ("SSLv2", Protocol::Ssl2),
            ("SSLv3", Protocol::Ssl3),
            ("TLS", Protocol::Tls),
            ("Default", Protocol::Tls),
            ("TLSv1", Protocol::Tls10),
            ("TLSv1.0", Protocol::Tls10),
            ("TLSv1.1", Protocol::Tls11),
            ("tlsv1.2", Protocol::Tls12),
            (" TLSv1.3 ", Protocol::Tls13),
            ("DTLS", Protocol::Dtls),
            ("DTLSv1", Protocol::Dtls10),
            ("DTLSv1.0", Protocol::Dtls10),
            ("DTLSv1.2", Protocol::Dtls12),
            ("DTLSv1.3", Protocol::Dtls13),
            ("gmtls", Protocol::Other("GMTLS".to_owned())),
            ("TLSv1.10", Protocol::Other("TLSV1.10".to_owned())),
        ] {
            assert_eq!(protocol(written), expected, "{written}");
        }
    }

    #[test]
    fn the_name_a_report_shows_is_read_as_the_protocol_it_stands_for() {
        for known in Protocol::known() {
            let shown = known.to_string();
            for written in [&shown, &shown.to_lowercase(), &shown.replace(' ', " \t ")] {
                assert_eq!(protocol(written), known, "{written}");
            }
        }
    }

    #[test]
    fn a_key_given_a_transformation_is_named_by_its_first_part() {
        let reported = |written| reported(NameSyntax::Key, written);
        assert_eq!(reported("AES"), "AES");
        assert_eq!(reported("HmacSHA256"), "HMAC-SHA256");
        assert_eq!(reported("AES/GCM/NoPadding"), "AES");
        assert_eq!(reported(" DESede / CBC / PKCS5Padding"), "3DES");
        // A name the table lacks is cut the same way.
        assert_eq!(reported("Twofish/CBC/PKCS5Padding"), "TWOFISH");
        assert_eq!(reported("Twofish"), "TWOFISH");
        // With nothing before the slash there is no first part to take.
        assert_eq!(reported("/CBC"), "/CBC");
        // A plain name that holds a slash is read whole.
        assert_eq!(reported("HmacSHA512/256"), "HMAC-SHA512/256");
        assert_eq!(reported("SHA-512/256"), "SHA-512/256");
    }

    #[test]
    fn a_padding_of_none_is_kept_only_where_padding_is_a_choice() {
        let reported = |written| reported(NameSyntax::Transformation, written);
        // A stream mode or a stream cipher pads nothing either way.
        assert_eq!(reported("AES/GCM/NoPadding"), "AES-GCM");
        assert_eq!(reported("AES/CTR/NoPadding"), "AES-CTR");
        assert_eq!(reported("ChaCha20/None/NoPadding"), "ChaCha20");
        // So does ciphertext stealing, in any spelling of the mode.
        assert_eq!(reported("AES/CTS/NoPadding"), "AES-CTS");
        assert_eq!(reported("AES/cts/NoPadding"), "AES-CTS");
        // A block mode without padding, and RSA without it, are choices.
        assert_eq!(reported("AES/CBC/NoPadding"), "AES-CBC-NoPadding");
        assert_eq!(reported("AES/ECB/NoPadding"), "AES-ECB-NoPadding");
        assert_eq!(reported("RSA/ECB/NoPadding"), "RSA-NoPadding");
        assert_eq!(reported("RSA"), "RSA");
        // A padding that is one stays, whatever the mode.
        assert_eq!(reported("AES/CTR/PKCS5Padding"), "AES-CTR-PKCS5");
        // A mode this reader has no value for may still pad, as PCBC does.
        assert_eq!(reported("AES/PCBC/NoPadding"), "AES-PCBC-NoPadding");
    }

    #[test]
    fn a_key_wrap_has_one_name_however_it_is_asked_for() {
        let plain = |written| reported(NameSyntax::Plain, written);
        let transformation = |written| reported(NameSyntax::Transformation, written);

        assert_eq!(plain("AESWrap"), "AES-KW");
        assert_eq!(transformation("AESWrap"), "AES-KW");
        assert_eq!(transformation("AES/KW/NoPadding"), "AES-KW");
        assert_eq!(plain("AESWrap_256"), "AES-256-KW");
        assert_eq!(transformation("AES_256/KW/NoPadding"), "AES-256-KW");

        assert_eq!(plain("AESWrapPad"), "AES-KWP");
        assert_eq!(transformation("AES/KWP/NoPadding"), "AES-KWP");
        assert_eq!(plain("AESWrapPad_128"), "AES-128-KWP");
        assert_eq!(transformation("AES_128/kwp/NoPadding"), "AES-128-KWP");

        // The JDK also takes the older names with the one mode they allow.
        assert_eq!(transformation("AESWrap/ECB/NoPadding"), "AES-KW");
        assert_eq!(
            transformation("AESWrapPad_256/ECB/NoPadding"),
            "AES-256-KWP"
        );

        // Padding the key before wrapping it is another scheme.
        assert_eq!(transformation("AES/KW/PKCS5Padding"), "AES-KW-PKCS5");
    }

    #[test]
    fn a_transformation_gives_mode_and_padding() {
        let named = table().resolve(NameSyntax::Transformation, "AES/CBC/PKCS5Padding");
        assert_eq!(named.algorithm, Algorithm::Aes);
        assert_eq!(named.parameters.mode, Some(Mode::Cbc));
        assert_eq!(named.parameters.padding, Some(Padding::Pkcs5));

        let reported = |written| reported(NameSyntax::Transformation, written);
        assert_eq!(reported("AES/GCM/NoPadding"), "AES-GCM");
        assert_eq!(reported("aes/gcm/nopadding"), "AES-GCM");
        assert_eq!(reported("AES_256/GCM/NoPadding"), "AES-256-GCM");
        assert_eq!(reported("AES/ECB/PKCS5Padding"), "AES-ECB-PKCS5");
        assert_eq!(reported("AES/CFB8/NoPadding"), "AES-CFB");
        assert_eq!(reported("DESede/CBC/PKCS5Padding"), "3DES-CBC-PKCS5");
        assert_eq!(
            reported("AES/CBC/ISO10126Padding"),
            "AES-CBC-ISO10126PADDING"
        );
        assert_eq!(reported("AES"), "AES");
    }

    #[test]
    fn the_ecb_of_an_rsa_transformation_is_not_a_mode() {
        let reported = |written| reported(NameSyntax::Transformation, written);
        assert_eq!(reported("RSA/ECB/PKCS1Padding"), "RSA-PKCS1");
        assert_eq!(reported("RSA/NONE/OAEPPadding"), "RSA-OAEP");
        assert_eq!(
            reported("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"),
            "RSA-OAEP"
        );
        // The slash in a truncated SHA-2 is part of the padding's name.
        assert_eq!(
            reported("RSA/ECB/OAEPWithSHA-512/224AndMGF1Padding"),
            "RSA-OAEP"
        );
        assert_eq!(
            reported(" RSA / ECB / OAEPWithSHA-512/256AndMGF1Padding "),
            "RSA-OAEP"
        );
    }

    #[test]
    fn a_name_that_fixes_a_mode_keeps_it_when_the_transformation_names_none() {
        let named = table().resolve(
            NameSyntax::Transformation,
            "ChaCha20-Poly1305/None/NoPadding",
        );
        assert_eq!(
            named.algorithm.variant_name(&named.parameters),
            "ChaCha20-Poly1305"
        );
        assert_eq!(
            named.algorithm.default_primitive(&named.parameters),
            Some(Primitive::Ae)
        );
    }

    #[test]
    fn a_transformation_of_an_unknown_cipher_is_kept_whole() {
        for written in [
            "Twofish/CBC/PKCS5Padding",
            "RC5-64/CBC/PKCS5Padding",
            "AES/GCM/NoPadding/Extra",
            "RSA/ECB/OAEPWithSHA-512/256AndMGF1Padding/Extra",
            // Only a truncated SHA-2 has a slash of its own.
            "RSA/ECB/OAEPWithSHA-256/512AndMGF1Padding",
            "SHA512/224withRSA",
        ] {
            assert_eq!(
                table().resolve(NameSyntax::Transformation, written),
                Named::other(written)
            );
        }
    }

    #[test]
    fn a_signature_name_gives_digest_and_algorithm() {
        let named = table().resolve(NameSyntax::Signature, "SHA256withRSA");
        assert_eq!(named.algorithm, Algorithm::Rsa);
        assert_eq!(
            named.parameters.digest,
            Some(Digest::new(Algorithm::Sha2).with_bits(256))
        );

        let reported = |written| reported(NameSyntax::Signature, written);
        assert_eq!(reported("SHA256withECDSA"), "SHA256withECDSA");
        assert_eq!(reported("sha256WITHecdsa"), "SHA256withECDSA");
        assert_eq!(reported("SHA1withDSA"), "SHA1withDSA");
        assert_eq!(reported("MD5withRSA"), "MD5withRSA");
        assert_eq!(reported("MD2withRSA"), "MD2withRSA");
        assert_eq!(reported("SHA3-256withRSA"), "SHA3-256withRSA");
        assert_eq!(reported("SHA512/256withRSA"), "SHA512/256withRSA");
        assert_eq!(reported("SHA512/224withRSA"), "SHA512/224withRSA");
        assert_eq!(reported("NONEwithRSA"), "RSA");
        assert_eq!(reported("SHA256withECDSAinP1363Format"), "SHA256withECDSA");
    }

    #[test]
    fn a_pss_signature_is_named_in_any_of_its_spellings() {
        let reported = |written| reported(NameSyntax::Signature, written);
        assert_eq!(reported("RSASSA-PSS"), "RSA-PSS");
        assert_eq!(reported("SHA256withRSAandMGF1"), "SHA256withRSA-PSS");
        assert_eq!(reported("SHA256withRSA/PSS"), "SHA256withRSA-PSS");
        assert_eq!(
            table()
                .resolve(NameSyntax::Signature, "RSASSA-PSS")
                .primitive,
            Some(Primitive::Signature)
        );
    }

    #[test]
    fn a_signature_name_of_its_own_reads_from_the_table() {
        let reported = |written| reported(NameSyntax::Signature, written);
        assert_eq!(reported("Ed25519"), "EdDSA-Ed25519");
        assert_eq!(reported("EdDSA"), "EdDSA");
        assert_eq!(reported("ML-DSA-65"), "ML-DSA-65");
    }

    #[test]
    fn a_signature_name_this_reader_cannot_take_apart_is_kept_whole() {
        for written in [
            "Whirlpoolwith RSA",
            "SHA256withSHA256",
            "SHA256withFoo",
            "SHA256withECDSAandMGF1",
            "SHA256withECDSA/PSS",
            "SHA256withRSAandMGF2",
            "SHA256withRSA/OAEP",
            "SHA256withEd25519",
            "HSS/LMS",
            // A name for something else is not a hash.
            "AESwithRSA",
            "ML-DSA-65withRSA",
            "RSA/ECB/PKCS1Padding",
            // An `in…` that names no signature format.
            "SHA256withRSAinDER",
            "withRSA",
            "/RSA",
        ] {
            assert_eq!(
                table().resolve(NameSyntax::Signature, written),
                Named::other(written),
                "{written}"
            );
        }
    }

    #[test]
    fn a_signature_over_a_hash_the_table_lacks_keeps_its_algorithm() {
        let named = table().resolve(NameSyntax::Signature, "ripemd160WITHrsa");
        assert_eq!(named.algorithm, Algorithm::Rsa);
        assert_eq!(
            named.parameters.digest,
            Some(Digest::new(Algorithm::Other("RIPEMD160".to_owned())))
        );

        let reported = |written| reported(NameSyntax::Signature, written);
        for written in [
            "RIPEMD160withRSA",
            "RIPEMD160withDSA",
            "SHAKE128withECDSA",
            "SM3withSM2",
        ] {
            assert_eq!(reported(written), written);
        }
        assert_eq!(reported("SHAKE256withRSA/PSS"), "SHAKE256withRSA-PSS");
    }

    #[test]
    fn a_signature_reads_the_same_under_each_name_a_provider_gives_it() {
        for (written, name) in [
            ("SHA256withSM2", "SHA256withSM2"),
            ("SHA256withRSASSA-PSS", "SHA256withRSA-PSS"),
            ("SHA256withRSAPSS", "SHA256withRSA-PSS"),
            ("SHA256withRSAandSHAKE128", "SHA256withRSA-PSS"),
            ("NONEwithRSAPSS", "RSA-PSS"),
            ("PSS", "RSA-PSS"),
            ("RawRSASSA-PSS", "RSA-PSS"),
            ("SHA1withRSA/ISO9796-2", "SHA1withRSA-ISO9796-2"),
            ("SHA256withRSA/X9.31", "SHA256withRSA-X9.31"),
            ("SHA512(256)withRSA", "SHA512/256withRSA"),
            ("MD5andSHA1withRSA", "SHA1withRSA"),
            ("SHA256withPLAIN-ECDSA", "SHA256withECDSA"),
            ("SHA256withCVC-ECDSA", "SHA256withECDSA"),
            ("SHA256withECDDSA", "SHA256withECDSA"),
            ("SHA256withDETECDSA", "SHA256withECDSA"),
            ("SHA256withDDSA", "SHA256withDSA"),
            ("SHA256withDETDSA", "SHA256withDSA"),
            ("SHA256/ECDSA", "SHA256withECDSA"),
            ("SHA/DSA", "SHA1withDSA"),
            ("DSAwithSHA1", "SHA1withDSA"),
            ("RawDSA", "DSA"),
            ("NONEwithDSA", "DSA"),
            // Bare names that sign a SHA-1 digest.
            ("DSA", "SHA1withDSA"),
            ("dss", "SHA1withDSA"),
            ("DDSA", "SHA1withDSA"),
            ("DETDSA", "SHA1withDSA"),
            ("ECDSA", "SHA1withECDSA"),
            ("ECDDSA", "SHA1withECDSA"),
            ("DETECDSA", "SHA1withECDSA"),
            ("RawRSA", "RSA"),
            ("NONEwithEdDSA", "EdDSA"),
        ] {
            assert_eq!(reported(NameSyntax::Signature, written), name, "{written}");
        }
    }

    #[test]
    fn a_padding_the_policy_looks_at_is_never_free_form_text() {
        // Free-form text shows the same in a report and gets other dates.
        let padding = |syntax, written| table().resolve(syntax, written).parameters.padding;
        for written in ["SHA256withRSA/X9.31", "SHA256WITHRSA/x9.31"] {
            assert_eq!(
                padding(NameSyntax::Signature, written),
                Some(Padding::X931),
                "{written}"
            );
        }
        assert_eq!(table_padding("X9.31"), Ok(Padding::X931));
        for written in [
            "RSA/ECB/PKCS1Padding",
            "RSA/ECB/PKCS1",
            "RSA/PKCS1",
            "rsa/pkcs1padding",
        ] {
            let named = table().resolve(NameSyntax::Transformation, written);
            assert_eq!(named.parameters.padding, Some(Padding::Pkcs1), "{written}");
            assert_eq!(named.parameters.mode, None, "{written}");
        }
        // A mode alone is no padding, and another cipher has modes.
        assert_eq!(padding(NameSyntax::Transformation, "RSA/ECB"), None);
        assert_eq!(
            padding(NameSyntax::Transformation, "AES/PKCS5Padding"),
            None
        );
    }

    #[test]
    fn text_of_unknown_use_is_a_signature_only_over_a_known_hash() {
        let table = table();
        for written in ["signWithRSA", "RIPEMD160withRSA", "docs/RSA", "withRSA"] {
            assert_eq!(table.resolve_any(written), Named::other(written));
        }
        // A key type has no hash: `DSA` alone is no SHA-1 signature here.
        for written in ["DSA", "ECDSA"] {
            assert_eq!(table.resolve_any(written).parameters.digest, None);
        }
        assert_eq!(
            table.resolve(NameSyntax::Plain, "DSA").parameters.digest,
            None
        );
        for (written, name) in [
            (" SHA256withRSA ", "SHA256withRSA"),
            ("SHA1/DSA", "SHA1withDSA"),
            ("SHA512/256", "SHA-512/256"),
            ("HMAC/SHA256", "HMAC-SHA256"),
            ("AES/CBC/PKCS5Padding", "AES-CBC-PKCS5"),
            ("RSA/ECB/PKCS1Padding", "RSA-PKCS1"),
        ] {
            let named = table.resolve_any(written);
            assert_eq!(
                named.algorithm.variant_name(&named.parameters),
                name,
                "{written}"
            );
        }
    }

    #[test]
    fn bouncycastle_modes_read_as_the_model_names_them() {
        let reported = |written| reported(NameSyntax::Transformation, written);
        // Authenticated modes pad nothing, as GCM does.
        assert_eq!(reported("AES/EAX/NoPadding"), "AES-EAX");
        assert_eq!(reported("AES/OCB/NoPadding"), "AES-OCB");
        assert_eq!(reported("AES/GCM-SIV/NoPadding"), "AES-GCM-SIV");
        assert_eq!(reported("aes/gcm-siv/nopadding"), "AES-GCM-SIV");
        // SIC is CTR under another name.
        assert_eq!(reported("AES/SIC/NoPadding"), reported("AES/CTR/NoPadding"));

        let table = table();
        for (written, mode) in [
            ("AES/EAX/NoPadding", Mode::Eax),
            ("AES/OCB/NoPadding", Mode::Ocb),
            ("AES/GCM-SIV/NoPadding", Mode::GcmSiv),
        ] {
            let named = table.resolve(NameSyntax::Transformation, written);
            assert_eq!(named.parameters.mode, Some(mode), "{written}");
            assert_eq!(
                named.algorithm.default_primitive(&named.parameters),
                Some(Primitive::Ae),
                "{written}"
            );
        }
    }

    #[test]
    fn a_block_cipher_mac_is_the_cipher_in_a_mac_mode() {
        let reported = |written| reported(NameSyntax::Plain, written);
        for written in ["AESCMAC", "AES-CMAC", "aescmac"] {
            assert_eq!(reported(written), "AES-CMAC", "{written}");
        }
        assert_eq!(reported("DESEDECMAC"), "3DES-CMAC");
        assert_eq!(reported("DESede-CMAC"), "3DES-CMAC");
        assert_eq!(reported("DESCMAC"), "DES-CMAC");
        for written in ["AES-GMAC", "AESGMAC"] {
            assert_eq!(reported(written), "AES-GMAC", "{written}");
        }

        let named = table().resolve(NameSyntax::Plain, "AESCMAC");
        assert_eq!(named.algorithm, Algorithm::Aes);
        assert_eq!(named.parameters.mode, Some(Mode::Cmac));
        assert_eq!(
            named.algorithm.default_primitive(&named.parameters),
            Some(Primitive::Mac)
        );
    }

    #[test]
    fn poly1305_is_a_family_alone_or_keyed_through_aes() {
        let table = table();
        for written in ["Poly1305", "POLY1305", "POLY1305-AES", "POLY1305AES"] {
            let named = table.resolve(NameSyntax::Plain, written);
            assert_eq!(named.algorithm, Algorithm::Poly1305, "{written}");
            assert_eq!(named.parameters, Parameters::default(), "{written}");
            assert_eq!(
                named.algorithm.default_primitive(&named.parameters),
                Some(Primitive::Mac)
            );
        }
        assert_eq!(reported(NameSyntax::Plain, "RC2"), "RC2");
    }

    #[test]
    fn a_cipher_with_a_64_bit_block_is_read_by_each_of_its_names() {
        let reported = |written| reported(NameSyntax::Transformation, written);
        for (written, name) in [
            ("Blowfish", "Blowfish"),
            ("BLOWFISH/CBC/PKCS5Padding", "Blowfish-CBC-PKCS5"),
            ("cast5/cfb/nopadding", "CAST5-CFB"),
            ("IDEA", "IDEA"),
            ("SKIPJACK/CTR/NoPadding", "Skipjack-CTR"),
            ("TEA/ECB/NoPadding", "TEA-ECB-NoPadding"),
            ("XTEA", "XTEA"),
            ("RC5", "RC5"),
            ("RC5-32/CBC/NoPadding", "RC5-CBC-NoPadding"),
            // In a call, what follows the slash is a mode, known or not.
            ("IDEA/PGPCFBwithIV", "IDEA-PGPCFBWITHIV"),
        ] {
            assert_eq!(reported(written), name);
        }
        // CMAC is offered over Blowfish alone of these.
        let cmac = table().resolve(NameSyntax::Plain, "BLOWFISHCMAC");
        assert_eq!(cmac.algorithm, Algorithm::Blowfish);
        assert_eq!(cmac.parameters.mode, Some(Mode::Cmac));
        // The old MAC names and the password-based ones are not read.
        for written in ["IDEAMAC", "RC5MAC", "SKIPJACKMAC", "PBEWithSHAAndIDEA-CBC"] {
            assert_eq!(
                table().resolve(NameSyntax::Plain, written),
                Named::other(written),
                "{written}"
            );
        }
    }

    #[test]
    fn a_mac_name_no_provider_offers_is_kept_whole() {
        for written in [
            "CMAC",
            "-CMAC",
            "GMAC",
            "AES--CMAC",
            "TwofishCMAC",
            "RSA-CMAC",
            // A cipher no provider offers CMAC over.
            "RC2CMAC",
            "CAST5CMAC",
            "Blowfish-GMAC",
            "ARCFOUR-CMAC",
            // A name that fixes more than the cipher.
            "AESWrapCMAC",
            "AES_256CMAC",
            "AES_256-GMAC",
            "POLY1305-AES_256",
            // GMAC and Poly1305 need a 128-bit block.
            "DESede-GMAC",
            "POLY1305-DESede",
            "POLY1305-",
            "POLY1305-RSA",
            // CBC-MAC and CCM-MAC are other MACs.
            "DESEDEMAC",
            "AESCCMMAC",
        ] {
            assert_eq!(
                table().resolve(NameSyntax::Plain, written),
                Named::other(written),
                "{written}"
            );
        }
    }

    #[test]
    fn a_password_based_name_gives_digest_cipher_and_derivation() {
        let table = table();
        let md5 = Digest::new(Algorithm::Md5);
        let sha1 = Digest::new(Algorithm::Sha1);
        let sha256 = Digest::new(Algorithm::Sha2).with_bits(256);
        for (written, algorithm, digest, derivation, key_size) in [
            (
                "PBEWithMD5AndDES",
                Algorithm::Des,
                &md5,
                KeyDerivation::Pbkdf1,
                None,
            ),
            (
                "PBEWithSHA1AndDES",
                Algorithm::Des,
                &sha1,
                KeyDerivation::Pbkdf1,
                None,
            ),
            (
                "PBEWithMD5AndRC2",
                Algorithm::Rc2,
                &md5,
                KeyDerivation::Pbkdf1,
                None,
            ),
            (
                "PBEWithMD5AndTripleDES",
                Algorithm::TripleDes,
                &md5,
                KeyDerivation::Other,
                None,
            ),
            (
                "PBEWithSHA1AndDESede",
                Algorithm::TripleDes,
                &sha1,
                KeyDerivation::Pkcs12,
                None,
            ),
            (
                "PBEWithSHA1AndRC2_40",
                Algorithm::Rc2,
                &sha1,
                KeyDerivation::Pkcs12,
                Some(40),
            ),
            (
                "PBEWithSHA1AndRC4_128",
                Algorithm::Rc4,
                &sha1,
                KeyDerivation::Pkcs12,
                Some(128),
            ),
            (
                "PBEWithHmacSHA1AndAES_128",
                Algorithm::Aes,
                &sha1,
                KeyDerivation::Pbkdf2,
                Some(128),
            ),
            (
                "PBEWithHmacSHA256AndAES_256",
                Algorithm::Aes,
                &sha256,
                KeyDerivation::Pbkdf2,
                Some(256),
            ),
        ] {
            let named = table.resolve(NameSyntax::Transformation, written);
            assert_eq!(named.algorithm, algorithm, "{written}");
            assert_eq!(named.parameters.digest.as_ref(), Some(digest), "{written}");
            assert_eq!(named.parameters.derivation, Some(derivation), "{written}");
            assert_eq!(named.parameters.key_size, key_size, "{written}");
            assert_eq!(named.parameters.mode, None, "{written}");
        }
    }

    #[test]
    fn a_password_based_name_is_rebuilt_in_javas_form() {
        let reported = |written| reported(NameSyntax::Transformation, written);
        for written in [
            "PBEWithMD2AndDES",
            "PBEWithMD2AndRC2",
            "PBEWithMD5AndDES",
            "PBEWithMD5AndTripleDES",
            "PBEWithSHA1AndDESede",
            "PBEWithSHA1AndRC2_40",
            "PBEWithHmacSHA256AndAES_256",
        ] {
            assert_eq!(reported(written), written);
        }
        // Case and aliases settle.
        assert_eq!(reported("pbewithmd5anddes"), "PBEWithMD5AndDES");
        assert_eq!(reported("PBEWithSHAAndDES"), "PBEWithSHA1AndDES");
        assert_eq!(
            reported("PBEWithSHA1AndARCFOUR_128"),
            "PBEWithSHA1AndRC4_128"
        );
        // A truncated SHA-2 keeps its slash and its length.
        assert_eq!(
            reported("PBEWithHmacSHA512/224AndAES_128"),
            "PBEWithHmacSHA512/224AndAES_128"
        );
        assert_eq!(
            reported("PBEWithHmacSHA512/256AndAES_256/CBC/PKCS5Padding"),
            "PBEWithHmacSHA512/256AndAES_256-CBC-PKCS5"
        );
        // A transformation adds its mode and padding, as for any cipher.
        assert_eq!(
            reported("PBEWithMD5AndDES/CBC/PKCS5Padding"),
            "PBEWithMD5AndDES-CBC-PKCS5"
        );
        assert_eq!(
            reported(" PBEWithSHA1AndRC4_40 / ECB / NoPadding "),
            "PBEWithSHA1AndRC4_40"
        );
    }

    #[test]
    fn a_password_based_name_no_known_scheme_uses_is_kept_whole() {
        for written in [
            // BouncyCastle's longer forms.
            "PBEWithSHA256And256BitAES-CBC-BC",
            "PBEWithSHAAnd3-KeyTripleDES-CBC",
            "PBEWithSHAAnd40BitRC2-CBC",
            // A digest this reader does not know.
            "PBEWithRIPEMD160AndDES",
            // Pairs no scheme uses.
            "PBEWithMD4AndDES",
            "PBEWithMD2AndTripleDES",
            "PBEWithSHA256AndDES",
            "PBEWithMD5AndAES_256",
            "PBEWithSHA256AndAES_256",
            "PBEWithSHA1AndAES_128",
            "PBEWithSHA1AndRC4",
            "PBEWithMD5AndRC2_40",
            "PBEWithMD5AndDES_56",
            "PBEWithSHA1AndTripleDES",
            "PBEWithMD5AndDESede",
            "PBEWithSHA1And3DES",
            "PBEWithHmacSHA256AndDES",
            "PBEWithHmacSHA1AndDES",
            "PBEWithHmacSHA1AndRC4_128",
            "PBEWithHmacMD5AndAES_128",
            "PBEWithHmacSHA3-256AndAES_256",
            "PBEWithSHA1AndChaCha20",
            "PBEWithHmacSHA256AndAESWrap_256",
            // Sizes no scheme gives the cipher.
            "PBEWithHmacSHA256AndAES",
            "PBEWithHmacSHA256AndAES_192",
            "PBEWithSHA1AndRC2_0",
            "PBEWithSHA1AndRC2_64",
            "PBEWithSHA1AndRC4_256",
            "PBEWithSHA1AndRC2_",
            "PBEWithSHA1AndRC2_+40",
            "PBEWithSHA1AndRC2_040",
            "PBEWithSHA1AndRC2_99999999999",
            "PBEWithSHA1AndAES_256_256",
            "PBEWithSHA1AndRC2_40_40",
            // Not the whole form.
            "PBEWithMD5",
            "PBEWithAndDES",
            "PBEWithMD5AndDES/CBC/PKCS5Padding/Extra",
        ] {
            assert_eq!(
                table().resolve(NameSyntax::Transformation, written),
                Named::other(written),
                "{written}"
            );
        }
    }

    #[test]
    fn only_rc2_and_rc4_take_a_size_after_an_underscore() {
        let table = table();
        let size = |written| {
            table
                .sized_rc_cipher(written)
                .map(|named| (named.algorithm, named.parameters.key_size))
        };
        assert_eq!(size("rc2_40"), Some((Algorithm::Rc2, Some(40))));
        assert_eq!(size("arcfour_128"), Some((Algorithm::Rc4, Some(128))));
        for written in ["aes_128", "des_40", "desede_128", "chacha20_128", "rc2"] {
            assert_eq!(size(written), None, "{written}");
        }
    }

    #[test]
    fn the_slash_in_a_truncated_sha2_separates_nothing() {
        let parts = |written| transformation_parts(written).collect::<Vec<_>>();
        assert_eq!(parts("AES"), ["AES"]);
        assert_eq!(parts(""), [""]);
        assert_eq!(parts("AES/GCM/NoPadding"), ["AES", "GCM", "NoPadding"]);
        assert_eq!(parts("AES//"), ["AES", "", ""]);
        assert_eq!(parts("a/b/c/d"), ["a", "b", "c", "d"]);
        assert_eq!(
            parts("pbeWithHmacSHA512/224AndAES_128/CBC"),
            ["pbeWithHmacSHA512/224AndAES_128", "CBC"]
        );
        assert_eq!(
            parts("RSA/ECB/OAEPWithSHA-512/256AndMGF1Padding"),
            ["RSA", "ECB", "OAEPWithSHA-512/256AndMGF1Padding"]
        );
        // It takes both: `512` before the slash and `2` after it.
        assert_eq!(parts("SHA512/384"), ["SHA512", "384"]);
        assert_eq!(parts("SHA256/224"), ["SHA256", "224"]);
        assert_eq!(parts("SHA512/"), ["SHA512", ""]);
        // The slash after such a name separates as any other.
        assert_eq!(parts("512/2/512/2"), ["512/2", "512/2"]);
        assert_eq!(parts("é/512/2ü/é"), ["é", "512/2ü", "é"]);
    }

    fn entry_fault(text: &str) -> String {
        match NameTable::parse(text).unwrap_err() {
            RuleError::Name { reason, .. } => reason,
            other => format!("not a name error: {other}"),
        }
    }

    #[test]
    fn a_table_entry_with_a_bad_value_is_refused() {
        assert_eq!(
            entry_fault("[[algorithm]]\nnames = [\"X\"]\nfamily = \"Twofish\""),
            "unknown algorithm family `Twofish`"
        );
        assert_eq!(
            entry_fault("[[algorithm]]\nnames = []\nfamily = \"RSA\""),
            "an entry needs at least one name"
        );
        assert_eq!(
            entry_fault("[[algorithm]]\nnames = [\"RSA\", \"rsa\"]\nfamily = \"RSA\""),
            "`rsa` is listed twice"
        );
        assert_eq!(
            entry_fault("[[algorithm]]\nnames = [\"X\"]\nfamily = \"RSA\"\npadding = \"pss\""),
            "`pss` is not a padding"
        );
        assert_eq!(
            entry_fault("[[algorithm]]\nnames = [\"X\"]\nfamily = \"AES\"\nmode = \"none\""),
            "`none` is not a mode"
        );
        assert_eq!(
            entry_fault("[[algorithm]]\nnames = [\"X\"]\nfamily = \"RSA\"\nprimitive = \"sig\""),
            "unknown primitive `sig`"
        );
    }

    #[test]
    fn a_truncation_fits_only_sha512_cut_shorter() {
        let entry = |family: &str, rest: &str| {
            entry_fault(&format!(
                "[[algorithm]]\nnames = [\"X\"]\nfamily = \"{family}\"\n{rest}"
            ))
        };
        let misfit = "`truncated_from = 512` is not SHA-2 cut down from SHA-512";
        assert_eq!(
            entry("SHA-3", "key_size = 256\ntruncated_from = 512"),
            misfit
        );
        assert_eq!(entry("AES", "key_size = 128\ntruncated_from = 512"), misfit);
        assert_eq!(
            entry("SHA-2", "key_size = 224\ntruncated_from = 256"),
            "`truncated_from = 256` is not SHA-2 cut down from SHA-512"
        );
        let no_length = "`truncated_from = 512` needs a `key_size` below it";
        assert_eq!(entry("SHA-2", "truncated_from = 512"), no_length);
        assert_eq!(
            entry("SHA-2", "key_size = 512\ntruncated_from = 512"),
            no_length
        );
        assert_eq!(
            entry("SHA-2", "key_size = 1024\ntruncated_from = 512"),
            no_length
        );

        let table = NameTable::parse(
            "[[algorithm]]\nnames = [\"X\"]\nfamily = \"SHA-2\"\nkey_size = 256\ntruncated_from = 512",
        )
        .unwrap();
        assert_eq!(
            table.resolve(NameSyntax::Plain, "X").parameters,
            Parameters::default()
                .with_key_size(256)
                .with_truncated_from(512)
        );
    }

    #[test]
    fn a_name_marked_ambiguous_is_known_in_any_case() {
        let table = table();
        for written in ["EC", "ec", " Rsa ", "DH", "SHA"] {
            assert!(table.is_ambiguous(written), "{written}");
        }
        // Only the spelling marked: other names of the same entry are not.
        for written in ["ECDSA", "DiffieHellman", "SHA-256", "AES"] {
            assert!(!table.is_ambiguous(written), "{written}");
        }
    }

    #[test]
    fn only_an_entry_s_own_name_can_be_marked_ambiguous() {
        assert_eq!(
            entry_fault("[[algorithm]]\nnames = [\"X\"]\nfamily = \"RSA\"\nambiguous = [\"Y\"]"),
            "`Y` is marked ambiguous but is not one of the entry's names"
        );
        let table = NameTable::parse(
            "[[algorithm]]\nnames = [\"X\"]\nfamily = \"RSA\"\nambiguous = [\"x\"]",
        )
        .unwrap();
        assert!(table.is_ambiguous("X"));
    }

    #[test]
    fn a_curve_is_reported_under_the_table_s_spelling() {
        let table = table();
        for written in [
            "secp256r1",
            "SECP256R1",
            "prime256v1",
            "P-256",
            "NIST P-256",
        ] {
            assert_eq!(table.curve(written), "secp256r1", "{written}");
        }
        assert_eq!(table.curve("X9.62 prime256v1"), "secp256r1");
        assert_eq!(table.curve("1.2.840.10045.3.1.7"), "secp256r1");
        assert_eq!(table.curve("nist p-384"), "secp384r1");
        assert_eq!(table.curve("1.3.132.0.34"), "secp384r1");
        assert_eq!(table.curve("P-521"), "secp521r1");
        assert_eq!(table.curve("1.3.132.0.35"), "secp521r1");
        // A curve the table does not know keeps its spelling, trimmed.
        assert_eq!(table.curve("brainpoolP256r1"), "brainpoolP256r1");
        assert_eq!(table.curve(" brainpoolP256r1 "), "brainpoolP256r1");
        assert_eq!(table.curve("x25519"), "X25519");
        assert_eq!(table.curve("x448"), "X448");
        for (oid, curve) in [
            ("1.3.101.110", "X25519"),
            ("1.3.101.111", "X448"),
            ("1.3.101.112", "Ed25519"),
            ("1.3.101.113", "Ed448"),
        ] {
            assert_eq!(table.curve(oid), curve, "{oid}");
        }
    }

    #[test]
    fn a_curve_of_one_family_settles_an_ec_or_ecdh_key() {
        let table = table();
        let on = |curve: &str| Parameters::default().with_curve(curve);
        for algorithm in [Algorithm::Ec, Algorithm::Ecdh] {
            for curve in ["X25519", "X448"] {
                assert_eq!(
                    table.curve_family(&algorithm, &on(curve)),
                    Some(&Algorithm::Xdh),
                    "{algorithm} {curve}"
                );
            }
            for curve in ["Ed25519", "Ed448"] {
                assert_eq!(
                    table.curve_family(&algorithm, &on(curve)),
                    Some(&Algorithm::EdDsa),
                    "{algorithm} {curve}"
                );
            }
            assert_eq!(table.curve_family(&algorithm, &on("secp256r1")), None);
            assert_eq!(table.curve_family(&algorithm, &Parameters::default()), None);
        }
        // A family that names another use keeps it, and so does XDH.
        for algorithm in [Algorithm::Ecdsa, Algorithm::EdDsa, Algorithm::Xdh] {
            assert_eq!(table.curve_family(&algorithm, &on("X25519")), None);
        }
        assert_eq!(
            entry_fault("[[curve]]\nname = \"a\"\nfamily = \"Twofish\""),
            "unknown algorithm family `Twofish`"
        );
    }

    #[test]
    fn a_size_that_picks_a_curve_settles_the_curve_of_its_family() {
        let table = table();
        let sized = |bits: u32| Parameters::default().with_key_size(bits);
        assert_eq!(
            table.sized_curve(&Algorithm::Xdh, &sized(255)),
            Some("X25519")
        );
        assert_eq!(
            table.sized_curve(&Algorithm::Xdh, &sized(448)),
            Some("X448")
        );
        assert_eq!(
            table.sized_curve(&Algorithm::Xdh, &sized(256)),
            Some("X25519")
        );
        assert_eq!(table.sized_curve(&Algorithm::Xdh, &sized(384)), None);
        assert_eq!(
            table.sized_curve(&Algorithm::Xdh, &Parameters::default()),
            None
        );
        // A curve already named stays, and another family has no such size.
        let named = sized(448).with_curve("X25519");
        assert_eq!(table.sized_curve(&Algorithm::Xdh, &named), None);
        for algorithm in [Algorithm::Ec, Algorithm::Ecdh, Algorithm::EdDsa] {
            assert_eq!(
                table.sized_curve(&algorithm, &sized(255)),
                None,
                "{algorithm}"
            );
        }
        assert_eq!(
            entry_fault("[[curve]]\nname = \"a\"\nsizes = [255]"),
            "a curve's size needs its family"
        );
    }

    #[test]
    fn a_curve_spelling_that_is_repeated_or_padded_is_refused() {
        assert_eq!(
            entry_fault("[[curve]]\nname = \"a\"\naliases = [\"A\"]"),
            "`A` is listed twice"
        );
        assert_eq!(
            entry_fault("[[curve]]\nname = \"a\"\n[[curve]]\nname = \"b\"\naliases = [\"a\"]"),
            "`a` is listed twice"
        );
        let padded = "a curve name is empty or has space around it";
        assert_eq!(entry_fault("[[curve]]\nname = \" a\""), padded);
        assert_eq!(entry_fault("[[curve]]\nname = \"\""), padded);
        assert_eq!(
            entry_fault("[[curve]]\nname = \"a\"\naliases = [\"b \"]"),
            padded
        );
    }

    #[test]
    fn a_name_of_unknown_use_is_read_as_a_transformation_then_a_signature() {
        let table = table();
        let any = |written| {
            let named = table.resolve_any(written);
            named.algorithm.variant_name(&named.parameters)
        };
        assert_eq!(any("AES/GCM/NoPadding"), "AES-GCM");
        assert_eq!(any("RSA"), "RSA");
        // Not a transformation, so read as the signature it is.
        assert_eq!(table.resolve_any("SHA256withRSA").algorithm, Algorithm::Rsa);
        assert_eq!(
            any("SHA256withRSA"),
            reported(NameSyntax::Signature, "SHA256withRSA")
        );
        assert_eq!(
            table.resolve_any("Twofish").algorithm,
            Algorithm::Other("TWOFISH".to_owned())
        );
    }

    #[test]
    fn a_rule_s_mode_reads_only_as_reports_spell_a_known_mode() {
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
        ] {
            assert_eq!(table_mode(&mode.to_string()), Ok(mode));
        }
        for text in ["gcm", "SIC", "KW", "Poly1305", ""] {
            assert_eq!(table_mode(text), Err(format!("`{text}` is not a mode")));
        }
    }

    #[test]
    fn the_names_bouncycastle_classes_fix_are_in_the_table() {
        assert_eq!(reported(NameSyntax::Plain, "ElGamal"), "ElGamal");
        assert_eq!(reported(NameSyntax::Plain, "SM2"), "SM2");
        assert_eq!(reported(NameSyntax::Plain, "HMAC"), "HMAC");
        assert_eq!(
            table().resolve(NameSyntax::Plain, "hmac").algorithm,
            Algorithm::Hmac
        );
        // Also a word in other text, so a constant holding it alone is not reported.
        assert!(table().is_ambiguous("HMAC"));
        assert!(!table().is_ambiguous("ElGamal"));

        // `HMAC` alone is a name, so `HMAC/SHA256` could read as HMAC in a
        // mode called SHA256. It reads whole, as the HMAC it is.
        let hmac = Some(Digest::new(Algorithm::Sha2).with_bits(256));
        for named in [
            table().resolve(NameSyntax::Transformation, "HMAC/SHA256"),
            table().resolve_any("HMAC/SHA256"),
        ] {
            assert_eq!(named.algorithm, Algorithm::Hmac);
            assert_eq!(named.parameters.digest, hmac);
            assert_eq!(named.parameters.mode, None);
        }
    }

    #[test]
    fn key_agreement_with_a_kdf_is_rebuilt_in_bouncycastles_form() {
        let reported = |written| reported(NameSyntax::Plain, written);
        for (written, name) in [
            ("ECDHwithSHA256KDF", "ECDHwithSHA256KDF"),
            ("ecdhwithsha256kdf", "ECDHwithSHA256KDF"),
            ("DHwithSHA1KDF", "DHwithSHA1KDF"),
            ("MQVwithSHA512CKDF", "MQVwithSHA512CKDF"),
            ("ECMQVwithSHA224KDF", "ECMQVwithSHA224KDF"),
            // Cofactor, unified and ECKA-EG agreement read as the ECDH
            // or DH they compute.
            ("ECCDHwithSHA384CKDF", "ECDHwithSHA384CKDF"),
            ("ECCDHUwithSHA256KDF", "ECDHwithSHA256KDF"),
            ("DHUwithSHA1CKDF", "DHwithSHA1CKDF"),
            ("ECKAEGwithSHA1KDF", "ECDHwithSHA1KDF"),
            // X25519 and X448 are no ECDH.
            ("X25519withSHA256HKDF", "X25519withSHA256HKDF"),
            ("X25519UwithSHA256KDF", "X25519withSHA256KDF"),
            ("X448withSHA512CKDF", "X448withSHA512CKDF"),
            ("XDHwithSHA384HKDF", "XDHwithSHA384HKDF"),
            // Bare forms.
            ("ECCDH", "ECDH"),
            ("ECDHC", "ECDH"),
            ("ECCDHU", "ECDH"),
            ("ECMQV", "ECMQV"),
            ("XDH", "XDH"),
            ("x448", "X448"),
        ] {
            assert_eq!(reported(written), name, "{written}");
        }

        let named = table().resolve(NameSyntax::Plain, "ECDHwithSHA256CKDF");
        assert_eq!(named.algorithm, Algorithm::Ecdh);
        assert_eq!(named.parameters.kdf, Some(Kdf::Concatenation));
        assert_eq!(
            named.parameters.digest,
            Some(Digest::new(Algorithm::Sha2).with_bits(256))
        );
    }

    #[test]
    fn a_kdf_hash_the_table_lacks_is_kept_in_a_call_only() {
        let table = table();
        let call = table.resolve(NameSyntax::Plain, "ECKAEGwithRIPEMD160KDF");
        assert_eq!(
            call.algorithm.variant_name(&call.parameters),
            "ECDHwithRIPEMD160KDF"
        );
        // In a constant, a name built on a hash needs one the table knows.
        assert_eq!(
            table.resolve_any("ECKAEGwithRIPEMD160KDF"),
            Named::other("ECKAEGwithRIPEMD160KDF")
        );
        let constant = table.resolve_any("ECDHwithSHA256KDF");
        assert_eq!(
            constant.algorithm.variant_name(&constant.parameters),
            "ECDHwithSHA256KDF"
        );
    }

    #[test]
    fn a_key_agreement_name_this_reader_cannot_take_apart_is_kept_whole() {
        for written in [
            "ECDHwithSHA256",
            "ECDHwithKDF",
            "ECDHwithSHA256KDF2",
            "ECDHwithAESKDF",
            "ECDHCwithSHA256KDF",
            "ECDSAwithSHA256KDF",
            "RSAwithSHA256KDF",
            "withSHA256KDF",
            "ECDHwithSHA256KDF/CBC/NoPadding/Extra",
        ] {
            assert_eq!(
                table().resolve(NameSyntax::Plain, written),
                Named::other(written),
                "{written}"
            );
        }
    }

    #[test]
    fn integrated_encryption_is_rebuilt_in_bouncycastles_form() {
        let cases = [
            ("ECIESwithSHA256", "ECIESwithSHA256"),
            ("ECIESWITHSHA512ANDAES-CBC", "ECIESwithSHA512andAES-CBC"),
            (
                "ECIESwithSHA256andDESEDE-CBC",
                "ECIESwithSHA256andDESede-CBC",
            ),
            // XIES is ECIES, and IES is DHIES.
            ("XIESwithSHA384", "ECIESwithSHA384"),
            ("XIESwithSHA256andAES-CBC", "ECIESwithSHA256andAES-CBC"),
            // With no hash in the name, a cipher call runs SHA-1.
            ("ECIES", "ECIESwithSHA1"),
            ("XIES", "ECIESwithSHA1"),
            ("DHIES", "DHIESwithSHA1"),
            ("IES", "DHIESwithSHA1"),
            ("ECIESwithAES-CBC", "ECIESwithSHA1andAES-CBC"),
            ("IESWITHDESEDE-CBC", "DHIESwithSHA1andDESede-CBC"),
            // The mode and padding parts choose nothing.
            ("ECIES/NONE/NoPadding", "ECIESwithSHA1"),
            ("ECIES/DHAES/PKCS7Padding", "ECIESwithSHA1"),
            ("ECIES/CBC/PKCS5Padding", "ECIESwithSHA1"),
            (
                "DHIESwithAES-CBC/DHAES/PKCS7Padding",
                "DHIESwithSHA1andAES-CBC",
            ),
            (
                "ECIESwithAES-CBC/NONE/PKCS7Padding",
                "ECIESwithSHA1andAES-CBC",
            ),
            // A hash the table lacks is kept by name in a call.
            ("ECIESwithRIPEMD160", "ECIESwithRIPEMD160"),
        ];
        for (written, name) in cases {
            assert_eq!(
                reported(NameSyntax::Transformation, written),
                name,
                "{written}"
            );
        }

        let table = table();
        let named = table.resolve(NameSyntax::Transformation, "DHIESwithSHA256andDESEDE-CBC");
        assert_eq!(named.algorithm, Algorithm::Dhies);
        assert_eq!(named.parameters.cipher, Some(Algorithm::TripleDes));
        assert_eq!(named.parameters.mode, Some(Mode::Cbc));
        assert_eq!(named.parameters.kdf, Some(Kdf::X963));
        assert_eq!(named.parameters.padding, None);
        assert_eq!(named.primitive, None);
        assert_eq!(
            named.algorithm.default_primitive(&named.parameters),
            Some(Primitive::Pke)
        );
    }

    #[test]
    fn integrated_encryption_states_no_hash_outside_a_cipher_call() {
        let table = table();
        // A key pair generator's name, and a constant's value.
        for named in [
            table.resolve(NameSyntax::Plain, "ECIES"),
            table.resolve_any("ECIES"),
        ] {
            assert_eq!(named.algorithm, Algorithm::Ecies);
            assert_eq!(named.parameters, Parameters::default());
        }
        let constant = table.resolve_any("ECIESwithAES-CBC");
        assert_eq!(
            constant.algorithm.variant_name(&constant.parameters),
            "ECIESwithAES-CBC"
        );
        assert_eq!(constant.parameters.digest, None);
        assert_eq!(constant.parameters.kdf, None);
        let hashed = table.resolve_any("ECIESwithSHA256andAES-CBC");
        assert_eq!(
            hashed.algorithm.variant_name(&hashed.parameters),
            "ECIESwithSHA256andAES-CBC"
        );
        // A constant must give a hash the table knows, and `IES` alone
        // is too short to report.
        assert_eq!(
            table.resolve_any("ECIESwithRIPEMD160"),
            Named::other("ECIESwithRIPEMD160")
        );
        assert!(table.is_ambiguous("IES"));
        assert!(!table.is_ambiguous("ECIES"));
        // No provider signs under these names.
        assert_eq!(
            table.resolve(NameSyntax::Signature, "ECIESwithSHA256"),
            Named::other("ECIESwithSHA256")
        );
    }

    #[test]
    fn an_integrated_encryption_name_this_reader_cannot_take_apart_is_kept_whole() {
        for written in [
            // Not a cipher the table has, a stream cipher, a cipher with
            // a size of its own, and a mode this reader has no value for.
            "ECIESwithSHA256andTWOFISH-CBC",
            "ECIESwithSHA256andRC4-CBC",
            "ECIESwithSHA256andAES_128-CBC",
            "ECIESwithSHA256andAES-XYZ",
            "ECIESwithTWOFISH-CBC",
            // No mode, no hash, and a scheme that is not one.
            "ECIESwithSHA256andAES",
            "ECIESwith",
            "ECIESwithandAES-CBC",
            "RSAIESwithSHA256",
        ] {
            assert_eq!(
                reported(NameSyntax::Transformation, written),
                written.to_ascii_uppercase(),
                "{written}"
            );
        }
    }

    #[test]
    fn a_kem_named_as_a_cipher_or_through_the_kem_api_keeps_its_family() {
        let table = table();
        let etsi = table.resolve(NameSyntax::Transformation, "ETSIKEMWITHSHA256");
        assert_eq!(
            etsi.algorithm.variant_name(&etsi.parameters),
            "ECIESwithSHA256"
        );
        assert_eq!(etsi.primitive, Some(Primitive::Kem));
        let rsa = table.resolve(NameSyntax::Transformation, "RSA-KTS-KEM-KWS");
        assert_eq!(rsa.algorithm, Algorithm::Rsa);
        assert_eq!(rsa.parameters, Parameters::default());
        assert_eq!(rsa.primitive, Some(Primitive::Kem));
        let dhkem = table.resolve(NameSyntax::Plain, "DHKEM");
        assert_eq!(dhkem.algorithm, Algorithm::Ecdh);
        assert_eq!(dhkem.primitive, Some(Primitive::Kem));
        // The schemes that encrypt name no primitive of their own.
        let ecies = table.resolve(NameSyntax::Transformation, "ECIESwithSHA256");
        assert_eq!(ecies.primitive, None);
    }

    #[test]
    fn sm2_first_is_encryption_and_hash_first_a_signature() {
        let table = table();
        let cipher = table.resolve(NameSyntax::Transformation, "SM2withSHA256");
        assert_eq!(cipher.algorithm, Algorithm::Sm2);
        assert_eq!(cipher.parameters.kdf, Some(Kdf::X963));
        assert_eq!(
            cipher.algorithm.variant_name(&cipher.parameters),
            "SM2withSHA256"
        );
        assert_eq!(
            cipher.algorithm.default_primitive(&cipher.parameters),
            Some(Primitive::Pke)
        );
        // BouncyCastle's default hash, SM3, which the table lacks.
        assert_eq!(
            reported(NameSyntax::Transformation, "SM2withSM3"),
            "SM2withSM3"
        );
        // A mode and padding after it are not part of the hash.
        for written in ["SM2withSM3/NONE/NoPadding", "SM2withSHA256/NONE/NoPadding"] {
            let hash = written
                .split_once("with")
                .unwrap()
                .1
                .split_once('/')
                .unwrap()
                .0;
            assert_eq!(
                reported(NameSyntax::Transformation, written),
                format!("SM2with{hash}"),
                "{written}"
            );
        }
        let md4 = table.resolve(NameSyntax::Transformation, "SM2withMD4/NONE/NoPadding");
        assert_eq!(
            md4.parameters.digest.map(|digest| digest.algorithm),
            Some(Algorithm::Md4)
        );
        // SM2 with no hash in its name pads nothing either.
        assert_eq!(
            reported(NameSyntax::Transformation, "SM2/NONE/NoPadding"),
            "SM2"
        );
        // A hash the table knows keeps its own slash.
        assert_eq!(
            reported(NameSyntax::Transformation, "SM2withSHA512/256"),
            "SM2withSHA512/256"
        );

        // In a constant, the same.
        let constant = table.resolve_any("SM2withSHA256");
        assert_eq!(constant, cipher);
        assert_eq!(table.resolve_any("SM2withSM3"), Named::other("SM2withSM3"));
        // Hash first is the signature.
        let signature = table.resolve_any("SHA256withSM2");
        assert_eq!(signature.parameters.kdf, None);
        assert_eq!(
            signature.algorithm.default_primitive(&signature.parameters),
            Some(Primitive::Signature)
        );
        // No provider signs under SM2 first.
        assert_eq!(
            table.resolve(NameSyntax::Signature, "SM2withSHA256"),
            Named::other("SM2withSHA256")
        );
        // DSA still reads either way round.
        assert_eq!(
            reported(NameSyntax::Signature, "DSAwithSHA1"),
            "SHA1withDSA"
        );
    }

    #[test]
    fn a_slh_dsa_name_gives_its_parameter_set() {
        let table = table();
        for hash in ["SHA2", "SHAKE"] {
            for size in ["128s", "128f", "192s", "192f", "256s", "256f"] {
                let set = format!("{hash}-{size}");
                let written = format!("SLH-DSA-{set}");
                // BouncyCastle writes the last letter in upper case.
                for spelling in [written.clone(), written.to_ascii_uppercase()] {
                    let named = table.resolve(NameSyntax::Plain, &spelling);
                    assert_eq!(named.algorithm, Algorithm::SlhDsa, "{spelling}");
                    assert_eq!(
                        named.parameters.parameter_set.as_deref(),
                        Some(set.as_str())
                    );
                    assert_eq!(named.algorithm.variant_name(&named.parameters), written);
                }
            }
        }
        // The forms that hash the message first have no entry.
        for written in ["HASH-SLH-DSA", "SLH-DSA-SHA2-128S-WITH-SHA256"] {
            assert_eq!(
                table.resolve(NameSyntax::Plain, written),
                Named::other(written)
            );
        }
    }

    #[test]
    fn oaep_with_a_hash_is_not_a_signature() {
        let table = table();
        for written in [
            "OAEPwithSHA1",
            "OAEPwithMD5",
            "SHA256withOAEP",
            "SHA-256/OAEP",
            "OAEP/SHA-256",
        ] {
            assert_eq!(table.resolve_any(written), Named::other(written));
            assert_eq!(
                table.resolve(NameSyntax::Signature, written),
                Named::other(written)
            );
        }
        // PSS is one, and reads either way round.
        assert_eq!(
            reported(NameSyntax::Signature, "PSSwithSHA256"),
            "SHA256withRSA-PSS"
        );
    }

    #[test]
    fn ecnr_signs_over_the_hash_its_name_gives() {
        let reported = |written| reported(NameSyntax::Signature, written);
        assert_eq!(reported("SHA256withECNR"), "SHA256withECNR");
        assert_eq!(reported("SHA1WITHECNR"), "SHA1withECNR");
        assert_eq!(reported("ECNR"), "ECNR");
        let constant = table().resolve_any("SHA384withECNR");
        assert_eq!(constant.algorithm, Algorithm::Ecnr);
    }

    #[test]
    fn the_new_short_names_and_aliases_read_as_their_family() {
        let plain = |written| reported(NameSyntax::Plain, written);
        assert_eq!(plain("EllipticCurve"), "EC");
        assert_eq!(plain("TDEA"), "3DES");
        assert_eq!(plain("ARC4"), "RC4");
        assert_eq!(plain("MQV"), "MQV");

        let table = table();
        for written in ["MQV", "mqv", "EllipticCurve"] {
            assert!(table.is_ambiguous(written), "{written}");
        }
        for written in ["ECMQV", "TDEA", "ARC4", "ECCDH", "ECNR"] {
            assert!(!table.is_ambiguous(written), "{written}");
        }
    }

    #[test]
    fn a_3des_or_rc2_key_wrap_keeps_its_rfc_in_the_name() {
        let plain = |written| reported(NameSyntax::Plain, written);
        for written in ["DESedeWrap", "TDEAWRAP", "DESEDERFC3217WRAP"] {
            assert_eq!(plain(written), "3DES-RFC3217", "{written}");
        }
        assert_eq!(plain("RC2WRAP"), "RC2-RFC3217");
        assert_eq!(plain("DESEDERFC3211WRAP"), "3DES-RFC3211");
        assert_eq!(plain("DESRFC3211WRAP"), "DES-RFC3211");
        // A wrap pads its own way, so `NoPadding` says nothing, as for KW.
        assert_eq!(
            reported(NameSyntax::Transformation, "DESedeWrap/CBC/NoPadding"),
            "3DES-RFC3217"
        );
    }

    #[test]
    fn a_table_field_no_entry_has_is_refused() {
        let error = NameTable::parse("[[algorithm]]\nnames = [\"X\"]\nfamily = \"RSA\"\nbits = 1")
            .unwrap_err();
        assert!(matches!(error, RuleError::Syntax { .. }), "{error}");
    }
}
