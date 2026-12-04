//! Algorithm names as Java code writes them, read into the shared model.

use std::collections::HashMap;

use serde::Deserialize;
use shorline_core::{Algorithm, Digest, Mode, Padding, Parameters, Primitive};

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
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawName {
    names: Vec<String>,
    family: String,
    key_size: Option<u32>,
    curve: Option<String>,
    mode: Option<String>,
    padding: Option<String>,
    primitive: Option<String>,
}

/// The names Shorline understands, keyed without regard to case.
#[derive(Debug, Clone)]
pub(crate) struct NameTable {
    by_name: HashMap<String, Named>,
}

impl NameTable {
    /// Reads and checks a name table.
    pub(crate) fn parse(text: &str) -> Result<Self, RuleError> {
        let file: NameFile = toml::from_str(text).map_err(|error| RuleError::Syntax {
            table: "name table",
            source: Box::new(error),
        })?;

        let mut by_name = HashMap::new();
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
        }
        Ok(Self { by_name })
    }

    /// Reads `written`, a name in the given syntax.
    ///
    /// A name this table cannot explain comes back in upper case under
    /// [`Algorithm::Other`], so a report shows it and gives no verdict.
    pub(crate) fn resolve(&self, syntax: NameSyntax, written: &str) -> Named {
        let written = written.trim();
        match syntax {
            NameSyntax::Plain => self.plain(written),
            NameSyntax::Transformation => self.transformation(written),
            NameSyntax::Signature => self.signature(written),
        }
    }

    fn plain(&self, written: &str) -> Named {
        let lower = written.to_ascii_lowercase();
        self.by_name
            .get(&lower)
            .cloned()
            .or_else(|| self.hmac(&lower))
            .unwrap_or_else(|| Named::other(written))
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

    /// The hash `lower` names, when it names one.
    fn digest(&self, lower: &str) -> Option<Digest> {
        let named = self.by_name.get(lower)?;
        let is_hash = matches!(
            named.algorithm,
            Algorithm::Md5 | Algorithm::Sha1 | Algorithm::Sha2 | Algorithm::Sha3
        );
        let digest = Digest::new(named.algorithm.clone());
        is_hash.then(|| match named.parameters.key_size {
            Some(bits) => digest.with_bits(bits),
            None => digest,
        })
    }

    /// `algorithm`, or `algorithm/mode/padding`.
    fn transformation(&self, written: &str) -> Named {
        let mut parts = written.split('/').map(str::trim);
        let (Some(name), mode_part, padding_part, None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Named::other(written);
        };
        let mut named = self.plain(name);
        if matches!(named.algorithm, Algorithm::Other(_)) {
            // The whole transformation and not only its first part, so
            // the report shows the mode and padding the code asks for too.
            return Named::other(written);
        }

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
            // `AES/GCM/NoPadding` is `AES/GCM`. Elsewhere it is a real choice.
            let takes_no_padding = named.parameters.mode.as_ref().is_some_and(pads_nothing)
                || named.algorithm.default_primitive(&Parameters::default())
                    == Some(Primitive::StreamCipher);
            if padding != Padding::NoPadding || !takes_no_padding {
                named.parameters.padding = Some(padding);
            }
        }
        named
    }

    /// A name of its own, such as `Ed25519`, or `<digest>with<algorithm>`.
    fn signature(&self, written: &str) -> Named {
        let lower = written.to_ascii_lowercase();
        self.by_name
            .get(&lower)
            .cloned()
            .or_else(|| self.digest_with_algorithm(&lower))
            .unwrap_or_else(|| Named::other(written))
    }

    /// `<digest>with<algorithm>`, then an optional `and<mask function>` or
    /// `/PSS`, then an optional `in<format>`.
    fn digest_with_algorithm(&self, lower: &str) -> Option<Named> {
        let (digest, scheme) = lower.split_once("with")?;
        // `SHA256withECDSAinP1363Format` names how the signature is
        // encoded, which does not change the algorithm.
        let scheme = match scheme.rsplit_once("in") {
            Some((scheme, format)) if format.ends_with("format") => scheme,
            _ => scheme,
        };
        let (scheme, is_pss) = if let Some((scheme, mask)) = scheme.split_once("and") {
            // MGF1 is the one mask function PSS is used with.
            if mask != "mgf1" {
                return None;
            }
            (scheme, true)
        } else if let Some(scheme) = scheme.strip_suffix("/pss") {
            (scheme, true)
        } else {
            (scheme, false)
        };

        let mut named = self.by_name.get(scheme)?.clone();
        let signs_a_digest = matches!(
            named.algorithm,
            Algorithm::Rsa | Algorithm::Dsa | Algorithm::Ecdsa
        ) && named.parameters == Parameters::default();
        if !signs_a_digest {
            return None;
        }
        if is_pss {
            if named.algorithm != Algorithm::Rsa {
                return None;
            }
            named.parameters.padding = Some(Padding::Pss);
        }
        // `NONEwithRSA` signs data the caller has already hashed.
        if digest != "none" {
            named.parameters.digest = Some(self.digest(digest)?);
        }
        Some(named)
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

    let mut parameters = Parameters::default();
    parameters.key_size = raw.key_size;
    parameters.curve.clone_from(&raw.curve);
    parameters.mode = mode;
    parameters.padding = padding;
    Ok(Named {
        algorithm,
        parameters,
        primitive,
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
        "ctr" => Mode::Ctr,
        _ if feedback("cfb") => Mode::Cfb,
        _ if feedback("ofb") => Mode::Ofb,
        _ => Mode::Other(written.to_ascii_uppercase()),
    })
}

/// Whether `mode` pads nothing unless told to: it turns the cipher into a
/// stream, steals ciphertext, or wraps a key.
fn pads_nothing(mode: &Mode) -> bool {
    match mode {
        Mode::Gcm | Mode::Ccm | Mode::Ctr | Mode::Cfb | Mode::Ofb => true,
        Mode::Other(name) => matches!(name.as_str(), "CTS" | "KW" | "KWP"),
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
        "pkcs1padding" => Padding::Pkcs1,
        "pkcs5padding" => Padding::Pkcs5,
        "pkcs7padding" => Padding::Pkcs7,
        "oaeppadding" => Padding::Oaep,
        // `OAEPWithSHA-256AndMGF1Padding` and its relatives.
        _ if lower.starts_with("oaepwith") => Padding::Oaep,
        _ => Padding::Other(written.to_ascii_uppercase()),
    })
}

/// A padding as the name table spells it, which is how reports show it.
fn table_padding(text: &str) -> Result<Padding, String> {
    [
        Padding::NoPadding,
        Padding::Pkcs1,
        Padding::Oaep,
        Padding::Pkcs5,
        Padding::Pkcs7,
        Padding::Pss,
    ]
    .into_iter()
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
        assert_eq!(reported(NameSyntax::Plain, "SHA-512/256"), "SHA-2");
        assert_eq!(reported(NameSyntax::Plain, "X25519"), "ECDH-X25519");
        assert_eq!(reported(NameSyntax::Plain, "Ed448"), "EdDSA-Ed448");
        assert_eq!(reported(NameSyntax::Plain, "ML-KEM-768"), "ML-KEM-768");
    }

    #[test]
    fn an_hmac_name_carries_its_hash() {
        assert_eq!(reported(NameSyntax::Plain, "HmacSHA256"), "HMAC-SHA256");
        assert_eq!(reported(NameSyntax::Plain, "HMACSHA1"), "HMAC-SHA1");
        assert_eq!(reported(NameSyntax::Plain, "HmacMD5"), "HMAC-MD5");
        assert_eq!(reported(NameSyntax::Plain, "HmacSHA3-384"), "HMAC-SHA3-384");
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
        for written in [" Blowfish ", "blowfish", "BLOWFISH"] {
            assert_eq!(
                table.resolve(NameSyntax::Plain, written).algorithm,
                Algorithm::Other("BLOWFISH".to_owned())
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
            reported("blowfish/cbc/pkcs5padding"),
            reported("Blowfish/CBC/PKCS5Padding")
        );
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
        for written in ["Blowfish/CBC/PKCS5Padding", "AES/GCM/NoPadding/Extra"] {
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
        assert_eq!(reported("SHA3-256withRSA"), "SHA3-256withRSA");
        assert_eq!(reported("SHA512/256withRSA"), "SHA2withRSA");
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
            "SHA256withSM2",
            "Whirlpoolwith RSA",
            "SHA256withSHA256",
            "SHA256withECDSAandMGF1",
            "SHA256withRSAandMGF2",
            "SHA256withEd25519",
            // An `in…` that names no signature format.
            "SHA256withRSAinDER",
            "withRSA",
        ] {
            assert_eq!(
                table().resolve(NameSyntax::Signature, written),
                Named::other(written),
                "{written}"
            );
        }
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
            entry_fault("[[algorithm]]\nnames = [\"X\"]\nfamily = \"Blowfish\""),
            "unknown algorithm family `Blowfish`"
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
    fn a_table_field_no_entry_has_is_refused() {
        let error = NameTable::parse("[[algorithm]]\nnames = [\"X\"]\nfamily = \"RSA\"\nbits = 1")
            .unwrap_err();
        assert!(matches!(error, RuleError::Syntax { .. }), "{error}");
    }
}
