//! The policy that turns an algorithm and its parameters into a verdict.

use std::fmt;

use crate::algorithm::{Algorithm, KeyDerivation, Padding, Parameters};
use crate::finding::{Finding, FindingKind};
use crate::protocol::Protocol;

/// Whether a use of cryptography needs attention, and how soon.
///
/// The order is by urgency, so a `--fail-on` threshold can compare verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Verdict {
    /// Safe against known classical and quantum attacks.
    Fine,
    /// The analyzer could not tell which algorithm is used, or the code
    /// names a protocol, such as TLS 1.2, that does not say. Or it could
    /// tell, and the algorithm has no rating here: one with no family, such
    /// as RIPEMD-160, or a SHA-512 cut down to too short a length.
    Unknown,
    /// Breakable by a quantum computer running Shor's algorithm.
    QuantumVulnerable,
    /// Considered broken or too weak today, quantum computers aside.
    WeakNow,
}

/// The dates NIST IR 8547 gives the quantum-vulnerable algorithms it lists.
const TRANSITION_DATES: &str = "deprecated after 2030, disallowed after 2035 (NIST IR 8547)";

/// What FIPS 186-5 means for DSA, which it keeps only to verify signatures
/// that exist, and for X9.31 signatures, which it removed.
const NO_NEW_SIGNATURES: &str = "no longer approved for new signatures (FIPS 186-5)";

/// What NIST's notice of December 2022 says of SHA-1, in all applications.
/// It leaves one use open after that: handling data protected before.
const SHA1_RETIREMENT: &str = "NIST retires SHA-1 by the end of 2030.";

impl Verdict {
    /// The NIST IR 8547 transition dates for most algorithms with this verdict.
    ///
    /// They hold for the algorithms NIST approves, which the report lists.
    /// [`Concern::nist_transition`] gives what holds for one algorithm.
    #[deprecated(
        since = "0.1.1",
        note = "use `Concern::nist_transition`: the dates do not hold for every algorithm"
    )]
    #[must_use]
    pub fn deadline(self) -> Option<&'static str> {
        match self {
            Self::QuantumVulnerable => Some(TRANSITION_DATES),
            Self::Fine | Self::Unknown | Self::WeakNow => None,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Fine => "fine",
            Self::Unknown => "unknown",
            Self::QuantumVulnerable => "quantum-vulnerable",
            Self::WeakNow => "weak-now",
        })
    }
}

/// The thresholds and tables that decide a [`Verdict`].
///
/// Start from [`Policy::default`] and change what differs.
///
/// # Examples
///
/// ```
/// use shorline_core::{Algorithm, Parameters, Policy, Verdict};
///
/// let strict = Policy::default().with_min_modulus_bits(3072);
///
/// let key = Parameters::default().with_key_size(2048);
/// assert_eq!(strict.verdict(Some(&Algorithm::Rsa), &key), Verdict::WeakNow);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Policy {
    /// RSA, DSA, DH, MQV, DHIES and ElGamal keys with a modulus below this
    /// many bits are [`Verdict::WeakNow`].
    ///
    /// The default is 2048, the smallest size NIST SP 800-131A still accepts.
    pub min_modulus_bits: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            min_modulus_bits: 2048,
        }
    }
}

impl Policy {
    /// The same policy with another smallest modulus, in bits.
    #[must_use]
    pub fn with_min_modulus_bits(mut self, bits: u32) -> Self {
        self.min_modulus_bits = bits;
        self
    }

    /// Classifies a use of `algorithm` configured with `parameters`.
    ///
    /// A scheme built on MD2, MD4, MD5 or SHA-1, such as an RSA signature
    /// over a SHA-1 digest or a key derived from a password with PBKDF1, is
    /// [`Verdict::WeakNow`] whatever the algorithm. A scheme that uses MD5
    /// or SHA-1 where collisions do not break it is not: an HMAC, PBKDF2,
    /// which uses HMAC, a KDF over a shared secret, or the mask generation
    /// function MGF1. Over MD2 or MD4 it is: both have preimage attacks, and
    /// HMAC-MD4 itself has been attacked.
    ///
    /// PBKDF1, the derivation of PKCS #12 and OpenSSL's apply their hash
    /// plainly, so each is as weak as its hash. One whose hash is not known
    /// is [`Verdict::Unknown`].
    ///
    /// Integrated encryption that encrypts with a cipher that is
    /// [`Verdict::WeakNow`] alone, such as 3DES, is too.
    ///
    /// SHA-512 cut down to fewer than 224 bits is [`Verdict::Unknown`] as a
    /// hash of its own: it gives less than 112 bits of security against
    /// collisions.
    #[must_use]
    pub fn verdict(&self, algorithm: Option<&Algorithm>, parameters: &Parameters) -> Verdict {
        let Some(algorithm) = algorithm else {
            return Verdict::Unknown;
        };
        match (self.concern(algorithm, parameters), algorithm) {
            (Some(concern), _) => concern.verdict(),
            (None, Algorithm::Other(_)) => Verdict::Unknown,
            (None, Algorithm::Pbkdf1 | Algorithm::Pkcs12Kdf | Algorithm::EvpBytesToKey)
                if !has_known_hash(parameters) =>
            {
                Verdict::Unknown
            }
            (None, Algorithm::Sha2) if is_cut_short(parameters) => Verdict::Unknown,
            (None, _) => Verdict::Fine,
        }
    }

    /// Why a use of `algorithm` configured with `parameters` needs
    /// attention; `None` when nothing known is wrong with it.
    ///
    /// Where more than one reason holds, the first of these is given: the
    /// broken hash a scheme is built on, the weak cipher integrated
    /// encryption uses, then the algorithm itself or its short key.
    /// [`Policy::verdict`] says when each holds.
    ///
    /// A weak cipher keyed from a password comes before the hash that
    /// derives its key: `PBEWithMD5AndDES` is weak for DES. The name gives
    /// the cipher, which is weak whatever derives the key.
    #[must_use]
    pub fn concern(&self, algorithm: &Algorithm, parameters: &Parameters) -> Option<Concern> {
        let own = self.own_concern(algorithm, parameters);
        if parameters.derivation.is_some() && matches!(own, Some(Concern::Weak(_))) {
            return own;
        }
        let collisions_harmless = survives_collisions(algorithm)
            || parameters.derivation == Some(KeyDerivation::Pbkdf2)
            || parameters.kdf.is_some();
        let hash = parameters.digest.as_ref().map(|digest| &digest.algorithm);
        let on_broken_hash = match hash {
            Some(Algorithm::Md2 | Algorithm::Md4) => true,
            Some(Algorithm::Md5 | Algorithm::Sha1) => !collisions_harmless,
            _ => false,
        };
        if let Some(hash) = hash.filter(|_| on_broken_hash) {
            return Some(Concern::Weak(hash.clone()));
        }
        // The cipher inside integrated encryption is rated as it is alone.
        let weak_cipher = parameters.cipher.as_ref().filter(|cipher| {
            self.verdict(Some(cipher), &Parameters::default()) == Verdict::WeakNow
        });
        if let Some(cipher) = weak_cipher {
            return Some(Concern::Weak(cipher.clone()));
        }
        own
    }

    /// What NIST says about the hash of a use that is [`Verdict::Fine`].
    ///
    /// Collisions do not break an HMAC, PBKDF2, a KDF over a shared secret
    /// or MGF1 over SHA-1, so such a use is fine. NIST retires SHA-1 there
    /// too, and this says when. It is a note and changes no verdict. A use
    /// with any other verdict has none, such as PBKDF1 over SHA-1, and
    /// neither has one over another hash.
    ///
    /// # Examples
    ///
    /// ```
    /// use shorline_core::{Algorithm, Digest, Parameters, Policy};
    ///
    /// let policy = Policy::default();
    /// let over_sha1 = Parameters::default().with_digest(Digest::new(Algorithm::Sha1));
    /// assert_eq!(
    ///     policy.nist_note(&Algorithm::Hmac, &over_sha1),
    ///     Some("NIST retires SHA-1 by the end of 2030.")
    /// );
    /// // A signature over SHA-1 is weak now, which says more.
    /// assert_eq!(policy.nist_note(&Algorithm::Rsa, &over_sha1), None);
    /// ```
    #[must_use]
    pub fn nist_note(
        &self,
        algorithm: &Algorithm,
        parameters: &Parameters,
    ) -> Option<&'static str> {
        let uses_sha1 = parameters
            .digest
            .as_ref()
            .is_some_and(|digest| digest.algorithm == Algorithm::Sha1);
        (uses_sha1 && self.verdict(Some(algorithm), parameters) == Verdict::Fine)
            .then_some(SHA1_RETIREMENT)
    }

    /// Classifies the protocol a call selects; `None` when its name could
    /// not be read.
    ///
    /// A retired version is [`Verdict::WeakNow`]: SSL 2.0 and 3.0, TLS 1.0
    /// and 1.1, and DTLS 1.0. Any other protocol is [`Verdict::Unknown`],
    /// since its name does not say which key exchange a connection runs. So
    /// is SSL with no version, which the JDK takes for TLS.
    #[must_use]
    pub fn protocol_verdict(&self, protocol: Option<&Protocol>) -> Verdict {
        protocol
            .and_then(|protocol| self.protocol_concern(protocol))
            .map_or(Verdict::Unknown, |concern| concern.verdict())
    }

    /// Why `protocol` needs attention; `None` when its version is not
    /// retired.
    #[must_use]
    pub fn protocol_concern(&self, protocol: &Protocol) -> Option<Concern> {
        is_retired(protocol).then(|| Concern::RetiredProtocol(protocol.clone()))
    }

    /// Classifies what `finding` names: its protocol when it is for one, or
    /// else its algorithm.
    #[must_use]
    pub fn verdict_of(&self, finding: &Finding) -> Verdict {
        if finding.kind == FindingKind::Protocol {
            self.protocol_verdict(finding.protocol.as_ref())
        } else {
            self.verdict(finding.algorithm.as_ref(), &finding.parameters)
        }
    }

    /// Why what `finding` names needs attention; `None` when nothing known
    /// is wrong with it, or when it names nothing.
    #[must_use]
    pub fn concern_of(&self, finding: &Finding) -> Option<Concern> {
        if finding.kind == FindingKind::Protocol {
            self.protocol_concern(finding.protocol.as_ref()?)
        } else {
            self.concern(finding.algorithm.as_ref()?, &finding.parameters)
        }
    }

    /// What is wrong with `algorithm` itself, whatever it is built on.
    ///
    /// It is weak, its key is short, or a quantum computer breaks it.
    fn own_concern(&self, algorithm: &Algorithm, parameters: &Parameters) -> Option<Concern> {
        match algorithm {
            Algorithm::Md2
            | Algorithm::Md4
            | Algorithm::Md5
            | Algorithm::Sha1
            | Algorithm::Des
            | Algorithm::TripleDes
            | Algorithm::Rc2
            | Algorithm::Blowfish
            | Algorithm::Cast5
            | Algorithm::Idea
            | Algorithm::Skipjack
            | Algorithm::Tea
            | Algorithm::Xtea
            | Algorithm::Rc5
            | Algorithm::Rc4 => Some(Concern::Weak(algorithm.clone())),
            Algorithm::Rsa
            | Algorithm::Dsa
            | Algorithm::Dh
            | Algorithm::Mqv
            | Algorithm::Dhies
            | Algorithm::ElGamal => Some(match parameters.key_size {
                Some(bits) if bits < self.min_modulus_bits => Concern::ShortKey,
                _ => match withdrawn_variant(algorithm, parameters) {
                    Some(variant) => Concern::QuantumVulnerableVariant(variant),
                    None => Concern::QuantumVulnerable(algorithm.clone()),
                },
            }),
            Algorithm::Ec
            | Algorithm::Ecdsa
            | Algorithm::EdDsa
            | Algorithm::Ecnr
            | Algorithm::Ecdh
            | Algorithm::Xdh
            | Algorithm::Ecmqv
            | Algorithm::Ecies
            | Algorithm::Sm2 => Some(Concern::QuantumVulnerable(algorithm.clone())),
            Algorithm::Sha2
            | Algorithm::Sha3
            | Algorithm::Aes
            | Algorithm::ChaCha20
            | Algorithm::Hmac
            | Algorithm::Poly1305
            | Algorithm::Hkdf
            | Algorithm::Kdf1
            | Algorithm::Kdf2
            | Algorithm::ConcatKdf
            | Algorithm::X942Kdf
            | Algorithm::Pbkdf1
            | Algorithm::Pbkdf2
            | Algorithm::Pkcs12Kdf
            | Algorithm::EvpBytesToKey
            | Algorithm::Argon2
            | Algorithm::Scrypt
            | Algorithm::Bcrypt
            | Algorithm::Mgf1
            | Algorithm::MlKem
            | Algorithm::MlDsa
            | Algorithm::SlhDsa
            | Algorithm::Other(_) => None,
        }
    }
}

/// The way of using `algorithm` that `parameters` describe, where NIST says
/// by name that it no longer approves it.
///
/// PKCS #1 v1.5 padding is approved for signatures, so with a hash, which
/// only a signature has, it is no such variant.
fn withdrawn_variant(algorithm: &Algorithm, parameters: &Parameters) -> Option<Variant> {
    match (algorithm, &parameters.padding) {
        (Algorithm::Rsa, Some(Padding::X931)) => Some(Variant::X931Signature),
        (Algorithm::Rsa, Some(Padding::Pkcs1)) if parameters.digest.is_none() => {
            Some(Variant::Pkcs1Encryption)
        }
        _ => None,
    }
}

/// Whether `parameters` name a hash this model has a family for.
fn has_known_hash(parameters: &Parameters) -> bool {
    parameters
        .digest
        .as_ref()
        .is_some_and(|digest| !matches!(digest.algorithm, Algorithm::Other(_)))
}

/// Whether `parameters` are of a hash cut down to a length that gives less
/// than 112 bits of security against collisions. A length that is not known
/// is not taken for a short one.
fn is_cut_short(parameters: &Parameters) -> bool {
    parameters.truncated_from.is_some() && parameters.key_size.is_some_and(|bits| bits < 224)
}

/// Whether collisions in its hash do `algorithm` no harm.
///
/// They do none in an HMAC or in what is built on it, where the hash input
/// holds a secret, or where it makes a mask. PBKDF1 and the derivations of
/// PKCS #12 and OpenSSL are left out: they apply the hash to a password
/// plainly.
fn survives_collisions(algorithm: &Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::Hmac
            | Algorithm::Hkdf
            | Algorithm::Kdf1
            | Algorithm::Kdf2
            | Algorithm::ConcatKdf
            | Algorithm::X942Kdf
            | Algorithm::Pbkdf2
            | Algorithm::Mgf1
    )
}

/// Whether a standard forbids this version of a protocol: RFC 6176, RFC
/// 7568 or RFC 8996.
fn is_retired(protocol: &Protocol) -> bool {
    match protocol {
        Protocol::Ssl2 | Protocol::Ssl3 | Protocol::Tls10 | Protocol::Tls11 | Protocol::Dtls10 => {
            true
        }
        Protocol::Ssl
        | Protocol::Tls
        | Protocol::Tls12
        | Protocol::Tls13
        | Protocol::Dtls
        | Protocol::Dtls12
        | Protocol::Dtls13
        | Protocol::Other(_) => false,
    }
}

/// A way of using RSA that NIST names as one it no longer approves, though
/// it approves RSA itself until its transition dates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Variant {
    /// An RSA signature in the format of ANSI X9.31, which FIPS 186-5
    /// removed.
    X931Signature,
    /// RSA encryption with PKCS #1 v1.5 padding, which SP 800-131A disallows
    /// for key transport. The same padding in a signature is approved.
    Pkcs1Encryption,
}

/// Why a use of cryptography needs attention.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Concern {
    /// This algorithm is broken or too weak today. It is the one in use,
    /// the hash a scheme is built on, or the cipher integrated encryption
    /// encrypts with.
    Weak(Algorithm),
    /// The key's modulus is shorter than [`Policy::min_modulus_bits`].
    ShortKey,
    /// A quantum computer breaks this algorithm, the one in use.
    ///
    /// RSA used in one of the ways [`Variant`] lists is
    /// [`Concern::QuantumVulnerableVariant`] instead.
    QuantumVulnerable(Algorithm),
    /// A quantum computer breaks the algorithm in use, and NIST no longer
    /// approves this way of using it.
    QuantumVulnerableVariant(Variant),
    /// This version of a protocol is retired.
    RetiredProtocol(Protocol),
}

impl Concern {
    /// The verdict this reason gives.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        match self {
            Self::Weak(_) | Self::ShortKey | Self::RetiredProtocol(_) => Verdict::WeakNow,
            Self::QuantumVulnerable(_) | Self::QuantumVulnerableVariant(_) => {
                Verdict::QuantumVulnerable
            }
        }
    }

    /// What NIST says about the end of the algorithm's use.
    ///
    /// It is `None` unless the concern is [`Concern::QuantumVulnerable`] and
    /// holds a family that [`Policy`] rates so, or is
    /// [`Concern::QuantumVulnerableVariant`]. A short key or a broken hash
    /// gets none, whatever the algorithm.
    ///
    /// NIST IR 8547 lists the quantum-vulnerable algorithms NIST approves
    /// and gives them transition dates. An algorithm it does not list has no
    /// dates, and the text says that NIST does not approve it. That holds
    /// for X25519, X448, ElGamal, DHIES, ECIES, ECNR and SM2. DSA has no
    /// dates either: since FIPS 186-5, NIST approves it only for verifying
    /// signatures that exist. Nor has a [`Variant`]: the text says that NIST
    /// no longer approves it.
    ///
    /// # Examples
    ///
    /// ```
    /// use shorline_core::{Algorithm, Concern};
    ///
    /// let rsa = Concern::QuantumVulnerable(Algorithm::Rsa);
    /// assert_eq!(
    ///     rsa.nist_transition(),
    ///     Some("deprecated after 2030, disallowed after 2035 (NIST IR 8547)")
    /// );
    /// let elgamal = Concern::QuantumVulnerable(Algorithm::ElGamal);
    /// assert_eq!(
    ///     elgamal.nist_transition(),
    ///     Some("not among the quantum-vulnerable algorithms NIST approves (NIST IR 8547)")
    /// );
    /// assert_eq!(Concern::ShortKey.nist_transition(), None);
    /// ```
    #[must_use]
    pub fn nist_transition(&self) -> Option<&'static str> {
        let algorithm = match self {
            Self::QuantumVulnerable(algorithm) => algorithm,
            Self::QuantumVulnerableVariant(Variant::X931Signature) => {
                return Some(NO_NEW_SIGNATURES);
            }
            Self::QuantumVulnerableVariant(Variant::Pkcs1Encryption) => {
                return Some("no longer approved for key transport (SP 800-131A)");
            }
            Self::Weak(_) | Self::ShortKey | Self::RetiredProtocol(_) => return None,
        };
        // Every algorithm is named, so that a new one cannot get a text
        // nobody chose for it.
        match algorithm {
            // Tables 2 and 4 of the report list these, as families: every
            // quantum-vulnerable algorithm NIST approves.
            Algorithm::Rsa
            | Algorithm::Dh
            | Algorithm::Mqv
            | Algorithm::Ec
            | Algorithm::Ecdsa
            | Algorithm::EdDsa
            | Algorithm::Ecdh
            | Algorithm::Ecmqv => Some(TRANSITION_DATES),
            Algorithm::Dsa => Some(NO_NEW_SIGNATURES),
            // The tables are complete, and these are not in them. X25519 and
            // X448 are no form of the ECDH they list: that is SP 800-56A's,
            // which does not approve the two.
            Algorithm::Xdh
            | Algorithm::ElGamal
            | Algorithm::Dhies
            | Algorithm::Ecies
            | Algorithm::Ecnr
            | Algorithm::Sm2 => {
                Some("not among the quantum-vulnerable algorithms NIST approves (NIST IR 8547)")
            }
            // No policy rates these quantum-vulnerable.
            Algorithm::Md2
            | Algorithm::Md4
            | Algorithm::Md5
            | Algorithm::Sha1
            | Algorithm::Des
            | Algorithm::TripleDes
            | Algorithm::Rc2
            | Algorithm::Blowfish
            | Algorithm::Cast5
            | Algorithm::Idea
            | Algorithm::Skipjack
            | Algorithm::Tea
            | Algorithm::Xtea
            | Algorithm::Rc5
            | Algorithm::Rc4
            | Algorithm::Sha2
            | Algorithm::Sha3
            | Algorithm::Aes
            | Algorithm::ChaCha20
            | Algorithm::Hmac
            | Algorithm::Poly1305
            | Algorithm::Hkdf
            | Algorithm::Kdf1
            | Algorithm::Kdf2
            | Algorithm::ConcatKdf
            | Algorithm::X942Kdf
            | Algorithm::Pbkdf1
            | Algorithm::Pbkdf2
            | Algorithm::Pkcs12Kdf
            | Algorithm::EvpBytesToKey
            | Algorithm::Argon2
            | Algorithm::Scrypt
            | Algorithm::Bcrypt
            | Algorithm::Mgf1
            | Algorithm::MlKem
            | Algorithm::MlDsa
            | Algorithm::SlhDsa
            | Algorithm::Other(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithm::{Digest, Kdf, Mode};
    use crate::finding::{Confidence, Location, RuleId};

    #[test]
    fn classical_public_key_algorithms_are_quantum_vulnerable_at_any_size() {
        let policy = Policy::default();
        let big = Parameters::default().with_key_size(8192);
        assert_eq!(
            policy.verdict(Some(&Algorithm::Rsa), &big),
            Verdict::QuantumVulnerable
        );
        assert_eq!(
            policy.verdict(Some(&Algorithm::Ecdsa), &Parameters::default()),
            Verdict::QuantumVulnerable
        );
    }

    #[test]
    fn elgamal_and_sm2_are_quantum_vulnerable() {
        let policy = Policy::default();
        for algorithm in [Algorithm::ElGamal, Algorithm::Sm2] {
            assert_eq!(
                policy.verdict(Some(&algorithm), &Parameters::default()),
                Verdict::QuantumVulnerable,
                "{algorithm}"
            );
        }
        // ElGamal works over a finite field, as DH does: a short modulus
        // is weak now. SM2's curve is fixed.
        let short = Parameters::default().with_key_size(1024);
        assert_eq!(
            policy.verdict(Some(&Algorithm::ElGamal), &short),
            Verdict::WeakNow
        );
        assert_eq!(
            policy.verdict(
                Some(&Algorithm::ElGamal),
                &short.clone().with_key_size(2048)
            ),
            Verdict::QuantumVulnerable
        );
    }

    #[test]
    fn a_concern_names_the_first_reason_in_the_order_hash_cipher_algorithm() {
        let policy = Policy::default();
        let concern =
            |algorithm: Algorithm, parameters: Parameters| policy.concern(&algorithm, &parameters);
        let plain = Parameters::default;
        let md5 = || plain().with_digest(Digest::new(Algorithm::Md5));
        let weak = |algorithm| Some(Concern::Weak(algorithm));

        // The hash comes before a short key and before a weak cipher.
        assert_eq!(
            concern(Algorithm::Rsa, md5().with_key_size(1024)),
            weak(Algorithm::Md5)
        );
        assert_eq!(
            concern(Algorithm::Ecies, md5().with_cipher(Algorithm::TripleDes)),
            weak(Algorithm::Md5)
        );
        // The cipher comes before the short key of the scheme around it.
        assert_eq!(
            concern(
                Algorithm::Dhies,
                plain().with_cipher(Algorithm::Des).with_key_size(1024)
            ),
            weak(Algorithm::Des)
        );
        assert_eq!(
            concern(Algorithm::Ecies, plain().with_cipher(Algorithm::Aes)),
            Some(Concern::QuantumVulnerable(Algorithm::Ecies))
        );
        assert_eq!(concern(Algorithm::Rc4, plain()), weak(Algorithm::Rc4));
        assert_eq!(
            concern(Algorithm::Dsa, plain().with_key_size(1024)),
            Some(Concern::ShortKey)
        );
        assert_eq!(
            concern(Algorithm::Dsa, plain().with_key_size(2048)),
            Some(Concern::QuantumVulnerable(Algorithm::Dsa))
        );
        // NIST withdrew DSA for signing before it set the dates for the others.
        assert_eq!(
            Concern::QuantumVulnerable(Algorithm::Dsa).nist_transition(),
            Some("no longer approved for new signatures (FIPS 186-5)")
        );
        for listed in [
            Algorithm::Rsa,
            Algorithm::Dh,
            Algorithm::Mqv,
            Algorithm::Ec,
            Algorithm::Ecdsa,
            Algorithm::EdDsa,
            Algorithm::Ecdh,
            Algorithm::Ecmqv,
        ] {
            assert_eq!(
                concern(listed.clone(), plain()).unwrap().nist_transition(),
                Some(TRANSITION_DATES),
                "{listed}"
            );
        }
        // A date would say NIST approves these until then, and it does not.
        for unlisted in [
            Algorithm::Xdh,
            Algorithm::ElGamal,
            Algorithm::Dhies,
            Algorithm::Ecies,
            Algorithm::Ecnr,
            Algorithm::Sm2,
        ] {
            assert_eq!(
                concern(unlisted.clone(), plain())
                    .unwrap()
                    .nist_transition(),
                Some("not among the quantum-vulnerable algorithms NIST approves (NIST IR 8547)"),
                "{unlisted}"
            );
        }
        assert_eq!(weak(Algorithm::Rc4).unwrap().nist_transition(), None);
        // A concern built by hand for an algorithm no quantum computer breaks.
        assert_eq!(
            Concern::QuantumVulnerable(Algorithm::Aes).nist_transition(),
            None
        );
        // A hash that does no harm where it is used is no concern.
        assert_eq!(concern(Algorithm::Hmac, md5()), None);
        assert_eq!(concern(Algorithm::Aes, plain()), None);
        // An algorithm with no family still has one when its hash is broken.
        let other = || Algorithm::Other("X".to_owned());
        assert_eq!(concern(other(), md5()), weak(Algorithm::Md5));
        assert_eq!(concern(other(), plain()), None);
        assert_eq!(policy.verdict(Some(&other()), &md5()), Verdict::WeakNow);
        assert_eq!(policy.verdict(Some(&other()), &plain()), Verdict::Unknown);
    }

    #[test]
    fn only_a_fine_use_of_sha1_has_a_note() {
        let policy = Policy::default();
        let over = |hash: Algorithm| Parameters::default().with_digest(Digest::new(hash));
        let sha1 = || over(Algorithm::Sha1);
        let keyed_by = |derivation| sha1().with_derivation(derivation);
        for (algorithm, parameters) in [
            (Algorithm::Hmac, sha1()),
            (Algorithm::Hkdf, sha1()),
            (Algorithm::Kdf1, sha1()),
            (Algorithm::Kdf2, sha1()),
            (Algorithm::ConcatKdf, sha1()),
            (Algorithm::X942Kdf, sha1()),
            (Algorithm::Pbkdf2, sha1()),
            (Algorithm::Mgf1, sha1()),
            (Algorithm::Aes, keyed_by(KeyDerivation::Pbkdf2)),
        ] {
            assert_eq!(
                policy.nist_note(&algorithm, &parameters),
                Some(SHA1_RETIREMENT),
                "{algorithm}"
            );
        }
        for (algorithm, parameters) in [
            // These alert: for the hash, the cipher, or a quantum computer.
            (Algorithm::Sha1, Parameters::default()),
            (Algorithm::Hmac, over(Algorithm::Md4)),
            (Algorithm::Rsa, sha1()),
            (Algorithm::Pbkdf1, sha1()),
            (Algorithm::Pkcs12Kdf, sha1()),
            (Algorithm::EvpBytesToKey, sha1()),
            (Algorithm::Des, keyed_by(KeyDerivation::Pbkdf2)),
            (Algorithm::Ecdh, sha1().with_kdf(Kdf::X963)),
            // Nothing is known of the algorithm.
            (
                Algorithm::Other("X".to_owned()),
                keyed_by(KeyDerivation::Pbkdf2),
            ),
            // No hash is named, or none is used.
            (Algorithm::Pbkdf2, Parameters::default()),
            (Algorithm::Aes, Parameters::default()),
            // NIST never approved MD5, so it has no date for it.
            (Algorithm::Hmac, over(Algorithm::Md5)),
            // The note is on SHA-1 alone.
            (Algorithm::Hmac, over(Algorithm::Sha2)),
        ] {
            assert_eq!(
                policy.nist_note(&algorithm, &parameters),
                None,
                "{algorithm} {parameters:?}"
            );
        }
    }

    #[test]
    fn only_a_retired_version_of_a_protocol_is_weak_now() {
        let policy = Policy::default();
        let retired: Vec<Protocol> = Protocol::known()
            .filter(|protocol| policy.protocol_concern(protocol).is_some())
            .collect();
        assert_eq!(
            retired,
            [
                Protocol::Ssl2,
                Protocol::Ssl3,
                Protocol::Tls10,
                Protocol::Tls11,
                Protocol::Dtls10,
            ]
        );
        for protocol in Protocol::known() {
            let expected = if retired.contains(&protocol) {
                Verdict::WeakNow
            } else {
                Verdict::Unknown
            };
            assert_eq!(
                policy.protocol_verdict(Some(&protocol)),
                expected,
                "{protocol}"
            );
        }
        assert_eq!(policy.protocol_verdict(None), Verdict::Unknown);
    }

    #[test]
    fn a_finding_is_rated_by_what_it_names() {
        let policy = Policy::default();
        let finding = |kind| {
            let rule = RuleId::new("java/jsse/ssl-context");
            Finding::new(rule, kind, Location::new("A.java"), Confidence::High)
        };
        let old = finding(FindingKind::Protocol).with_protocol(Protocol::Tls10);
        assert_eq!(policy.verdict_of(&old), Verdict::WeakNow);
        assert_eq!(
            policy.concern_of(&old),
            Some(Concern::RetiredProtocol(Protocol::Tls10))
        );
        let unread = finding(FindingKind::Protocol);
        assert_eq!(policy.verdict_of(&unread), Verdict::Unknown);
        assert_eq!(policy.concern_of(&unread), None);

        let md5 = finding(FindingKind::SourceCall).with_algorithm(Algorithm::Md5);
        assert_eq!(policy.verdict_of(&md5), Verdict::WeakNow);
        assert_eq!(policy.concern_of(&md5), Some(Concern::Weak(Algorithm::Md5)));
        let unread = finding(FindingKind::SourceCall);
        assert_eq!(policy.verdict_of(&unread), Verdict::Unknown);
        assert_eq!(policy.concern_of(&unread), None);
    }

    #[test]
    fn short_rsa_keys_are_weak_now() {
        let policy = Policy::default();
        let short = Parameters::default().with_key_size(1024);
        assert_eq!(
            policy.verdict(Some(&Algorithm::Rsa), &short),
            Verdict::WeakNow
        );
    }

    #[test]
    fn an_elliptic_curve_key_of_unknown_use_is_quantum_vulnerable() {
        let policy = Policy::default();
        assert_eq!(
            policy.verdict(Some(&Algorithm::Ec), &Parameters::default()),
            Verdict::QuantumVulnerable
        );
    }

    #[test]
    fn a_signature_over_md5_or_sha1_is_weak_now() {
        let policy = Policy::default();
        let sha1 = Parameters::default().with_digest(Digest::new(Algorithm::Sha1));
        let md5 = Parameters::default().with_digest(Digest::new(Algorithm::Md5));
        let sha256 = Parameters::default().with_digest(Digest::new(Algorithm::Sha2).with_bits(256));
        assert_eq!(
            policy.verdict(Some(&Algorithm::Rsa), &sha1),
            Verdict::WeakNow
        );
        assert_eq!(
            policy.verdict(Some(&Algorithm::Ecdsa), &md5),
            Verdict::WeakNow
        );
        assert_eq!(
            policy.verdict(Some(&Algorithm::Rsa), &sha256),
            Verdict::QuantumVulnerable
        );
    }

    #[test]
    fn a_signature_over_an_unknown_hash_is_quantum_vulnerable() {
        let hash = Digest::new(Algorithm::Other("RIPEMD160".to_owned()));
        let parameters = Parameters::default().with_digest(hash);
        assert_eq!(
            Policy::default().verdict(Some(&Algorithm::Ecdsa), &parameters),
            Verdict::QuantumVulnerable
        );
    }

    #[test]
    fn an_hmac_over_sha1_is_not_weak() {
        let policy = Policy::default();
        let sha1 = Parameters::default().with_digest(Digest::new(Algorithm::Sha1));
        assert_eq!(policy.verdict(Some(&Algorithm::Hmac), &sha1), Verdict::Fine);
    }

    #[test]
    fn a_kdf_over_md5_or_sha1_is_not_weak() {
        let policy = Policy::default();
        let over = |hash: Algorithm| {
            Parameters::default()
                .with_digest(Digest::new(hash))
                .with_kdf(Kdf::X963)
        };
        for algorithm in [
            Algorithm::Ecdh,
            Algorithm::Xdh,
            Algorithm::Dh,
            Algorithm::Ecmqv,
            Algorithm::Sm2,
        ] {
            for hash in [Algorithm::Md5, Algorithm::Sha1] {
                assert_eq!(
                    policy.verdict(Some(&algorithm), &over(hash.clone())),
                    Verdict::QuantumVulnerable,
                    "{algorithm} {hash}"
                );
            }
            // MD2 and MD4 stay weak, in a KDF as anywhere.
            assert_eq!(
                policy.verdict(Some(&algorithm), &over(Algorithm::Md4)),
                Verdict::WeakNow,
                "{algorithm}"
            );
        }
        // The same hash in a signature is weak.
        let signed = Parameters::default().with_digest(Digest::new(Algorithm::Sha1));
        assert_eq!(
            policy.verdict(Some(&Algorithm::Ecnr), &signed),
            Verdict::WeakNow
        );
    }

    #[test]
    fn a_kdf_of_its_own_is_as_weak_as_its_hash_only_where_it_applies_it_plainly() {
        let policy = Policy::default();
        let over = |hash: Algorithm| Parameters::default().with_digest(Digest::new(hash));
        let unknown_hash = over(Algorithm::Other("SM3".to_owned()));
        for algorithm in [
            Algorithm::Hkdf,
            Algorithm::Kdf1,
            Algorithm::Kdf2,
            Algorithm::ConcatKdf,
            Algorithm::X942Kdf,
            Algorithm::Pbkdf2,
            Algorithm::Mgf1,
        ] {
            for fine in [
                Parameters::default(),
                unknown_hash.clone(),
                over(Algorithm::Md5),
                over(Algorithm::Sha1),
                over(Algorithm::Sha2),
            ] {
                assert_eq!(
                    policy.verdict(Some(&algorithm), &fine),
                    Verdict::Fine,
                    "{algorithm} {fine:?}"
                );
            }
            for hash in [Algorithm::Md2, Algorithm::Md4] {
                assert_eq!(
                    policy.concern(&algorithm, &over(hash.clone())),
                    Some(Concern::Weak(hash)),
                    "{algorithm}"
                );
            }
        }
        for algorithm in [
            Algorithm::Pbkdf1,
            Algorithm::Pkcs12Kdf,
            Algorithm::EvpBytesToKey,
        ] {
            for hash in [
                Algorithm::Md2,
                Algorithm::Md4,
                Algorithm::Md5,
                Algorithm::Sha1,
            ] {
                assert_eq!(
                    policy.concern(&algorithm, &over(hash.clone())),
                    Some(Concern::Weak(hash)),
                    "{algorithm}"
                );
            }
            assert_eq!(
                policy.verdict(Some(&algorithm), &over(Algorithm::Sha2)),
                Verdict::Fine,
                "{algorithm}"
            );
            // Nothing says whether the hash is a broken one.
            for unknown in [&Parameters::default(), &unknown_hash] {
                assert_eq!(
                    policy.verdict(Some(&algorithm), unknown),
                    Verdict::Unknown,
                    "{algorithm}"
                );
                assert_eq!(policy.concern(&algorithm, unknown), None);
            }
        }
        for algorithm in [Algorithm::Argon2, Algorithm::Scrypt, Algorithm::Bcrypt] {
            assert_eq!(
                policy.verdict(Some(&algorithm), &Parameters::default()),
                Verdict::Fine,
                "{algorithm}"
            );
        }
    }

    #[test]
    fn ecnr_and_mqv_are_quantum_vulnerable_and_short_mqv_keys_weak_now() {
        let policy = Policy::default();
        for algorithm in [Algorithm::Ecnr, Algorithm::Mqv, Algorithm::Ecmqv] {
            assert_eq!(
                policy.verdict(Some(&algorithm), &Parameters::default()),
                Verdict::QuantumVulnerable,
                "{algorithm}"
            );
        }
        // MQV over a finite field takes DH's minimum; over a curve, it has none.
        let short = Parameters::default().with_key_size(1024);
        assert_eq!(
            policy.verdict(Some(&Algorithm::Mqv), &short),
            Verdict::WeakNow
        );
        assert_eq!(
            policy.verdict(Some(&Algorithm::Mqv), &short.clone().with_key_size(2048)),
            Verdict::QuantumVulnerable
        );
        assert_eq!(
            policy.verdict(Some(&Algorithm::Ecmqv), &short),
            Verdict::QuantumVulnerable
        );
    }

    #[test]
    fn integrated_encryption_is_as_weak_as_the_cipher_inside_it() {
        let policy = Policy::default();
        let sha1 = Parameters::default()
            .with_digest(Digest::new(Algorithm::Sha1))
            .with_kdf(Kdf::X963);
        for algorithm in [Algorithm::Ecies, Algorithm::Dhies] {
            // Alone, over SHA-1 in its KDF, and with AES.
            for parameters in [
                Parameters::default(),
                sha1.clone(),
                sha1.clone()
                    .with_cipher(Algorithm::Aes)
                    .with_mode(Mode::Cbc),
            ] {
                assert_eq!(
                    policy.verdict(Some(&algorithm), &parameters),
                    Verdict::QuantumVulnerable,
                    "{algorithm}"
                );
            }
            for cipher in [
                Algorithm::TripleDes,
                Algorithm::Des,
                Algorithm::Rc2,
                Algorithm::Blowfish,
                Algorithm::Rc4,
            ] {
                let weak = Parameters::default().with_cipher(cipher.clone());
                assert_eq!(
                    policy.verdict(Some(&algorithm), &weak),
                    Verdict::WeakNow,
                    "{algorithm} {cipher}"
                );
            }
            // A cipher with no verdict changes nothing.
            let other = Parameters::default().with_cipher(Algorithm::Other("SM4".to_owned()));
            assert_eq!(
                policy.verdict(Some(&algorithm), &other),
                Verdict::QuantumVulnerable
            );
        }
        // DHIES takes DH's minimum, and ECIES has none.
        let short = Parameters::default().with_key_size(1024);
        assert_eq!(
            policy.verdict(Some(&Algorithm::Dhies), &short),
            Verdict::WeakNow
        );
        assert_eq!(
            policy.verdict(Some(&Algorithm::Ecies), &short),
            Verdict::QuantumVulnerable
        );
    }

    #[test]
    fn md2_and_md4_are_weak_now_in_every_use() {
        let policy = Policy::default();
        for hash in [Algorithm::Md2, Algorithm::Md4] {
            let digest = Parameters::default().with_digest(Digest::new(hash.clone()));
            for (algorithm, parameters) in [
                (&hash, &Parameters::default()),
                (&Algorithm::Rsa, &digest),
                (&Algorithm::Hmac, &digest),
            ] {
                assert_eq!(
                    policy.verdict(Some(algorithm), parameters),
                    Verdict::WeakNow,
                    "{algorithm} {hash}"
                );
            }
        }
    }

    #[test]
    fn rc2_is_weak_now_and_poly1305_fine() {
        let policy = Policy::default();
        let plain = Parameters::default();
        assert_eq!(
            policy.verdict(Some(&Algorithm::Rc2), &plain),
            Verdict::WeakNow
        );
        assert_eq!(
            policy.verdict(Some(&Algorithm::Poly1305), &plain),
            Verdict::Fine
        );
    }

    #[test]
    fn a_way_of_using_rsa_that_nist_no_longer_approves_gets_no_dates() {
        let policy = Policy::default();
        let padded = |padding| Parameters::default().with_padding(padding);
        let over = |hash, padding| padded(padding).with_digest(Digest::new(hash));
        let rsa = |parameters: &Parameters| policy.concern(&Algorithm::Rsa, parameters);

        // X9.31 with its hash, and with one that could not be read.
        for x931 in [
            over(Algorithm::Sha2, Padding::X931),
            padded(Padding::X931),
            padded(Padding::X931).with_key_size(2048),
        ] {
            let concern = rsa(&x931).unwrap();
            assert_eq!(
                concern,
                Concern::QuantumVulnerableVariant(Variant::X931Signature)
            );
            assert_eq!(concern.verdict(), Verdict::QuantumVulnerable);
            assert_eq!(
                concern.nist_transition(),
                Some("no longer approved for new signatures (FIPS 186-5)")
            );
        }
        let pkcs1 = rsa(&padded(Padding::Pkcs1)).unwrap();
        assert_eq!(
            pkcs1,
            Concern::QuantumVulnerableVariant(Variant::Pkcs1Encryption)
        );
        assert_eq!(pkcs1.verdict(), Verdict::QuantumVulnerable);
        assert_eq!(
            pkcs1.nist_transition(),
            Some("no longer approved for key transport (SP 800-131A)")
        );

        // PKCS #1 v1.5 padding is approved in a signature, and NIST names
        // none of the others.
        for other in [
            over(Algorithm::Sha2, Padding::Pkcs1),
            over(Algorithm::Sha2, Padding::Pss),
            over(Algorithm::Sha2, Padding::Other("ISO9796-2".to_owned())),
            padded(Padding::Oaep),
            padded(Padding::NoPadding),
            Parameters::default(),
        ] {
            let concern = rsa(&other);
            assert_eq!(
                concern,
                Some(Concern::QuantumVulnerable(Algorithm::Rsa)),
                "{other:?}"
            );
        }
        // The same padding on another algorithm is no variant of RSA.
        for padding in [Padding::X931, Padding::Pkcs1] {
            assert_eq!(
                policy.concern(&Algorithm::ElGamal, &padded(padding)),
                Some(Concern::QuantumVulnerable(Algorithm::ElGamal))
            );
        }
        // A broken hash and a short key come first.
        assert_eq!(
            rsa(&over(Algorithm::Sha1, Padding::X931)),
            Some(Concern::Weak(Algorithm::Sha1))
        );
        for padding in [Padding::X931, Padding::Pkcs1] {
            assert_eq!(
                rsa(&padded(padding).with_key_size(1024)),
                Some(Concern::ShortKey)
            );
        }
    }

    #[test]
    fn a_cipher_with_a_64_bit_block_is_weak_now_in_every_use() {
        let policy = Policy::default();
        let plain = Parameters::default;
        for cipher in [
            Algorithm::Blowfish,
            Algorithm::Cast5,
            Algorithm::Idea,
            Algorithm::Skipjack,
            Algorithm::Tea,
            Algorithm::Xtea,
            Algorithm::Rc5,
        ] {
            // A longer key or another mode leaves the block as short.
            for parameters in [
                plain(),
                plain().with_key_size(256),
                plain().with_mode(Mode::Ctr),
                plain().with_mode(Mode::Cmac),
            ] {
                let concern = policy.concern(&cipher, &parameters);
                assert_eq!(concern, Some(Concern::Weak(cipher.clone())), "{cipher}");
                assert_eq!(concern.unwrap().nist_transition(), None, "{cipher}");
            }
        }
        // RC5-64 has a 128-bit block, and no family.
        let rc5_64 = Algorithm::Other("RC5-64".to_owned());
        assert_eq!(policy.verdict(Some(&rc5_64), &plain()), Verdict::Unknown);
    }

    #[test]
    fn a_sha_512_cut_short_is_unknown_as_a_hash_alone() {
        let policy = Policy::default();
        let cut = |bits: Option<u32>| Parameters {
            key_size: bits,
            truncated_from: Some(512),
            ..Parameters::default()
        };
        for (bits, verdict) in [
            (Some(128), Verdict::Unknown),
            (Some(223), Verdict::Unknown),
            (Some(224), Verdict::Fine),
            (Some(256), Verdict::Fine),
            (None, Verdict::Fine),
        ] {
            assert_eq!(
                policy.verdict(Some(&Algorithm::Sha2), &cut(bits)),
                verdict,
                "{bits:?}"
            );
        }
        // In a scheme, the scheme's own verdict stands.
        let mut digest = Digest::new(Algorithm::Sha2).with_bits(128);
        digest.truncated_from = Some(512);
        let over = Parameters::default().with_digest(digest);
        assert_eq!(policy.verdict(Some(&Algorithm::Hmac), &over), Verdict::Fine);
        assert_eq!(
            policy.verdict(Some(&Algorithm::Rsa), &over),
            Verdict::QuantumVulnerable
        );
    }

    #[test]
    fn a_cipher_mac_takes_the_ciphers_verdict() {
        let policy = Policy::default();
        let cmac = Parameters::default().with_mode(Mode::Cmac);
        assert_eq!(policy.verdict(Some(&Algorithm::Aes), &cmac), Verdict::Fine);
        assert_eq!(
            policy.verdict(Some(&Algorithm::TripleDes), &cmac),
            Verdict::WeakNow
        );
    }

    #[test]
    fn a_password_based_key_is_weak_when_its_digest_is_used_directly() {
        let policy = Policy::default();
        let pbe = |hash: Algorithm, derivation| {
            Parameters::default()
                .with_digest(Digest::new(hash))
                .with_derivation(derivation)
        };
        // A broken hash used directly.
        for derivation in [
            KeyDerivation::Pbkdf1,
            KeyDerivation::Pkcs12,
            KeyDerivation::Other,
        ] {
            assert_eq!(
                policy.verdict(Some(&Algorithm::Aes), &pbe(Algorithm::Sha1, derivation)),
                Verdict::WeakNow,
                "{derivation}"
            );
        }
        // SHA-1 through HMAC is not.
        let pbkdf2_sha1 = pbe(Algorithm::Sha1, KeyDerivation::Pbkdf2);
        assert_eq!(
            policy.verdict(Some(&Algorithm::Aes), &pbkdf2_sha1),
            Verdict::Fine
        );
        // The cipher can still be weak.
        assert_eq!(
            policy.verdict(Some(&Algorithm::Des), &pbkdf2_sha1),
            Verdict::WeakNow
        );
    }

    #[test]
    fn a_weak_cipher_keyed_from_a_password_is_the_reason_before_its_hash() {
        let policy = Policy::default();
        let pbe = |hash: Algorithm, derivation| {
            Parameters::default()
                .with_digest(Digest::new(hash))
                .with_derivation(derivation)
        };
        let weak = |algorithm| Some(Concern::Weak(algorithm));
        // As Java's names pair them: PBEWithMD5AndDES, PBEWithMD5AndTripleDES,
        // PBEWithSHA1AndDESede, PBEWithSHA1AndRC2_40, PBEWithSHA1AndRC4_128
        // and PBEWithMD2AndDES.
        for (cipher, hash, derivation) in [
            (Algorithm::Des, Algorithm::Md5, KeyDerivation::Pbkdf1),
            (Algorithm::TripleDes, Algorithm::Md5, KeyDerivation::Other),
            (Algorithm::TripleDes, Algorithm::Sha1, KeyDerivation::Pkcs12),
            (Algorithm::Rc2, Algorithm::Sha1, KeyDerivation::Pkcs12),
            (Algorithm::Rc4, Algorithm::Sha1, KeyDerivation::Pkcs12),
            (Algorithm::Des, Algorithm::Md2, KeyDerivation::Pbkdf1),
        ] {
            let parameters = pbe(hash.clone(), derivation);
            assert_eq!(
                policy.concern(&cipher, &parameters),
                weak(cipher.clone()),
                "{cipher} {hash}"
            );
            assert_eq!(policy.verdict(Some(&cipher), &parameters), Verdict::WeakNow);
        }
        // A cipher that is not weak leaves the hash as the reason.
        assert_eq!(
            policy.concern(
                &Algorithm::Aes,
                &pbe(Algorithm::Sha1, KeyDerivation::Pbkdf1)
            ),
            weak(Algorithm::Sha1)
        );
        // Only a key from a password changes the order: a weak cipher
        // with a broken hash beside it still gives the hash.
        let hashed = Parameters::default().with_digest(Digest::new(Algorithm::Md5));
        assert_eq!(
            policy.concern(&Algorithm::Des, &hashed),
            weak(Algorithm::Md5)
        );
    }

    #[test]
    fn an_unresolved_algorithm_is_unknown_not_fine() {
        let policy = Policy::default();
        assert_eq!(
            policy.verdict(None, &Parameters::default()),
            Verdict::Unknown
        );
        assert_eq!(
            policy.verdict(
                Some(&Algorithm::Other("Twofish".to_owned())),
                &Parameters::default()
            ),
            Verdict::Unknown
        );
    }

    #[test]
    fn verdicts_order_by_urgency() {
        assert!(Verdict::Fine < Verdict::Unknown);
        assert!(Verdict::Unknown < Verdict::QuantumVulnerable);
        assert!(Verdict::QuantumVulnerable < Verdict::WeakNow);
    }
}
