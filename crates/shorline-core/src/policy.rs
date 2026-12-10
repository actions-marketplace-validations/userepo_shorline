//! The policy that turns an algorithm and its parameters into a verdict.

use std::fmt;

use crate::algorithm::{Algorithm, KeyDerivation, Parameters};

/// Whether a use of cryptography needs attention, and how soon.
///
/// The order is by urgency, so a `--fail-on` threshold can compare verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Verdict {
    /// Safe against known classical and quantum attacks.
    Fine,
    /// The analyzer could not tell which algorithm is used.
    Unknown,
    /// Breakable by a quantum computer running Shor's algorithm.
    QuantumVulnerable,
    /// Considered broken or too weak today, quantum computers aside.
    WeakNow,
}

impl Verdict {
    /// The NIST IR 8547 transition dates that apply to this verdict.
    #[must_use]
    pub fn deadline(self) -> Option<&'static str> {
        match self {
            Self::QuantumVulnerable => {
                Some("deprecated after 2030, disallowed after 2035 (NIST IR 8547)")
            }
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
/// Build it from [`Policy::default`] with struct update syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Classifies a use of `algorithm` configured with `parameters`.
    ///
    /// A scheme built on MD2, MD4, MD5 or SHA-1, such as an RSA signature
    /// over a SHA-1 digest or a key derived from a password with PBKDF1, is
    /// [`Verdict::WeakNow`] whatever the algorithm. A scheme that uses MD5
    /// or SHA-1 where collisions do not break it is not: an HMAC, PBKDF2,
    /// which uses HMAC, or a KDF over a shared secret. Over MD2 or MD4 it
    /// is: both have preimage attacks, and HMAC-MD4 itself has been attacked.
    ///
    /// Integrated encryption that encrypts with a cipher that is
    /// [`Verdict::WeakNow`] alone, such as 3DES, is too.
    #[must_use]
    pub fn verdict(&self, algorithm: Option<&Algorithm>, parameters: &Parameters) -> Verdict {
        let Some(algorithm) = algorithm else {
            return Verdict::Unknown;
        };
        let collisions_harmless = *algorithm == Algorithm::Hmac
            || parameters.derivation == Some(KeyDerivation::Pbkdf2)
            || parameters.kdf.is_some();
        let on_broken_hash = match parameters.digest.as_ref().map(|digest| &digest.algorithm) {
            Some(Algorithm::Md2 | Algorithm::Md4) => true,
            Some(Algorithm::Md5 | Algorithm::Sha1) => !collisions_harmless,
            _ => false,
        };
        if on_broken_hash {
            return Verdict::WeakNow;
        }
        // The cipher inside integrated encryption is rated as it is alone.
        let on_weak_cipher = parameters.cipher.as_ref().is_some_and(|cipher| {
            self.verdict(Some(cipher), &Parameters::default()) == Verdict::WeakNow
        });
        if on_weak_cipher {
            return Verdict::WeakNow;
        }
        match algorithm {
            Algorithm::Md2
            | Algorithm::Md4
            | Algorithm::Md5
            | Algorithm::Sha1
            | Algorithm::Des
            | Algorithm::TripleDes
            | Algorithm::Rc2
            | Algorithm::Rc4 => Verdict::WeakNow,
            Algorithm::Rsa
            | Algorithm::Dsa
            | Algorithm::Dh
            | Algorithm::Mqv
            | Algorithm::Dhies
            | Algorithm::ElGamal => match parameters.key_size {
                Some(bits) if bits < self.min_modulus_bits => Verdict::WeakNow,
                _ => Verdict::QuantumVulnerable,
            },
            Algorithm::Ec
            | Algorithm::Ecdsa
            | Algorithm::EdDsa
            | Algorithm::Ecnr
            | Algorithm::Ecdh
            | Algorithm::Ecmqv
            | Algorithm::Ecies
            | Algorithm::Sm2 => Verdict::QuantumVulnerable,
            Algorithm::Sha2
            | Algorithm::Sha3
            | Algorithm::Aes
            | Algorithm::ChaCha20
            | Algorithm::Hmac
            | Algorithm::Poly1305
            | Algorithm::MlKem
            | Algorithm::MlDsa
            | Algorithm::SlhDsa => Verdict::Fine,
            Algorithm::Other(_) => Verdict::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithm::{Digest, Kdf, Mode};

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
    fn an_unresolved_algorithm_is_unknown_not_fine() {
        let policy = Policy::default();
        assert_eq!(
            policy.verdict(None, &Parameters::default()),
            Verdict::Unknown
        );
        assert_eq!(
            policy.verdict(
                Some(&Algorithm::Other("Blowfish".to_owned())),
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
