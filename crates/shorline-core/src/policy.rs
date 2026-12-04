//! The policy that turns an algorithm and its parameters into a verdict.

use std::fmt;

use crate::algorithm::{Algorithm, Parameters};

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
    /// RSA, DSA and DH keys with a modulus below this many bits are [`Verdict::WeakNow`].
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
    /// A scheme built on MD5 or SHA-1, such as an RSA signature over a
    /// SHA-1 digest, is [`Verdict::WeakNow`] whatever the algorithm. An
    /// HMAC is not: it stays sound over a hash that has collisions.
    #[must_use]
    pub fn verdict(&self, algorithm: Option<&Algorithm>, parameters: &Parameters) -> Verdict {
        let Some(algorithm) = algorithm else {
            return Verdict::Unknown;
        };
        // A signature is only as strong as the hash it signs. An HMAC is the
        // exception: it does not rely on its hash resisting collisions.
        let on_broken_hash = parameters
            .digest
            .as_ref()
            .is_some_and(|digest| matches!(digest.algorithm, Algorithm::Md5 | Algorithm::Sha1));
        if on_broken_hash && *algorithm != Algorithm::Hmac {
            return Verdict::WeakNow;
        }
        match algorithm {
            Algorithm::Md5
            | Algorithm::Sha1
            | Algorithm::Des
            | Algorithm::TripleDes
            | Algorithm::Rc4 => Verdict::WeakNow,
            Algorithm::Rsa | Algorithm::Dsa | Algorithm::Dh => match parameters.key_size {
                Some(bits) if bits < self.min_modulus_bits => Verdict::WeakNow,
                _ => Verdict::QuantumVulnerable,
            },
            Algorithm::Ec | Algorithm::Ecdsa | Algorithm::EdDsa | Algorithm::Ecdh => {
                Verdict::QuantumVulnerable
            }
            Algorithm::Sha2
            | Algorithm::Sha3
            | Algorithm::Aes
            | Algorithm::ChaCha20
            | Algorithm::Hmac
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
    use crate::algorithm::Digest;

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
    fn an_hmac_over_sha1_is_not_weak() {
        let policy = Policy::default();
        let sha1 = Parameters::default().with_digest(Digest::new(Algorithm::Sha1));
        assert_eq!(policy.verdict(Some(&Algorithm::Hmac), &sha1), Verdict::Fine);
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
