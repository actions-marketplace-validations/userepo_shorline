//! The protocols that secure a connection, by version.

use std::fmt;

/// A version of SSL, TLS or DTLS that code asks for.
///
/// It is no algorithm: the algorithms of a connection are agreed when it
/// opens, from what both sides allow.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Protocol {
    /// SSL, with no version named. The JDK takes this name for TLS.
    Ssl,
    /// SSL 2.0.
    Ssl2,
    /// SSL 3.0.
    Ssl3,
    /// TLS, with no version named.
    Tls,
    /// TLS 1.0.
    Tls10,
    /// TLS 1.1.
    Tls11,
    /// TLS 1.2.
    Tls12,
    /// TLS 1.3.
    Tls13,
    /// DTLS, which is TLS over datagrams, with no version named.
    Dtls,
    /// DTLS 1.0.
    Dtls10,
    /// DTLS 1.2.
    Dtls12,
    /// DTLS 1.3.
    Dtls13,
    /// A protocol this model does not know, by the name the source gave it.
    Other(String),
}

impl Protocol {
    /// Every protocol this model knows, which is every variant but
    /// [`Protocol::Other`].
    pub fn known() -> impl Iterator<Item = Self> {
        [
            Self::Ssl,
            Self::Ssl2,
            Self::Ssl3,
            Self::Tls,
            Self::Tls10,
            Self::Tls11,
            Self::Tls12,
            Self::Tls13,
            Self::Dtls,
            Self::Dtls10,
            Self::Dtls12,
            Self::Dtls13,
        ]
        .into_iter()
    }

    /// The version's number, such as `1.2`; `None` when the name gives none.
    #[must_use]
    pub fn version(&self) -> Option<&'static str> {
        match self {
            Self::Ssl2 => Some("2.0"),
            Self::Ssl3 => Some("3.0"),
            Self::Tls10 | Self::Dtls10 => Some("1.0"),
            Self::Tls11 => Some("1.1"),
            Self::Tls12 | Self::Dtls12 => Some("1.2"),
            Self::Tls13 | Self::Dtls13 => Some("1.3"),
            Self::Ssl | Self::Tls | Self::Dtls | Self::Other(_) => None,
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Ssl | Self::Ssl2 | Self::Ssl3 => "SSL",
            Self::Tls | Self::Tls10 | Self::Tls11 | Self::Tls12 | Self::Tls13 => "TLS",
            Self::Dtls | Self::Dtls10 | Self::Dtls12 | Self::Dtls13 => "DTLS",
            Self::Other(name) => name,
        };
        match self.version() {
            Some(version) => write!(f, "{name} {version}"),
            None => f.write_str(name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_protocol_is_named_with_its_version_when_it_has_one() {
        let names: Vec<String> = Protocol::known()
            .map(|protocol| protocol.to_string())
            .collect();
        assert_eq!(
            names,
            [
                "SSL", "SSL 2.0", "SSL 3.0", "TLS", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3",
                "DTLS", "DTLS 1.0", "DTLS 1.2", "DTLS 1.3",
            ]
        );
        assert_eq!(Protocol::Other("QUIC".to_owned()).to_string(), "QUIC");
    }
}
