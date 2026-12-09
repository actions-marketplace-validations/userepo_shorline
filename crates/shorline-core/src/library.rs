//! Libraries: what a build file declares, by its coordinates.

use std::fmt::{self, Write as _};

/// The package system a library's coordinates belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Ecosystem {
    /// Maven coordinates, which Maven and Gradle builds both use.
    Maven,
}

impl Ecosystem {
    /// The package URL type for this ecosystem, such as `maven`.
    #[must_use]
    pub fn purl_type(self) -> &'static str {
        match self {
            Self::Maven => "maven",
        }
    }
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.purl_type())
    }
}

/// A library that a build file declares, and what it is for.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct Library {
    /// The package system the coordinates belong to.
    pub ecosystem: Ecosystem,
    /// The group, such as `org.bouncycastle`.
    pub group: String,
    /// The artifact, such as `bcprov-jdk18on`.
    pub artifact: String,
    /// The version, when the build files in the tree say which.
    pub version: Option<String>,
    /// The scopes or configurations it is declared in, such as `compile` or
    /// `testImplementation`, as far as they are known. One declaration
    /// mostly has one; a lockfile line names every configuration that
    /// resolves the library.
    pub scopes: Vec<String>,
    /// What the library is, such as `BouncyCastle: general-purpose provider`.
    pub description: Option<String>,
}

impl Library {
    /// A library with Maven coordinates, version and scopes not yet known.
    #[must_use]
    pub fn maven(group: impl Into<String>, artifact: impl Into<String>) -> Self {
        Self {
            ecosystem: Ecosystem::Maven,
            group: group.into(),
            artifact: artifact.into(),
            version: None,
            scopes: Vec::new(),
            description: None,
        }
    }

    /// The same library at a version.
    #[must_use]
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = Some(version.into());
        self
    }

    /// The same library, declared in one more scope or configuration.
    /// Scopes are kept as given: a caller that may name one twice leaves
    /// the repeat out itself.
    #[must_use]
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scopes.push(scope.into());
        self
    }

    /// The same library, saying what it is.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// The library's package URL, such as
    /// `pkg:maven/org.bouncycastle/bcprov-jdk18on@1.86`.
    ///
    /// The version is left out when it is not known. Every character
    /// outside letters, digits and `.-_~` is percent-encoded, so a version
    /// range such as `[1.78,2.0)` stays one valid URL.
    #[must_use]
    pub fn purl(&self) -> String {
        let mut purl = format!(
            "pkg:{}/{}/{}",
            self.ecosystem.purl_type(),
            percent_encode(&self.group),
            percent_encode(&self.artifact)
        );
        if let Some(version) = &self.version {
            purl.push('@');
            purl.push_str(&percent_encode(version));
        }
        purl
    }
}

impl fmt::Display for Library {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.group, self.artifact)?;
        if let Some(version) = &self.version {
            write!(f, ":{version}")?;
        }
        Ok(())
    }
}

/// `text` with every byte outside the URL's unreserved set percent-encoded.
fn percent_encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            // Writing to a String cannot fail.
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_purl_names_the_group_artifact_and_version() {
        let library = Library::maven("org.bouncycastle", "bcprov-jdk18on").with_version("1.86");
        assert_eq!(
            library.purl(),
            "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.86"
        );
        assert_eq!(library.to_string(), "org.bouncycastle:bcprov-jdk18on:1.86");
    }

    #[test]
    fn a_purl_without_a_version_ends_at_the_artifact() {
        let library = Library::maven("org.bouncycastle", "bcprov-jdk18on");
        assert_eq!(library.purl(), "pkg:maven/org.bouncycastle/bcprov-jdk18on");
        assert_eq!(library.to_string(), "org.bouncycastle:bcprov-jdk18on");
    }

    #[test]
    fn scopes_are_kept_in_the_order_given() {
        let library = Library::maven("org.bouncycastle", "bcprov-jdk18on");
        assert_eq!(library.scopes, Vec::<String>::new());
        let library = library
            .with_scope("runtimeClasspath")
            .with_scope("compileClasspath");
        assert_eq!(library.scopes, ["runtimeClasspath", "compileClasspath"]);
    }

    #[test]
    fn a_purl_encodes_what_a_url_cannot_hold() {
        let library = Library::maven("org.example", "lib/x").with_version("[1.78,2.0) é");
        assert_eq!(
            library.purl(),
            "pkg:maven/org.example/lib%2Fx@%5B1.78%2C2.0%29%20%C3%A9"
        );
    }
}
