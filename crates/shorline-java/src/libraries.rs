//! The table of libraries that implement cryptography, by their Maven
//! coordinates.

use std::collections::BTreeSet;

use serde::Deserialize;

use crate::rules::RuleError;

/// One library of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LibraryEntry {
    /// The library's name, such as `BouncyCastle`.
    name: String,
    /// The group its artifacts are published under.
    group: String,
    /// The artifacts that count; `None` for every artifact of the group.
    artifacts: Option<BTreeSet<String>>,
    /// What the library is for, such as `general-purpose provider`.
    about: String,
}

impl LibraryEntry {
    /// What the library is, as reports show it: `BouncyCastle: general-purpose provider`.
    pub(crate) fn description(&self) -> String {
        format!("{}: {}", self.name, self.about)
    }

    /// Whether the entry is the library at these coordinates. Where the
    /// entry is a whole group, the artifact still has to be a name: one
    /// that is empty, not worked out, or a pattern such as `*` is no
    /// library.
    fn covers(&self, group: &str, artifact: &str) -> bool {
        self.group == group
            && is_coordinate(artifact)
            && self
                .artifacts
                .as_ref()
                .is_none_or(|artifacts| artifacts.contains(artifact))
    }
}

/// The libraries Shorline knows to implement cryptography.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LibraryTable {
    entries: Vec<LibraryEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LibraryFile {
    library: Vec<RawEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    name: String,
    group: String,
    artifacts: Option<Vec<String>>,
    about: String,
}

impl LibraryTable {
    /// Reads the table from its TOML text.
    pub(crate) fn parse(text: &str) -> Result<Self, RuleError> {
        let file: LibraryFile = toml::from_str(text).map_err(|error| RuleError::Syntax {
            table: "library table",
            source: Box::new(error),
        })?;
        if file.library.is_empty() {
            return Err(RuleError::NoLibraries);
        }
        let mut entries: Vec<LibraryEntry> = Vec::with_capacity(file.library.len());
        for raw in file.library {
            let fault = |reason: String| RuleError::Library {
                name: raw.name.clone(),
                reason,
            };
            if raw.name.trim().is_empty() || raw.about.trim().is_empty() {
                return Err(fault("the name and `about` must not be empty".to_owned()));
            }
            if !is_coordinate(&raw.group) {
                return Err(fault(format!("group `{}` is not a coordinate", raw.group)));
            }
            let artifacts = match raw.artifacts {
                None => None,
                Some(list) => {
                    if list.is_empty() {
                        return Err(fault(
                            "`artifacts` is empty; leave it out to match the whole group"
                                .to_owned(),
                        ));
                    }
                    let mut artifacts = BTreeSet::new();
                    for artifact in list {
                        if !is_coordinate(&artifact) {
                            return Err(fault(format!(
                                "artifact `{artifact}` is not a coordinate"
                            )));
                        }
                        if !artifacts.insert(artifact.clone()) {
                            return Err(fault(format!("artifact `{artifact}` is listed twice")));
                        }
                    }
                    Some(artifacts)
                }
            };
            let entry = LibraryEntry {
                name: raw.name.clone(),
                group: raw.group,
                artifacts,
                about: raw.about,
            };
            if let Some(other) = entries.iter().find(|other| overlaps(other, &entry)) {
                return Err(fault(format!(
                    "covers an artifact of group `{}` that `{}` covers too",
                    entry.group, other.name
                )));
            }
            entries.push(entry);
        }
        Ok(Self { entries })
    }

    /// The library that `group:artifact` belongs to, if the table has it.
    pub(crate) fn find(&self, group: &str, artifact: &str) -> Option<&LibraryEntry> {
        self.entries
            .iter()
            .find(|entry| entry.covers(group, artifact))
    }

    /// Whether some library of the table is published under `group`.
    pub(crate) fn has_group(&self, group: &str) -> bool {
        self.entries.iter().any(|entry| entry.group == group)
    }
}

/// Whether two entries could both match one artifact.
fn overlaps(left: &LibraryEntry, right: &LibraryEntry) -> bool {
    if left.group != right.group {
        return false;
    }
    match (&left.artifacts, &right.artifacts) {
        (Some(left), Some(right)) => !left.is_disjoint(right),
        _ => true,
    }
}

/// Whether `text` can be one part of a Maven coordinate.
fn is_coordinate(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(text: &str) -> Result<LibraryTable, RuleError> {
        LibraryTable::parse(text)
    }

    fn reason(text: &str) -> String {
        match table(text).unwrap_err() {
            RuleError::Library { reason, .. } => reason,
            other => panic!("expected a library error, got {other}"),
        }
    }

    #[test]
    fn the_shipped_table_loads_and_finds_its_libraries() {
        let libraries = table(crate::LIBRARIES).unwrap();

        let bouncy = libraries
            .find("org.bouncycastle", "bcprov-jdk18on")
            .unwrap();
        assert_eq!(
            bouncy.description(),
            "BouncyCastle: general-purpose provider"
        );
        assert!(libraries.find("org.bouncycastle", "bc-fips").is_some());
        assert!(libraries.find("io.jsonwebtoken", "jjwt-api").is_some());
        assert!(libraries.find("io.jsonwebtoken", "jjwt-gson").is_none());
        assert!(
            libraries
                .find("com.webauthn4j", "webauthn4j-core")
                .is_some()
        );
        assert!(
            libraries
                .find("com.webauthn4j", "webauthn4j-util")
                .is_none()
        );
        assert!(
            libraries
                .find("org.apache.commons", "commons-lang3")
                .is_none()
        );
        assert!(
            libraries
                .find("org.bouncycastle.extra", "bcprov-jdk18on")
                .is_none()
        );
        assert!(
            libraries
                .find("ORG.BOUNCYCASTLE", "bcprov-jdk18on")
                .is_none()
        );
    }

    #[test]
    fn a_whole_group_and_a_listed_artifact_match_exactly() {
        let libraries = table(
            r#"
            [[library]]
            name = "A"
            group = "org.a"
            about = "a"

            [[library]]
            name = "B"
            group = "org.b"
            artifacts = ["b-core"]
            about = "b"
            "#,
        )
        .unwrap();

        assert!(libraries.find("org.a", "anything").is_some());
        // A whole group still needs an artifact name.
        for artifact in ["", "*", ".*", "a b", "${a}", "a\0"] {
            assert!(libraries.find("org.a", artifact).is_none(), "{artifact}");
        }
        assert!(libraries.find("org.b", "b-core").is_some());
        assert!(libraries.find("org.b", "b-core-extra").is_none());
        assert!(libraries.find("org.b", "b").is_none());
    }

    #[test]
    fn a_malformed_table_is_refused() {
        assert!(matches!(
            table("[[library]]\nname = 1"),
            Err(RuleError::Syntax { .. })
        ));
        assert!(matches!(
            table("[[library]]\nname = \"A\"\ngroup = \"org.a\"\nabout = \"a\"\nextra = 1"),
            Err(RuleError::Syntax { .. })
        ));
        assert!(matches!(table("library = []"), Err(RuleError::NoLibraries)));
    }

    #[test]
    fn an_entry_that_makes_no_sense_is_refused() {
        let entry = |group: &str, artifacts: &str| {
            format!("[[library]]\nname = \"A\"\ngroup = \"{group}\"\n{artifacts}\nabout = \"a\"\n")
        };
        assert!(reason(&entry("", "")).contains("not a coordinate"));
        assert!(reason(&entry("org.a:x", "")).contains("not a coordinate"));
        assert!(reason(&entry("org.a", "artifacts = []")).contains("is empty"));
        assert!(reason(&entry("org.a", "artifacts = [\"a b\"]")).contains("not a coordinate"));
        assert!(reason(&entry("org.a", "artifacts = [\"a\", \"a\"]")).contains("twice"));
        assert!(
            reason("[[library]]\nname = \" \"\ngroup = \"org.a\"\nabout = \"a\"\n")
                .contains("must not be empty")
        );
    }

    #[test]
    fn two_entries_that_cover_one_artifact_are_refused() {
        let two = |first: &str, second: &str| {
            format!(
                "[[library]]\nname = \"A\"\ngroup = \"org.a\"\n{first}\nabout = \"a\"\n\
                 [[library]]\nname = \"B\"\ngroup = \"org.a\"\n{second}\nabout = \"b\"\n"
            )
        };
        assert!(reason(&two("", "artifacts = [\"x\"]")).contains("`A` covers too"));
        assert!(reason(&two("artifacts = [\"x\"]", "")).contains("`A` covers too"));
        assert!(
            reason(&two("artifacts = [\"x\", \"y\"]", "artifacts = [\"y\"]"))
                .contains("`A` covers too")
        );
        assert!(table(&two("artifacts = [\"x\"]", "artifacts = [\"y\"]")).is_ok());
    }
}
