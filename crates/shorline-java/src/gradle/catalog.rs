//! Gradle version catalogs: the `[libraries]` of a `*.versions.toml`.

use std::collections::BTreeMap;

use serde::Deserialize;
use shorline_core::LineNumber;
use toml::{Spanned, Value};

use super::{Given, MAX_EXPANDED_LEN, version_of};
use crate::lines::LineStarts;

/// One library a catalog lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Listed {
    pub(super) group: String,
    pub(super) artifact: String,
    pub(super) version: Given,
    /// The name in `[versions]` that a `version.ref` gives.
    pub(super) version_ref: Option<String>,
    /// The coordinates as written.
    pub(super) symbol: String,
    /// The line of the library's alias.
    pub(super) line: Option<LineNumber>,
}

#[derive(Deserialize)]
struct CatalogFile {
    #[serde(default)]
    versions: BTreeMap<String, Value>,
    #[serde(default)]
    libraries: BTreeMap<Spanned<String>, Value>,
}

/// The versions of a catalog by [`normalized`] alias; `None` where two
/// aliases are the same once normalized and their versions differ.
type Versions<'a> = BTreeMap<String, Option<&'a Value>>;

/// An alias as Gradle compares it: `-`, `_` and `.` are one.
pub(super) fn normalized(alias: &str) -> String {
    alias.replace(['-', '_'], ".")
}

/// The libraries of a catalog whose group and artifact are `wanted`, in
/// file order.
///
/// # Errors
///
/// Returns what the TOML parser said, on one line with the line number,
/// when `text` is not TOML or not shaped as a catalog. The parser's own
/// message would quote the line, which may be the whole file.
pub(super) fn read(text: &str, wanted: impl Fn(&str, &str) -> bool) -> Result<Vec<Listed>, String> {
    let lines = LineStarts::new(text);
    let file: CatalogFile = toml::from_str(text).map_err(|error| {
        let message = error.message().lines().next().unwrap_or_default().trim();
        match error.span().and_then(|span| lines.line_of(span.start)) {
            Some(line) => format!("{message} (line {line})"),
            None => message.to_owned(),
        }
    })?;
    let mut versions = Versions::new();
    for (alias, version) in &file.versions {
        versions
            .entry(normalized(alias))
            .and_modify(|held| *held = held.filter(|held| *held == version))
            .or_insert(Some(version));
    }
    let mut listed: Vec<(usize, Listed)> = file
        .libraries
        .iter()
        .filter_map(|(alias, entry)| {
            let library = listed(entry, &versions, lines.line_of(alias.span().start))?;
            wanted(&library.group, &library.artifact).then(|| (alias.span().start, library))
        })
        .collect();
    listed.sort_by_key(|(at, _)| *at);
    Ok(listed.into_iter().map(|(_, library)| library).collect())
}

/// One `[libraries]` entry, in any of its forms: `"group:artifact:version"`,
/// or a table with `module` or `group` and `name`, and `version` or
/// `version.ref`.
fn listed(entry: &Value, versions: &Versions<'_>, line: Option<LineNumber>) -> Option<Listed> {
    match entry {
        Value::String(notation) => {
            let mut parts = notation.split(':');
            let (Some(group), Some(artifact), version, None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return None;
            };
            Some(Listed {
                group: group.to_owned(),
                artifact: artifact.to_owned(),
                version: version.map_or(Given::Absent, given),
                version_ref: None,
                symbol: notation.clone(),
                line,
            })
        }
        Value::Table(table) => {
            let (group, artifact) = match table.get("module") {
                Some(Value::String(module)) => module.split_once(':')?,
                Some(_) => return None,
                None => (table.get("group")?.as_str()?, table.get("name")?.as_str()?),
            };
            let mut symbol = format!("{group}:{artifact}");
            let mut version_ref = None;
            let version = match table.get("version") {
                None => Given::Absent,
                Some(Value::String(version)) => {
                    symbol.push(':');
                    symbol.push_str(version);
                    given(version)
                }
                Some(Value::Table(rich)) => match rich.get("ref") {
                    Some(Value::String(name)) if rich.len() == 1 => {
                        version_ref = Some(name.clone());
                        match versions.get(&normalized(name)) {
                            Some(Some(Value::String(version)))
                                if version.len() <= MAX_EXPANDED_LEN =>
                            {
                                given(version)
                            }
                            _ => Given::Unknown,
                        }
                    }
                    // `strictly`, `require`, `prefer` and `reject`: a rich
                    // version, which Shorline does not work out.
                    _ => Given::Unknown,
                },
                Some(_) => Given::Unknown,
            };
            Some(Listed {
                group: group.to_owned(),
                artifact: artifact.to_owned(),
                version,
                version_ref,
                symbol,
                line,
            })
        }
        _ => None,
    }
}

fn given(version: &str) -> Given {
    if version.is_empty() {
        Given::Absent
    } else {
        version_of(version).map_or(Given::Unknown, Given::Value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separators_in_a_version_reference_are_one() {
        let version = |versions: &str, name: &str| {
            let text = format!(
                "[versions]\n{versions}\n[libraries]\n\
                 a = {{ module = \"org.a:a\", version.ref = \"{name}\" }}\n"
            );
            let listed = read(&text, |_, _| true).unwrap();
            listed.into_iter().next().unwrap().version
        };
        let one = Given::Value("1".to_owned());
        for name in ["a-b", "a_b", "a.b"] {
            assert_eq!(version("a-b = \"1\"", name), one, "{name}");
            assert_eq!(version("a_b = \"1\"", name), one, "{name}");
            assert_eq!(version("a-b = \"1\"\na_b = \"1\"", name), one, "{name}");
            let two = version("a-b = \"1\"\na_b = \"2\"", name);
            assert_eq!(two, Given::Unknown, "{name}");
            let three = version("a-b = \"1\"\n\"a.b\" = \"2\"\na_b = \"1\"", name);
            assert_eq!(three, Given::Unknown, "{name}");
        }
        assert_eq!(version("a-b = \"1\"", "ab"), Given::Unknown);
    }

    fn read_all(text: &str) -> Vec<Listed> {
        read(text, |_, _| true).unwrap()
    }

    /// Each library as `line coordinates version`.
    fn rendered(text: &str) -> Vec<String> {
        read_all(text)
            .iter()
            .map(|listed| {
                let version = match &listed.version {
                    Given::Value(version) => version.as_str(),
                    Given::Unknown => "?",
                    Given::Absent => "-",
                };
                format!(
                    "{} {}:{} {version} ({})",
                    listed.line.map_or(0, LineNumber::get),
                    listed.group,
                    listed.artifact,
                    listed.symbol
                )
            })
            .collect()
    }

    #[test]
    fn every_entry_form_is_read_in_file_order() {
        let text = r#"
[versions]
conscrypt = "2.5.2"
rich = { strictly = "[1.0, 2.0[", prefer = "1.5" }

[libraries]
zeta-nimbus = "com.nimbusds:nimbus-jose-jwt:10.9.1"
alpha-conscrypt = { module = "org.conscrypt:conscrypt-openjdk-uber", version.ref = "conscrypt" }
bc-bcprov = { module = "org.bouncycastle:bcprov-jdk15to18" }
bc-bcpkix = { group = "org.bouncycastle", name = "bcpkix-jdk18on", version = "1.78" }
bc-bcutil = { module = "org.bouncycastle:bcutil-jdk18on", version.ref = "rich" }
bc-bctls = { module = "org.bouncycastle:bctls-jdk18on", version = { strictly = "1.78" } }
bc-bcpg = { module = "org.bouncycastle:bcpg-jdk18on", version.ref = "missing" }
bc-bcjmail = { module = "org.bouncycastle:bcjmail-jdk18on", version = { ref = "conscrypt", reject = "2.5.2" } }
plain = "org.bouncycastle:bcmail-jdk18on"

[bundles]
bc = ["bc-bcprov", "bc-bcpkix"]
"#;
        assert_eq!(
            rendered(text),
            [
                "7 com.nimbusds:nimbus-jose-jwt 10.9.1 (com.nimbusds:nimbus-jose-jwt:10.9.1)",
                "8 org.conscrypt:conscrypt-openjdk-uber 2.5.2 (org.conscrypt:conscrypt-openjdk-uber)",
                "9 org.bouncycastle:bcprov-jdk15to18 - (org.bouncycastle:bcprov-jdk15to18)",
                "10 org.bouncycastle:bcpkix-jdk18on 1.78 (org.bouncycastle:bcpkix-jdk18on:1.78)",
                "11 org.bouncycastle:bcutil-jdk18on ? (org.bouncycastle:bcutil-jdk18on)",
                "12 org.bouncycastle:bctls-jdk18on ? (org.bouncycastle:bctls-jdk18on)",
                "13 org.bouncycastle:bcpg-jdk18on ? (org.bouncycastle:bcpg-jdk18on)",
                "14 org.bouncycastle:bcjmail-jdk18on ? (org.bouncycastle:bcjmail-jdk18on)",
                "15 org.bouncycastle:bcmail-jdk18on - (org.bouncycastle:bcmail-jdk18on)",
            ]
        );
    }

    #[test]
    fn a_strict_version_is_read_without_its_marks() {
        let text = r#"
[versions]
strict = "1.78!!"
spaced = "1.78 or so"

[libraries]
a = { module = "org.a:a", version.ref = "strict" }
b = { module = "org.a:b", version.ref = "spaced" }
c = "org.a:c:[1.7, 1.8[!!1.78"
d = { module = "org.a:d", version = "[1.7, 1.8[" }
e = { module = "org.a:e", version = "" }
"#;
        assert_eq!(
            rendered(text),
            [
                "7 org.a:a 1.78 (org.a:a)",
                "8 org.a:b ? (org.a:b)",
                "9 org.a:c 1.78 (org.a:c:[1.7, 1.8[!!1.78)",
                "10 org.a:d [1.7,1.8[ (org.a:d:[1.7, 1.8[)",
                "11 org.a:e - (org.a:e:)",
            ]
        );
    }

    #[test]
    fn entries_that_name_no_library_are_left_out() {
        let text = r#"
[libraries]
a = "no-colon"
b = "a:b:c:d"
c = { module = "no-colon" }
d = { group = "org.a" }
e = 3
f = { module = 3 }
"#;
        assert_eq!(rendered(text), Vec::<String>::new());
        let wanted = read(
            "[libraries]\na = \"org.a:a:1\"\nb = \"org.b:b:1\"\n",
            |group, _| group == "org.b",
        )
        .unwrap();
        assert_eq!(wanted.len(), 1);
        assert_eq!(wanted.first().unwrap().artifact, "b");
    }

    #[test]
    fn a_file_that_is_not_a_catalog_is_refused() {
        assert!(read("[libraries", |_, _| true).is_err());
        assert!(read("libraries = 3", |_, _| true).is_err());
        assert!(read("versions = []", |_, _| true).is_err());
        // The reason is one line, and quotes nothing of the file.
        let nested = format!("[libraries]\na = {}", "[".repeat(10_000));
        let reason = read(&nested, |_, _| true).unwrap_err();
        assert!(reason.ends_with("(line 2)"), "{reason}");
        assert!(!reason.contains('\n') && !reason.contains("[["), "{reason}");
        assert_eq!(read("", |_, _| true).unwrap(), Vec::new());
    }
}
