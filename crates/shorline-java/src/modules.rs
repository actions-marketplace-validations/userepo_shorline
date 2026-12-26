//! The table of modules whose import brings in classes the rules match.

use std::collections::HashMap;

use serde::Deserialize;

use crate::rules::{RuleError, is_identifier};

/// The module every compact source file imports without saying so.
const BASE: &str = "java.base";

/// The packages each module brings in, as far as the rules need them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModuleTable {
    packages: HashMap<String, Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleFile {
    module: Vec<RawEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    names: Vec<String>,
    packages: Vec<String>,
}

impl ModuleTable {
    /// Reads the table from its TOML text.
    pub(crate) fn parse(text: &str) -> Result<Self, RuleError> {
        let file: ModuleFile = toml::from_str(text).map_err(|error| RuleError::Syntax {
            table: "module table",
            source: Box::new(error),
        })?;
        let mut packages: HashMap<String, Vec<String>> = HashMap::new();
        for entry in file.module {
            let fault = |name: &str, reason: String| RuleError::Module {
                name: name.to_owned(),
                reason,
            };
            let Some(first) = entry.names.first() else {
                return Err(fault("(no name)", "is an entry with no names".to_owned()));
            };
            if entry.packages.is_empty() {
                return Err(fault(first, "brings in no package".to_owned()));
            }
            if let Some(package) = entry.packages.iter().find(|package| !is_dotted(package)) {
                return Err(fault(first, format!("`{package}` is not a package name")));
            }
            for name in entry.names {
                let fault = |reason: String| fault(&name, reason);
                if !is_dotted(&name) {
                    return Err(fault("is not a module name".to_owned()));
                }
                if packages.contains_key(&name) {
                    return Err(fault("is listed twice".to_owned()));
                }
                packages.insert(name, entry.packages.clone());
            }
        }
        if !packages.contains_key(BASE) {
            return Err(RuleError::Module {
                name: BASE.to_owned(),
                reason: "is not in the table".to_owned(),
            });
        }
        Ok(Self { packages })
    }

    /// The packages `import module <name>;` brings in: none for a module
    /// the table lacks.
    pub(crate) fn packages(&self, name: &str) -> &[String] {
        self.packages.get(name).map_or(&[], Vec::as_slice)
    }

    /// The packages a compact source file has with no import.
    pub(crate) fn base(&self) -> &[String] {
        self.packages(BASE)
    }
}

/// Whether `text` is identifiers with dots between them, as the name of a
/// module or a package is.
fn is_dotted(text: &str) -> bool {
    text.split('.').all(is_identifier)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn fault(text: &str) -> String {
        ModuleTable::parse(text).unwrap_err().to_string()
    }

    #[test]
    fn the_shipped_table_has_each_jdk_package_that_is_read_and_no_other() {
        let modules = ModuleTable::parse(crate::MODULES).unwrap();
        let rules = crate::rules::parse(crate::RULES).unwrap();
        let named: BTreeSet<&str> = rules
            .iter()
            .flat_map(|rule| &rule.classes)
            .map(|class| class.package.as_str())
            .filter(|package| package.starts_with("java.") || package.starts_with("javax."))
            .chain([crate::analyzer::TABLE_PACKAGE])
            .collect();

        // Every such package is in `java.base` so far. A rule for a class
        // of another module needs that module's own entry and list here.
        for module in ["java.base", "java.se"] {
            let listed: BTreeSet<&str> = modules
                .packages(module)
                .iter()
                .map(String::as_str)
                .collect();
            assert_eq!(listed, named, "{module}");
        }
        assert_eq!(modules.base(), modules.packages("java.base"));
        assert_eq!(modules.packages("java.sql").first(), None);
    }

    #[test]
    fn a_table_with_a_fault_is_refused() {
        let table = |names: &str, packages: &str| {
            format!("[[module]]\nnames = {names}\npackages = {packages}\n")
        };
        let good = table("[\"java.base\"]", "[\"a.b\"]");
        assert!(ModuleTable::parse(&good).is_ok());

        for (text, message) in [
            (
                table("[\"java.base\"]", "[]"),
                "module `java.base`: brings in no package",
            ),
            (
                table("[\"java.base\"]", "[\"a..b\"]"),
                "module `java.base`: `a..b` is not a package name",
            ),
            (
                table("[\"java base\"]", "[\"a.b\"]"),
                "module `java base`: is not a module name",
            ),
            (
                format!("{good}{good}"),
                "module `java.base`: is listed twice",
            ),
            (
                table("[\"java.sql\"]", "[\"a.b\"]"),
                "module `java.base`: is not in the table",
            ),
            (
                format!("{good}{}", table("[]", "[\"a..b\"]")),
                "module `(no name)`: is an entry with no names",
            ),
            (format!("{good}more = 1\n"), "cannot read the module table"),
        ] {
            assert_eq!(fault(&text), message, "{text}");
        }
    }
}
