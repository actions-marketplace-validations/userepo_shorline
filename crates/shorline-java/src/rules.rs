//! Rules: which calls select an algorithm, and how to read the name they pass.

use std::collections::BTreeSet;
use std::error::Error;

use serde::Deserialize;
use shorline_core::{Function, Primitive, RuleId};

/// Why the rule or name tables could not be loaded.
///
/// The tables ship inside the crate, so any of these is a defect in
/// Shorline, not in the code being scanned.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RuleError {
    /// A table is not valid TOML, or holds a field no entry has.
    #[error("cannot read the {table}")]
    Syntax {
        /// The table at fault.
        table: &'static str,
        /// What the TOML reader said.
        #[source]
        source: Box<dyn Error + Send + Sync + 'static>,
    },
    /// The rule table holds no rules, so a scan could find nothing.
    #[error("the rule table holds no rules")]
    NoRules,
    /// A rule holds a value that makes no sense.
    #[error("rule `{rule}`: {reason}")]
    Rule {
        /// The rule at fault, by its identifier.
        rule: String,
        /// What is wrong with it.
        reason: String,
    },
    /// An entry of the name table holds a value that makes no sense.
    #[error("algorithm name `{name}`: {reason}")]
    Name {
        /// The entry at fault, by its first name.
        name: String,
        /// What is wrong with it.
        reason: String,
    },
    /// The parser rejected the Java grammar.
    #[error("cannot set up the Java parser")]
    Parser(#[source] Box<dyn Error + Send + Sync + 'static>),
}

/// How a rule's algorithm argument is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum NameSyntax {
    /// One name, such as `RSA` or `HmacSHA256`.
    Plain,
    /// `algorithm/mode/padding`, such as `AES/GCM/NoPadding`.
    Transformation,
    /// `<digest>with<algorithm>`, such as `SHA256withRSA`.
    Signature,
}

/// A static method that selects an algorithm by a name passed to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallRule {
    pub(crate) id: RuleId,
    /// The fully qualified class, such as `javax.crypto.Cipher`.
    pub(crate) class: String,
    /// The class's package, such as `javax.crypto`.
    pub(crate) package: String,
    /// The class's own name, such as `Cipher`.
    pub(crate) simple_name: String,
    pub(crate) method: String,
    /// Which argument names the algorithm, counted from 0.
    pub(crate) algorithm_argument: usize,
    pub(crate) names: NameSyntax,
    /// What the call does whatever the algorithm.
    pub(crate) primitive: Option<Primitive>,
    pub(crate) functions: BTreeSet<Function>,
}

impl CallRule {
    /// The API the rule matches, as reports name it: `Cipher.getInstance`.
    pub(crate) fn api(&self) -> String {
        format!("{}.{}", self.simple_name, self.method)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    #[serde(default)]
    call: Vec<RawCall>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCall {
    id: String,
    class: String,
    method: String,
    algorithm_argument: usize,
    names: NameSyntax,
    primitive: Option<String>,
    #[serde(default)]
    functions: Vec<String>,
}

/// Reads and checks a rule table.
pub(crate) fn parse(text: &str) -> Result<Vec<CallRule>, RuleError> {
    let file: RuleFile = toml::from_str(text).map_err(|error| RuleError::Syntax {
        table: "rule table",
        source: Box::new(error),
    })?;

    let mut rules: Vec<CallRule> = Vec::with_capacity(file.call.len());
    for raw in file.call {
        let rule = check(raw)?;
        let fault = |reason: String| RuleError::Rule {
            rule: rule.id.to_string(),
            reason,
        };
        if rules.iter().any(|earlier| earlier.id == rule.id) {
            return Err(fault("another rule has the same id".to_owned()));
        }
        if let Some(earlier) = rules
            .iter()
            .find(|earlier| earlier.class == rule.class && earlier.method == rule.method)
        {
            return Err(fault(format!(
                "rule `{}` already matches {}.{}",
                earlier.id, rule.class, rule.method
            )));
        }
        rules.push(rule);
    }
    if rules.is_empty() {
        return Err(RuleError::NoRules);
    }
    Ok(rules)
}

fn check(raw: RawCall) -> Result<CallRule, RuleError> {
    let fault = |reason: String| RuleError::Rule {
        rule: raw.id.clone(),
        reason,
    };

    let id_is_plain = !raw.id.is_empty()
        && raw
            .id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '/' | '-'));
    if !id_is_plain {
        return Err(fault(
            "the id must be lowercase letters, digits, `/` and `-`".to_owned(),
        ));
    }
    let Some((package, simple_name)) = raw.class.rsplit_once('.') else {
        return Err(fault(format!(
            "class `{}` is not fully qualified",
            raw.class
        )));
    };
    if !raw.class.split('.').all(is_identifier) {
        return Err(fault(format!("`{}` is not a class name", raw.class)));
    }
    if !is_identifier(&raw.method) {
        return Err(fault(format!("`{}` is not a method name", raw.method)));
    }
    let primitive = raw
        .primitive
        .as_deref()
        .map(str::parse::<Primitive>)
        .transpose()
        .map_err(|error| fault(error.to_string()))?;
    let functions = raw
        .functions
        .iter()
        .map(|name| name.parse::<Function>())
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(|error| fault(error.to_string()))?;

    Ok(CallRule {
        id: RuleId::new(raw.id.as_str()),
        package: package.to_owned(),
        simple_name: simple_name.to_owned(),
        class: raw.class,
        method: raw.method,
        algorithm_argument: raw.algorithm_argument,
        names: raw.names,
        primitive,
        functions,
    })
}

/// Whether `text` is a Java identifier, within ASCII.
///
/// Rule tables name classes and methods of real libraries, which stay
/// within ASCII, so anything else is a mistake in the table.
fn is_identifier(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || matches!(first, '_' | '$'))
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CIPHER: &str = r#"
        [[call]]
        id = "java/jca/cipher"
        class = "javax.crypto.Cipher"
        method = "getInstance"
        algorithm_argument = 0
        names = "transformation"
        functions = ["encrypt", "decrypt"]
    "#;

    fn reason(text: &str) -> String {
        match parse(text).unwrap_err() {
            RuleError::Rule { reason, .. } => reason,
            other => format!("not a rule error: {other}"),
        }
    }

    #[test]
    fn a_rule_reads_into_its_class_parts_and_roles() {
        let rules = parse(CIPHER).unwrap();
        let [rule] = rules.as_slice() else {
            panic!("expected one rule, got {rules:?}");
        };
        assert_eq!(rule.id.as_str(), "java/jca/cipher");
        assert_eq!(rule.package, "javax.crypto");
        assert_eq!(rule.simple_name, "Cipher");
        assert_eq!(rule.api(), "Cipher.getInstance");
        assert_eq!(rule.names, NameSyntax::Transformation);
        assert_eq!(rule.primitive, None);
        assert_eq!(
            rule.functions,
            BTreeSet::from([Function::Encrypt, Function::Decrypt])
        );
    }

    #[test]
    fn a_field_no_rule_has_is_refused() {
        let text = CIPHER.replace("method =", "provider = \"BC\"\nmethod =");
        let error = parse(&text).unwrap_err();
        assert!(matches!(error, RuleError::Syntax { .. }), "{error}");
    }

    #[test]
    fn a_missing_field_is_refused() {
        let text = CIPHER.replace("algorithm_argument = 0", "");
        let error = parse(&text).unwrap_err();
        assert!(matches!(error, RuleError::Syntax { .. }), "{error}");
    }

    #[test]
    fn an_unknown_name_syntax_is_refused() {
        let text = CIPHER.replace("\"transformation\"", "\"regex\"");
        let error = parse(&text).unwrap_err();
        assert!(matches!(error, RuleError::Syntax { .. }), "{error}");
    }

    #[test]
    fn a_class_without_a_package_is_refused() {
        let text = CIPHER.replace("javax.crypto.Cipher", "Cipher");
        assert_eq!(reason(&text), "class `Cipher` is not fully qualified");
    }

    #[test]
    fn names_that_are_not_identifiers_are_refused() {
        let class = CIPHER.replace("javax.crypto.Cipher", "javax..Cipher");
        assert_eq!(reason(&class), "`javax..Cipher` is not a class name");

        let method = CIPHER.replace("getInstance", "get\\\"Instance");
        assert_eq!(reason(&method), "`get\"Instance` is not a method name");
    }

    #[test]
    fn an_unknown_primitive_or_function_is_refused() {
        let primitive = CIPHER.replace("names =", "primitive = \"cipher\"\nnames =");
        assert_eq!(reason(&primitive), "unknown primitive `cipher`");

        let function = CIPHER.replace("\"decrypt\"", "\"unwrap\"");
        assert_eq!(reason(&function), "unknown function `unwrap`");
    }

    #[test]
    fn two_rules_cannot_share_an_id_or_a_method() {
        let same_id = format!(
            "{CIPHER}{}",
            CIPHER.replace("javax.crypto.Cipher", "javax.crypto.Mac")
        );
        assert_eq!(reason(&same_id), "another rule has the same id");

        let same_method = format!("{CIPHER}{}", CIPHER.replace("jca/cipher", "jca/other"));
        assert_eq!(
            reason(&same_method),
            "rule `java/jca/cipher` already matches javax.crypto.Cipher.getInstance"
        );
    }

    #[test]
    fn a_table_with_no_rules_is_refused() {
        for text in [
            "",
            "# Nothing yet.
",
        ] {
            let error = parse(text).unwrap_err();
            assert!(matches!(error, RuleError::NoRules), "{error}");
        }
    }

    #[test]
    fn an_id_with_other_characters_is_refused() {
        let text = CIPHER.replace("java/jca/cipher", "Java JCA");
        assert_eq!(
            reason(&text),
            "the id must be lowercase letters, digits, `/` and `-`"
        );
    }
}
