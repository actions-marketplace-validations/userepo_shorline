//! Rules: which calls and constructors select an algorithm, and how to read
//! what they are passed.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use serde::Deserialize;
use shorline_core::{Algorithm, FindingKind, Function, Mode, Padding, Primitive, RuleId};

use crate::names::{table_mode, table_padding};

/// The static method a class can offer in place of its constructor, such
/// as BouncyCastle's `AESEngine.newInstance()`. A constructor rule matches
/// it too, with the same arguments.
pub(crate) const FACTORY_METHOD: &str = "newInstance";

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
    /// The library table holds no libraries.
    #[error("the library table holds no libraries")]
    NoLibraries,
    /// An entry of the library table holds a value that makes no sense.
    #[error("library `{name}`: {reason}")]
    Library {
        /// The entry at fault, by its name.
        name: String,
        /// What is wrong with it.
        reason: String,
    },
    /// An entry of the module table holds a value that makes no sense.
    #[error("module `{name}`: {reason}")]
    Module {
        /// The module at fault.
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
    /// The name of the algorithm a key is for, such as `AES`. Code may
    /// give a transformation there, such as `AES/GCM/NoPadding`, whose
    /// first part then names the key's algorithm.
    Key,
}

/// What code a rule matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// A static method of the class: `Cipher.getInstance(…)`.
    Call {
        /// The method's name.
        method: String,
    },
    /// A constructor of the class: `new ECGenParameterSpec(…)`.
    New,
}

/// Which of the code's arguments a rule reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Position {
    /// The argument at this index, counted from 0.
    At(usize),
    /// The last argument, however many the code passes.
    Last,
}

/// A class a rule matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClassName {
    /// The fully qualified class, such as `javax.crypto.Cipher`.
    pub(crate) full: String,
    /// The class's package, such as `javax.crypto`.
    pub(crate) package: String,
    /// The class's own name, such as `Cipher`.
    pub(crate) simple: String,
}

/// Where a rule finds its algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AlgorithmSource {
    /// An argument names it.
    Argument {
        /// Which argument.
        index: Position,
        /// How the name is written.
        names: NameSyntax,
    },
    /// The class says it: `ECGenParameterSpec` is always EC. The text is
    /// a name from the name table.
    Fixed(String),
    /// A name the class fixes and the name table lacks.
    ///
    /// `RIPEMD160Digest` is always RIPEMD-160. Reports show the text as it
    /// is here and give it no verdict, as they do a name an argument gives
    /// that the table lacks.
    Unrated(String),
    /// The engine it is given: `GCMBlockCipher` runs whichever block
    /// cipher it wraps.
    Engine,
    /// None: the argument at this index, counted from 0, names a protocol.
    Protocol(usize),
}

/// A static method or a constructor that selects an algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rule {
    pub(crate) id: RuleId,
    /// What a match is reported as: a call, a key built from bytes, or a
    /// call that selects a protocol.
    pub(crate) kind: FindingKind,
    pub(crate) target: Target,
    /// The classes the rule matches: one class under its different names,
    /// such as before and after it moved packages.
    pub(crate) classes: Vec<ClassName>,
    pub(crate) algorithm: AlgorithmSource,
    /// Which argument names the curve, counted from 0.
    pub(crate) curve_argument: Option<usize>,
    /// Which argument gives the key size or digest length, counted from 0.
    pub(crate) key_size_argument: Option<usize>,
    /// The digest length that argument cuts down, 512 for SHA-512/t.
    pub(crate) truncated_from: Option<u32>,
    /// Which argument holds the bytes a key is built from, counted from 0.
    pub(crate) key_bytes_argument: Option<usize>,
    /// Which argument says how many of those bytes the key takes, counted
    /// from 0, in the form of the constructor that has one.
    pub(crate) key_length_argument: Option<usize>,
    /// The arguments that hold the engine, cipher or signer the object
    /// runs. A match built there folds into this rule's finding, and gives
    /// it its algorithm when the class fixes none.
    pub(crate) engine_arguments: Vec<usize>,
    /// The argument that holds the digest the object hashes with. A match
    /// built there folds into this rule's finding as its digest. A digest
    /// passed there that cannot be read, such as a `Digest` parameter,
    /// leaves the finding with no digest, even one the rule's own name
    /// gives: `SM2withSM3` loses SM3.
    pub(crate) digest_argument: Option<usize>,
    /// The name of a type that argument may have in place of a digest. A
    /// value known to be one leaves the digest the rule's name gives.
    pub(crate) digest_unless: Option<String>,
    /// The digest the object hashes with when the code passes no argument
    /// at all: a name from the name table. With any argument it does not
    /// count, whether the digest can be read or not.
    pub(crate) default_digest: Option<String>,
    /// Other arguments whose match folds into this rule's finding and
    /// changes nothing in it, such as the hash inside OAEP padding.
    pub(crate) part_arguments: Vec<usize>,
    /// The algorithm the object runs when it is given no engine: a name
    /// from the name table.
    pub(crate) default_engine: Option<String>,
    /// The scheme the object runs over each family its engine may have:
    /// the engine's family, then a name from the name table. Integrated
    /// encryption over ECDH or XDH is ECIES. Empty when the engine's own
    /// algorithm is the object's. Over an engine of a family not listed,
    /// the code gives no finding and the engine is reported as it is alone.
    pub(crate) engine_families: Vec<(Algorithm, String)>,
    /// The mode the class fixes, whatever its engine.
    pub(crate) mode: Option<Mode>,
    /// The padding the class fixes, whatever its engine.
    pub(crate) padding: Option<Padding>,
    /// The method on the object made that sets its key size or parameters,
    /// such as `initialize` on a `KeyPairGenerator`.
    pub(crate) initializer: Option<String>,
    /// What the code does whatever the algorithm.
    pub(crate) primitive: Option<Primitive>,
    pub(crate) functions: BTreeSet<Function>,
}

impl Rule {
    /// What the rule matches in `class`, as reports name it:
    /// `Cipher.getInstance`, `new ECGenParameterSpec`.
    pub(crate) fn symbol(&self, class: &ClassName) -> String {
        match &self.target {
            Target::Call { method } => format!("{}.{method}", class.simple),
            Target::New => format!("new {}", class.simple),
        }
    }

    /// Whether any argument of the code matched holds a match that folds
    /// into this rule's finding.
    pub(crate) fn has_roles(&self) -> bool {
        !self.engine_arguments.is_empty()
            || self.digest_argument.is_some()
            || !self.part_arguments.is_empty()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    #[serde(default)]
    call: Vec<RawRule>,
    #[serde(default)]
    new: Vec<RawRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    kind: Option<String>,
    classes: Vec<String>,
    method: Option<String>,
    algorithm: Option<String>,
    unrated: Option<String>,
    algorithm_argument: Option<RawPosition>,
    names: Option<NameSyntax>,
    protocol_argument: Option<usize>,
    curve_argument: Option<usize>,
    key_size_argument: Option<usize>,
    truncated_from: Option<u32>,
    key_bytes_argument: Option<usize>,
    key_length_argument: Option<usize>,
    engine_argument: Option<Arguments>,
    digest_argument: Option<usize>,
    digest_unless: Option<String>,
    default_digest: Option<String>,
    part_argument: Option<Arguments>,
    default_engine: Option<String>,
    engine_family: Option<BTreeMap<String, String>>,
    mode: Option<String>,
    padding: Option<String>,
    initializer: Option<String>,
    primitive: Option<String>,
    #[serde(default)]
    functions: Vec<String>,
}

impl RawRule {
    /// Whether the rule says nothing but what it matches and which
    /// argument names the protocol.
    fn is_protocol_alone(&self) -> bool {
        self.kind.is_none()
            && self.algorithm.is_none()
            && self.unrated.is_none()
            && self.algorithm_argument.is_none()
            && self.names.is_none()
            && self.curve_argument.is_none()
            && self.key_size_argument.is_none()
            && self.truncated_from.is_none()
            && self.key_bytes_argument.is_none()
            && self.key_length_argument.is_none()
            && self.engine_argument.is_none()
            && self.digest_argument.is_none()
            && self.digest_unless.is_none()
            && self.default_digest.is_none()
            && self.part_argument.is_none()
            && self.default_engine.is_none()
            && self.engine_family.is_none()
            && self.mode.is_none()
            && self.padding.is_none()
            && self.initializer.is_none()
            && self.primitive.is_none()
            && self.functions.is_empty()
    }
}

/// An argument by index, or the word `last`.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(untagged)]
enum RawPosition {
    At(usize),
    Named(PositionName),
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum PositionName {
    Last,
}

impl From<RawPosition> for Position {
    fn from(raw: RawPosition) -> Self {
        match raw {
            RawPosition::At(index) => Self::At(index),
            RawPosition::Named(PositionName::Last) => Self::Last,
        }
    }
}

/// One argument, or several, by index.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Arguments {
    One(usize),
    Several(Vec<usize>),
}

impl Arguments {
    fn into_vec(self) -> Vec<usize> {
        match self {
            Self::One(index) => vec![index],
            Self::Several(indexes) => indexes,
        }
    }
}

/// Reads and checks a rule table: the `[[call]]` rules, then the `[[new]]` ones.
pub(crate) fn parse(text: &str) -> Result<Vec<Rule>, RuleError> {
    let file: RuleFile = toml::from_str(text).map_err(|error| RuleError::Syntax {
        table: "rule table",
        source: Box::new(error),
    })?;

    let raws = file
        .call
        .into_iter()
        .map(|raw| (true, raw))
        .chain(file.new.into_iter().map(|raw| (false, raw)));
    let mut rules: Vec<Rule> = Vec::new();
    for (is_call, raw) in raws {
        let rule = check(raw, is_call)?;
        let fault = |reason: String| RuleError::Rule {
            rule: rule.id.to_string(),
            reason,
        };
        if rules.iter().any(|earlier| earlier.id == rule.id) {
            return Err(fault("another rule has the same id".to_owned()));
        }
        for class in &rule.classes {
            if let Some(earlier) = rules.iter().find(|earlier| {
                same_code(&earlier.target, &rule.target)
                    && earlier.classes.iter().any(|other| other.full == class.full)
            }) {
                let matched = match &rule.target {
                    Target::Call { method } => format!("{}.{method}", class.full),
                    Target::New => format!("new {}", class.full),
                };
                return Err(fault(format!(
                    "rule `{}` already matches {matched}",
                    earlier.id
                )));
            }
        }
        rules.push(rule);
    }
    if rules.is_empty() {
        return Err(RuleError::NoRules);
    }
    Ok(rules)
}

/// Whether two targets on one class match the same code. A constructor
/// rule matches the class's factory method too.
fn same_code(left: &Target, right: &Target) -> bool {
    let factory =
        |target: &Target| matches!(target, Target::Call { method } if method == FACTORY_METHOD);
    left == right
        || (*left == Target::New && factory(right))
        || (factory(left) && *right == Target::New)
}

fn check(raw: RawRule, is_call: bool) -> Result<Rule, RuleError> {
    let fault = |reason: &str| RuleError::Rule {
        rule: raw.id.clone(),
        reason: reason.to_owned(),
    };

    if !is_plain_id(&raw.id) {
        return Err(fault(
            "the id must be lowercase letters, digits, `/` and `-`",
        ));
    }

    if raw.protocol_argument.is_some() && !raw.is_protocol_alone() {
        return Err(fault(
            "a rule with `protocol_argument` takes only `id`, `classes` and `method` besides",
        ));
    }

    check_digest(&raw).map_err(|reason| fault(&reason))?;
    let classes = read_classes(&raw.classes).map_err(|reason| fault(&reason))?;
    let target = read_target(is_call, raw.method).map_err(|reason| fault(&reason))?;

    let engine_arguments =
        argument_list("engine_argument", raw.engine_argument).map_err(|reason| fault(&reason))?;
    let part_arguments =
        argument_list("part_argument", raw.part_argument).map_err(|reason| fault(&reason))?;
    let algorithm_argument = raw.algorithm_argument.map(Position::from);
    let algorithm = match raw.protocol_argument {
        Some(index) => AlgorithmSource::Protocol(index),
        None => algorithm_source(
            raw.algorithm,
            raw.unrated,
            algorithm_argument,
            raw.names,
            !engine_arguments.is_empty(),
        )
        .map_err(fault)?,
    };
    let folds =
        !engine_arguments.is_empty() || !part_arguments.is_empty() || raw.digest_argument.is_some();
    let kind = if raw.protocol_argument.is_some() {
        FindingKind::Protocol
    } else {
        read_kind(
            raw.kind.as_deref(),
            raw.key_bytes_argument,
            raw.key_length_argument,
            folds || raw.initializer.is_some(),
        )
        .map_err(fault)?
    };

    // Where the last argument is depends on the code, so it is not checked
    // against the others.
    let algorithm_index = match algorithm_argument {
        Some(Position::At(index)) => Some(index),
        Some(Position::Last) | None => None,
    };
    let single = [
        ("algorithm_argument", algorithm_index),
        ("curve_argument", raw.curve_argument),
        ("key_size_argument", raw.key_size_argument),
        ("key_bytes_argument", raw.key_bytes_argument),
        ("key_length_argument", raw.key_length_argument),
        ("digest_argument", raw.digest_argument),
    ];
    one_role_per_argument(&single, &engine_arguments, &part_arguments)
        .map_err(|reason| fault(&reason))?;
    if raw.default_engine.is_some() && algorithm != AlgorithmSource::Engine {
        return Err(fault(
            "`default_engine` goes with an algorithm taken from `engine_argument`",
        ));
    }
    let engine_families =
        read_engine_families(raw.engine_family, &algorithm).map_err(|reason| fault(&reason))?;
    let (mode, padding) =
        read_fixed(raw.mode.as_deref(), raw.padding.as_deref()).map_err(|reason| fault(&reason))?;
    if let Some(initializer) = &raw.initializer
        && !is_identifier(initializer)
    {
        return Err(fault(&format!("`{initializer}` is not a method name")));
    }

    let (primitive, functions) =
        read_uses(raw.primitive.as_deref(), &raw.functions).map_err(|reason| fault(&reason))?;

    Ok(Rule {
        id: RuleId::new(raw.id.as_str()),
        kind,
        target,
        classes,
        algorithm,
        curve_argument: raw.curve_argument,
        key_size_argument: raw.key_size_argument,
        truncated_from: raw.truncated_from,
        key_bytes_argument: raw.key_bytes_argument,
        key_length_argument: raw.key_length_argument,
        engine_arguments,
        digest_argument: raw.digest_argument,
        digest_unless: raw.digest_unless,
        default_digest: raw.default_digest,
        part_arguments,
        default_engine: raw.default_engine,
        engine_families,
        mode,
        padding,
        initializer: raw.initializer,
        primitive,
        functions,
    })
}

/// Whether `id` can be a rule's identifier: lowercase letters, digits,
/// `/` and `-`.
fn is_plain_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '/' | '-'))
}

/// The mode and the padding a rule's class fixes.
fn read_fixed(
    mode: Option<&str>,
    padding: Option<&str>,
) -> Result<(Option<Mode>, Option<Padding>), String> {
    Ok((
        mode.map(table_mode).transpose()?,
        padding.map(table_padding).transpose()?,
    ))
}

/// What a rule says its code does and can do, from its `primitive` and
/// `functions`.
fn read_uses(
    primitive: Option<&str>,
    functions: &[String],
) -> Result<(Option<Primitive>, BTreeSet<Function>), String> {
    let primitive = primitive
        .map(str::parse::<Primitive>)
        .transpose()
        .map_err(|error| error.to_string())?;
    let functions = functions
        .iter()
        .map(|name| name.parse::<Function>())
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(|error| error.to_string())?;
    Ok((primitive, functions))
}

/// What a rule's matches are reported as, from its `kind`: a call when
/// the rule leaves it out.
///
/// `key_bytes` and `key_length` are the rule's arguments of those names,
/// which only a rule for keys takes. `takes_more` says whether the rule
/// has an engine, digest or part argument or an initializer, which a rule
/// for keys does not take.
fn read_kind(
    kind: Option<&str>,
    key_bytes: Option<usize>,
    key_length: Option<usize>,
    takes_more: bool,
) -> Result<FindingKind, &'static str> {
    let kind = match kind {
        None => FindingKind::SourceCall,
        Some("key-material") => FindingKind::KeyMaterial,
        Some(_) => return Err("a rule's `kind` is `key-material`, or left out for a call"),
    };
    if kind != FindingKind::KeyMaterial && key_bytes.is_some() {
        return Err("`key_bytes_argument` goes with `kind = \"key-material\"`");
    }
    if key_length.is_some() && key_bytes.is_none() {
        return Err("`key_length_argument` goes with `key_bytes_argument`");
    }
    // A key is listed as it is built: nothing folds into it, and no later
    // call on it sets anything.
    if kind == FindingKind::KeyMaterial && takes_more {
        return Err(
            "a `key-material` rule takes no engine, digest or part argument and no `initializer`",
        );
    }
    Ok(kind)
}

/// Checks the fields that only mean something beside `digest_argument`, and
/// the one that does beside `key_size_argument`.
fn check_digest(raw: &RawRule) -> Result<(), String> {
    if raw.truncated_from.is_some() && raw.key_size_argument.is_none() {
        return Err("`truncated_from` goes with `key_size_argument`".to_owned());
    }
    if raw.digest_argument.is_none() {
        if raw.default_digest.is_some() {
            return Err("`default_digest` goes with `digest_argument`".to_owned());
        }
        if raw.digest_unless.is_some() {
            return Err("`digest_unless` goes with `digest_argument`".to_owned());
        }
    }
    match &raw.digest_unless {
        Some(unless) if !is_identifier(unless) => {
            Err(format!("`{unless}` is not a type's simple name"))
        }
        _ => Ok(()),
    }
}

/// The scheme a rule runs over each family of its engine, from its
/// `engine_family` table: the family, then the scheme's name.
fn read_engine_families(
    table: Option<BTreeMap<String, String>>,
    algorithm: &AlgorithmSource,
) -> Result<Vec<(Algorithm, String)>, String> {
    if table.is_some() && *algorithm != AlgorithmSource::Engine {
        return Err(
            "`engine_family` goes with an algorithm taken from `engine_argument`".to_owned(),
        );
    }
    table
        .unwrap_or_default()
        .into_iter()
        .map(|(family, scheme)| match family.parse::<Algorithm>() {
            Ok(family) => Ok((family, scheme)),
            Err(error) => Err(error.to_string()),
        })
        .collect()
}

/// What a rule of its kind matches: a `[[call]]` names a method, and a
/// `[[new]]` names none.
fn read_target(is_call: bool, method: Option<String>) -> Result<Target, String> {
    match (is_call, method) {
        (true, Some(method)) if is_identifier(&method) => Ok(Target::Call { method }),
        (true, Some(method)) => Err(format!("`{method}` is not a method name")),
        (true, None) => Err("a [[call]] rule needs a method".to_owned()),
        (false, None) => Ok(Target::New),
        (false, Some(_)) => Err("a [[new]] rule takes no method".to_owned()),
    }
}

/// Where a rule finds its algorithm, from the fields that can say.
fn algorithm_source(
    algorithm: Option<String>,
    unrated: Option<String>,
    argument: Option<Position>,
    names: Option<NameSyntax>,
    has_engine: bool,
) -> Result<AlgorithmSource, &'static str> {
    match (algorithm, unrated, argument, names) {
        (Some(name), None, None, None) => Ok(AlgorithmSource::Fixed(name)),
        (None, Some(name), None, None) if is_unrated_name(&name) => {
            Ok(AlgorithmSource::Unrated(name))
        }
        (None, Some(_), None, None) => {
            Err("an `unrated` name is upper-case letters, digits and `-`")
        }
        (None, None, Some(index), Some(names)) => Ok(AlgorithmSource::Argument { index, names }),
        (None, None, None, None) if has_engine => Ok(AlgorithmSource::Engine),
        (Some(_), Some(_), _, _) => Err("a rule takes `algorithm` or `unrated`, not both"),
        (Some(_), None, Some(_), _) | (None, Some(_), Some(_), _) => {
            Err("a rule names its algorithm or the argument that holds it, not both")
        }
        (None, None, None, None) => Err(
            "a rule needs `algorithm`, `unrated`, `algorithm_argument`, `engine_argument` or \
                 `protocol_argument`",
        ),
        (_, _, _, _) => Err("`names` goes with `algorithm_argument`, and only with it"),
    }
}

/// Whether `text` can be the name of an algorithm the name table lacks.
///
/// Reports put such a name in upper case when an argument gives it, since
/// Java ignores its case. A rule's name is written that way already, so
/// the class and the argument come out as one algorithm.
fn is_unrated_name(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
}

/// A rule's classes, each split into its package and its own name.
fn read_classes(names: &[String]) -> Result<Vec<ClassName>, String> {
    if names.is_empty() {
        return Err("a rule needs at least one class".to_owned());
    }
    let mut classes: Vec<ClassName> = Vec::with_capacity(names.len());
    for class in names {
        let Some((package, simple)) = class.rsplit_once('.') else {
            return Err(format!("class `{class}` is not fully qualified"));
        };
        if !class.split('.').all(is_identifier) {
            return Err(format!("`{class}` is not a class name"));
        }
        if classes.iter().any(|earlier| earlier.full == *class) {
            return Err(format!("`{class}` is listed twice"));
        }
        classes.push(ClassName {
            full: class.clone(),
            package: package.to_owned(),
            simple: simple.to_owned(),
        });
    }
    Ok(classes)
}

/// The indexes a role field lists; empty when the rule leaves it out.
fn argument_list(field: &str, arguments: Option<Arguments>) -> Result<Vec<usize>, String> {
    match arguments.map(Arguments::into_vec) {
        Some(indexes) if indexes.is_empty() => Err(format!("`{field}` lists no argument")),
        indexes => Ok(indexes.unwrap_or_default()),
    }
}

/// Checks that no argument holds two things. Each of `single` is a field
/// and the index it names, if any; `engines` and `parts` are the indexes
/// `engine_argument` and `part_argument` list.
fn one_role_per_argument(
    single: &[(&str, Option<usize>)],
    engines: &[usize],
    parts: &[usize],
) -> Result<(), String> {
    let roles: Vec<(&str, usize)> = single
        .iter()
        .filter_map(|&(field, index)| Some((field, index?)))
        .chain(engines.iter().map(|&index| ("engine_argument", index)))
        .chain(parts.iter().map(|&index| ("part_argument", index)))
        .collect();
    for (position, &(field, index)) in roles.iter().enumerate() {
        let earlier = roles
            .iter()
            .take(position)
            .find(|(_, other)| *other == index);
        if let Some(&(earlier, _)) = earlier {
            return Err(if earlier == field {
                format!("`{field}` lists argument {index} twice")
            } else {
                format!("`{field}` and `{earlier}` name the same argument")
            });
        }
    }
    Ok(())
}

/// Whether `text` is a Java identifier, within ASCII.
///
/// Rule tables name classes and methods of real libraries, which stay
/// within ASCII, so anything else is a mistake in the table.
pub(crate) fn is_identifier(text: &str) -> bool {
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
        classes = ["javax.crypto.Cipher"]
        method = "getInstance"
        algorithm_argument = 0
        names = "transformation"
        functions = ["encrypt", "decrypt"]
    "#;

    const SPEC: &str = r#"
        [[new]]
        id = "java/jca/ec-gen-parameter-spec"
        classes = ["java.security.spec.ECGenParameterSpec"]
        algorithm = "EC"
        curve_argument = 0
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
        let [class] = rule.classes.as_slice() else {
            panic!("expected one class, got {:?}", rule.classes);
        };
        assert_eq!(class.package, "javax.crypto");
        assert_eq!(class.simple, "Cipher");
        assert_eq!(rule.symbol(class), "Cipher.getInstance");
        assert_eq!(
            rule.algorithm,
            AlgorithmSource::Argument {
                index: Position::At(0),
                names: NameSyntax::Transformation
            }
        );
        assert_eq!(rule.curve_argument, None);
        assert_eq!(rule.initializer, None);
        assert_eq!(rule.primitive, None);
        assert_eq!(
            rule.functions,
            BTreeSet::from([Function::Encrypt, Function::Decrypt])
        );
    }

    #[test]
    fn a_constructor_rule_names_its_algorithm_and_its_curve_argument() {
        let rules = parse(SPEC).unwrap();
        let [rule] = rules.as_slice() else {
            panic!("expected one rule, got {rules:?}");
        };
        assert_eq!(rule.target, Target::New);
        assert_eq!(rule.algorithm, AlgorithmSource::Fixed("EC".to_owned()));
        assert_eq!(rule.curve_argument, Some(0));
        assert_eq!(rule.symbol(&rule.classes[0]), "new ECGenParameterSpec");
    }

    #[test]
    fn call_rules_come_before_constructor_rules() {
        let rules = parse(&format!("{SPEC}{CIPHER}")).unwrap();
        let ids: Vec<&str> = rules.iter().map(|rule| rule.id.as_str()).collect();
        assert_eq!(ids, ["java/jca/cipher", "java/jca/ec-gen-parameter-spec"]);
    }

    #[test]
    fn a_rule_can_match_several_classes() {
        let text = CIPHER.replace(
            "[\"javax.crypto.Cipher\"]",
            "[\"javax.crypto.Cipher\", \"org.example.legacy.LegacyCipher\"]",
        );
        let rules = parse(&text).unwrap();
        let symbols: Vec<String> = rules[0]
            .classes
            .iter()
            .map(|class| rules[0].symbol(class))
            .collect();
        assert_eq!(symbols, ["Cipher.getInstance", "LegacyCipher.getInstance"]);
    }

    #[test]
    fn a_field_no_rule_has_is_refused() {
        for text in [
            CIPHER.replace("method =", "provider = \"BC\"\nmethod ="),
            CIPHER.replace("classes =", "class = \"javax.crypto.Cipher\"\nclasses ="),
        ] {
            let error = parse(&text).unwrap_err();
            assert!(matches!(error, RuleError::Syntax { .. }), "{error}");
        }
    }

    #[test]
    fn a_missing_field_is_refused() {
        let text = CIPHER.replace("classes = [\"javax.crypto.Cipher\"]", "");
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
    fn a_rule_with_no_class_or_a_class_twice_is_refused() {
        let none = CIPHER.replace("[\"javax.crypto.Cipher\"]", "[]");
        assert_eq!(reason(&none), "a rule needs at least one class");

        let twice = CIPHER.replace(
            "[\"javax.crypto.Cipher\"]",
            "[\"javax.crypto.Cipher\", \"javax.crypto.Cipher\"]",
        );
        assert_eq!(reason(&twice), "`javax.crypto.Cipher` is listed twice");
    }

    #[test]
    fn names_that_are_not_identifiers_are_refused() {
        let class = CIPHER.replace("javax.crypto.Cipher", "javax..Cipher");
        assert_eq!(reason(&class), "`javax..Cipher` is not a class name");

        let method = CIPHER.replace("getInstance", "get\\\"Instance");
        assert_eq!(reason(&method), "`get\"Instance` is not a method name");

        let initializer = CIPHER.replace("names =", "initializer = \"init it\"\nnames =");
        assert_eq!(reason(&initializer), "`init it` is not a method name");
    }

    #[test]
    fn a_call_needs_a_method_and_a_constructor_takes_none() {
        let no_method = CIPHER.replace("method = \"getInstance\"", "");
        assert_eq!(reason(&no_method), "a [[call]] rule needs a method");

        let with_method = SPEC.replace("algorithm =", "method = \"of\"\nalgorithm =");
        assert_eq!(reason(&with_method), "a [[new]] rule takes no method");
    }

    #[test]
    fn a_rule_takes_its_algorithm_from_one_place() {
        let both = CIPHER.replace("names =", "algorithm = \"AES\"\nnames =");
        assert_eq!(
            reason(&both),
            "a rule names its algorithm or the argument that holds it, not both"
        );

        let neither = SPEC.replace("algorithm = \"EC\"", "");
        assert_eq!(
            reason(&neither),
            "a rule needs `algorithm`, `unrated`, `algorithm_argument`, `engine_argument` or \
                 `protocol_argument`"
        );

        let syntax_alone = SPEC.replace("algorithm =", "names = \"plain\"\nalgorithm =");
        let no_syntax = CIPHER.replace("names = \"transformation\"", "");
        for text in [syntax_alone, no_syntax] {
            assert_eq!(
                reason(&text),
                "`names` goes with `algorithm_argument`, and only with it"
            );
        }

        let same = CIPHER.replace("names =", "curve_argument = 0\nnames =");
        assert_eq!(
            reason(&same),
            "`curve_argument` and `algorithm_argument` name the same argument"
        );
    }

    const KEY: &str = r#"
        [[new]]
        id = "java/jca/secret-key-spec"
        kind = "key-material"
        classes = ["javax.crypto.spec.SecretKeySpec"]
        algorithm_argument = "last"
        names = "key"
        key_bytes_argument = 0
        key_length_argument = 2
    "#;

    #[test]
    fn a_rule_for_keys_names_its_last_argument_and_where_the_bytes_are() {
        let rules = parse(KEY).unwrap();
        let [rule] = rules.as_slice() else {
            panic!("expected one rule, got {rules:?}");
        };
        assert_eq!(rule.kind, FindingKind::KeyMaterial);
        assert_eq!(
            rule.algorithm,
            AlgorithmSource::Argument {
                index: Position::Last,
                names: NameSyntax::Key
            }
        );
        assert_eq!(rule.key_bytes_argument, Some(0));
        assert_eq!(rule.key_length_argument, Some(2));
        // Any other rule is for a call.
        assert_eq!(parse(CIPHER).unwrap()[0].kind, FindingKind::SourceCall);
    }

    const PROTOCOL: &str = r#"
        [[call]]
        id = "java/jsse/ssl-context"
        classes = ["javax.net.ssl.SSLContext"]
        method = "getInstance"
        protocol_argument = 0
    "#;

    #[test]
    fn a_rule_for_a_protocol_says_which_argument_names_it_and_nothing_more() {
        let rules = parse(PROTOCOL).unwrap();
        let [rule] = rules.as_slice() else {
            panic!("expected one rule, got {rules:?}");
        };
        assert_eq!(rule.kind, FindingKind::Protocol);
        assert_eq!(rule.algorithm, AlgorithmSource::Protocol(0));

        for field in [
            "kind = \"key-material\"",
            "algorithm = \"EC\"",
            "unrated = \"ODD\"",
            "algorithm_argument = 1",
            "names = \"plain\"",
            "curve_argument = 1",
            "key_size_argument = 1",
            "truncated_from = 512",
            "key_bytes_argument = 1",
            "key_length_argument = 1",
            "engine_argument = 1",
            "digest_argument = 1",
            "part_argument = 1",
            "default_engine = \"AES\"",
            "engine_family = { ECDH = \"ECIES\" }",
            "mode = \"GCM\"",
            "padding = \"OAEP\"",
            "initializer = \"init\"",
            "primitive = \"hash\"",
            "functions = [\"digest\"]",
        ] {
            assert_eq!(
                reason(&format!("{PROTOCOL}\n{field}\n")),
                "a rule with `protocol_argument` takes only `id`, `classes` and `method` besides",
                "{field}"
            );
        }
    }

    #[test]
    fn a_rule_for_keys_takes_only_what_a_key_has() {
        for (text, expected) in [
            (
                KEY.replace("key-material", "key"),
                "a rule's `kind` is `key-material`, or left out for a call",
            ),
            (
                KEY.replace("kind = \"key-material\"", ""),
                "`key_bytes_argument` goes with `kind = \"key-material\"`",
            ),
            (
                KEY.replace("key_bytes_argument = 0", ""),
                "`key_length_argument` goes with `key_bytes_argument`",
            ),
            (
                KEY.replace("names =", "initializer = \"init\"\nnames ="),
                "a `key-material` rule takes no engine, digest or part argument and no \
                 `initializer`",
            ),
            (
                KEY.replace("names =", "part_argument = 1\nnames ="),
                "a `key-material` rule takes no engine, digest or part argument and no \
                 `initializer`",
            ),
            (
                KEY.replace("key_length_argument = 2", "key_length_argument = 0"),
                "`key_length_argument` and `key_bytes_argument` name the same argument",
            ),
        ] {
            assert_eq!(reason(&text), expected, "{text}");
        }
        // A word other than `last` is no place.
        let first = KEY.replace("\"last\"", "\"first\"");
        assert!(matches!(parse(&first), Err(RuleError::Syntax { .. })));
    }

    const DIGEST: &str = r#"
        [[new]]
        id = "test/digest"
        classes = ["org.example.digests.OddDigest"]
        unrated = "ODD-160"
        primitive = "hash"
    "#;

    #[test]
    fn a_rule_can_name_an_algorithm_the_name_table_lacks() {
        let rules = parse(DIGEST).unwrap();
        assert_eq!(
            rules[0].algorithm,
            AlgorithmSource::Unrated("ODD-160".to_owned())
        );
        assert_eq!(rules[0].primitive, Some(Primitive::Hash));

        // It is one more place a rule takes its algorithm from.
        let with_table_name = DIGEST.replace("primitive =", "algorithm = \"MD5\"\nprimitive =");
        assert_eq!(
            reason(&with_table_name),
            "a rule takes `algorithm` or `unrated`, not both"
        );
        let with_argument = DIGEST.replace("primitive =", "algorithm_argument = 0\nprimitive =");
        assert_eq!(
            reason(&with_argument),
            "a rule names its algorithm or the argument that holds it, not both"
        );
        let with_syntax = DIGEST.replace("primitive =", "names = \"plain\"\nprimitive =");
        assert_eq!(
            reason(&with_syntax),
            "`names` goes with `algorithm_argument`, and only with it"
        );
        // An engine beside it is a role only, as with a fixed algorithm.
        let with_engine = DIGEST.replace("primitive =", "engine_argument = 0\nprimitive =");
        assert_eq!(
            parse(&with_engine).unwrap()[0].algorithm,
            AlgorithmSource::Unrated("ODD-160".to_owned())
        );
    }

    #[test]
    fn an_unrated_name_is_written_as_reports_show_it() {
        for name in ["", "odd160", "Odd160", "ODD 160", "ODD/160", "ODD_160"] {
            let text = DIGEST.replace("ODD-160", name);
            assert_eq!(
                reason(&text),
                "an `unrated` name is upper-case letters, digits and `-`",
                "{name:?}"
            );
        }
        assert!(is_unrated_name("RIPEMD160"));
    }

    const WRAPPER: &str = r#"
        [[new]]
        id = "test/wrapper"
        classes = ["org.example.modes.Wrapper"]
        engine_argument = [0, 1]
        digest_argument = 2
        part_argument = 3
        default_engine = "AES"
        mode = "GCM-SIV"
        padding = "OAEP"
    "#;

    #[test]
    fn a_rule_reads_its_argument_roles_default_engine_mode_and_padding() {
        let rules = parse(WRAPPER).unwrap();
        let [rule] = rules.as_slice() else {
            panic!("expected one rule, got {rules:?}");
        };
        assert_eq!(rule.algorithm, AlgorithmSource::Engine);
        assert_eq!(rule.engine_arguments, [0, 1]);
        assert_eq!(rule.digest_argument, Some(2));
        assert_eq!(rule.part_arguments, [3]);
        assert_eq!(rule.default_engine.as_deref(), Some("AES"));
        assert_eq!(rule.mode, Some(Mode::GcmSiv));
        assert_eq!(rule.padding, Some(Padding::Oaep));
        assert!(rule.has_roles());

        let sized = SPEC.replace("curve_argument = 0", "key_size_argument = 1");
        let rules = parse(&sized).unwrap();
        assert_eq!(rules[0].key_size_argument, Some(1));
        assert!(!rules[0].has_roles());
        assert_eq!(rules[0].engine_arguments, []);
        assert_eq!(rules[0].part_arguments, []);
    }

    #[test]
    fn each_role_alone_counts_as_one() {
        for role in ["digest_argument = 0", "part_argument = 0"] {
            let text = SPEC.replace("curve_argument = 0", role);
            assert!(parse(&text).unwrap()[0].has_roles(), "{role}");
        }
    }

    #[test]
    fn a_fixed_algorithm_keeps_an_engine_as_a_role_only() {
        let text = SPEC.replace("curve_argument = 0", "engine_argument = 1");
        let rules = parse(&text).unwrap();
        assert_eq!(rules[0].algorithm, AlgorithmSource::Fixed("EC".to_owned()));
        assert_eq!(rules[0].engine_arguments, [1]);
    }

    #[test]
    fn two_roles_cannot_share_an_argument() {
        let cases = [
            (
                WRAPPER.replace("digest_argument = 2", "digest_argument = 1"),
                "`engine_argument` and `digest_argument` name the same argument",
            ),
            (
                WRAPPER.replace("part_argument = 3", "part_argument = [3, 3]"),
                "`part_argument` lists argument 3 twice",
            ),
            (
                WRAPPER.replace("part_argument = 3", "part_argument = 0"),
                "`part_argument` and `engine_argument` name the same argument",
            ),
            (
                SPEC.replace(
                    "curve_argument = 0",
                    "curve_argument = 0\nkey_size_argument = 0",
                ),
                "`key_size_argument` and `curve_argument` name the same argument",
            ),
            (
                CIPHER.replace("names =", "key_size_argument = 0\nnames ="),
                "`key_size_argument` and `algorithm_argument` name the same argument",
            ),
            (
                CIPHER.replace("names =", "digest_argument = 0\nnames ="),
                "`digest_argument` and `algorithm_argument` name the same argument",
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(reason(&text), expected);
        }
    }

    #[test]
    fn a_role_list_must_name_an_argument() {
        let engine = WRAPPER.replace("engine_argument = [0, 1]", "engine_argument = []");
        assert_eq!(reason(&engine), "`engine_argument` lists no argument");
        let part = WRAPPER.replace("part_argument = 3", "part_argument = []");
        assert_eq!(reason(&part), "`part_argument` lists no argument");
    }

    #[test]
    fn a_default_digest_goes_with_the_argument_that_holds_one() {
        let alone = SPEC.replace("curve_argument = 0", "default_digest = \"SHA-1\"");
        assert_eq!(
            reason(&alone),
            "`default_digest` goes with `digest_argument`"
        );
        let both = SPEC.replace(
            "curve_argument = 0",
            "digest_argument = 0\ndefault_digest = \"SHA-1\"",
        );
        let rules = parse(&both).unwrap();
        assert_eq!(rules[0].default_digest.as_deref(), Some("SHA-1"));
    }

    #[test]
    fn what_a_digest_argument_may_be_instead_is_a_simple_type_name() {
        let with = |lines: &str| SPEC.replace("curve_argument = 0", lines);
        assert_eq!(
            reason(&with("digest_unless = \"Mode\"")),
            "`digest_unless` goes with `digest_argument`"
        );
        assert_eq!(
            reason(&with("digest_argument = 0\ndigest_unless = \"A.Mode\"")),
            "`A.Mode` is not a type's simple name"
        );
        let rules = parse(&with("digest_argument = 0\ndigest_unless = \"Mode\"")).unwrap();
        assert_eq!(rules[0].digest_unless.as_deref(), Some("Mode"));
    }

    #[test]
    fn a_cut_length_needs_the_argument_that_gives_the_size() {
        let cut = |fields: &str| SPEC.replace("curve_argument = 0", fields);
        assert_eq!(
            reason(&cut("truncated_from = 512")),
            "`truncated_from` goes with `key_size_argument`"
        );
        let rules = parse(&cut("truncated_from = 512\nkey_size_argument = 0")).unwrap();
        assert_eq!(rules[0].truncated_from, Some(512));
    }

    #[test]
    fn a_default_engine_needs_the_algorithm_from_the_engine() {
        let fixed = SPEC.replace("curve_argument = 0", "default_engine = \"AES\"");
        assert_eq!(
            reason(&fixed),
            "`default_engine` goes with an algorithm taken from `engine_argument`"
        );
    }

    const SCHEME: &str = r#"
        [[new]]
        id = "test/scheme"
        classes = ["org.example.Scheme"]
        engine_argument = 0
        engine_family = { ECDH = "ECIES", DH = "DHIES" }
    "#;

    #[test]
    fn a_rule_reads_the_scheme_over_each_family_of_its_engine() {
        let rules = parse(SCHEME).unwrap();
        // In the order of the families' names, whatever the table's order.
        assert_eq!(
            rules[0].engine_families,
            [
                (Algorithm::Dh, "DHIES".to_owned()),
                (Algorithm::Ecdh, "ECIES".to_owned()),
            ]
        );
        assert_eq!(parse(CIPHER).unwrap()[0].engine_families, Vec::new());
    }

    #[test]
    fn an_engine_family_needs_the_algorithm_from_the_engine_and_a_known_family() {
        let fixed = SPEC.replace("curve_argument = 0", "engine_family = { ECDH = \"ECIES\" }");
        assert_eq!(
            reason(&fixed),
            "`engine_family` goes with an algorithm taken from `engine_argument`"
        );
        assert_eq!(
            reason(&SCHEME.replace("ECDH =", "Twofish =")),
            "unknown algorithm family `Twofish`"
        );
    }

    #[test]
    fn a_mode_or_padding_must_be_one_the_model_knows() {
        let mode = WRAPPER.replace("\"GCM-SIV\"", "\"KW\"");
        assert_eq!(reason(&mode), "`KW` is not a mode");
        let padding = WRAPPER.replace("\"OAEP\"", "\"ISO10126\"");
        assert_eq!(reason(&padding), "`ISO10126` is not a padding");
    }

    #[test]
    fn a_factory_call_rule_cannot_match_what_a_constructor_rule_does() {
        let factory = |class: &str| {
            format!(
                "[[call]]\nid = \"test/factory\"\nclasses = [\"{class}\"]\n\
                 method = \"newInstance\"\nalgorithm = \"EC\"\n"
            )
        };
        let spec = "java.security.spec.ECGenParameterSpec";
        assert_eq!(
            reason(&format!("{SPEC}{}", factory(spec))),
            "rule `test/factory` already matches new java.security.spec.ECGenParameterSpec"
        );
        assert_eq!(
            reason(&format!("{}{SPEC}", factory(spec))),
            "rule `test/factory` already matches new java.security.spec.ECGenParameterSpec"
        );
        // Either way round: a table lists its calls first, so this checks
        // the order `parse` never meets.
        let factory_target = Target::Call {
            method: FACTORY_METHOD.to_owned(),
        };
        assert!(same_code(&Target::New, &factory_target));
        assert!(same_code(&factory_target, &Target::New));
        let other_target = Target::Call {
            method: "of".to_owned(),
        };
        assert!(!same_code(&Target::New, &other_target));
        assert!(!same_code(&other_target, &Target::New));
        // Another method, or another class, is something else.
        let other = factory(spec).replace("newInstance", "of");
        assert_eq!(parse(&format!("{SPEC}{other}")).unwrap().len(), 2);
        let elsewhere = factory("org.example.Spec");
        assert_eq!(parse(&format!("{SPEC}{elsewhere}")).unwrap().len(), 2);
    }

    #[test]
    fn an_unknown_primitive_or_function_is_refused() {
        let primitive = CIPHER.replace("names =", "primitive = \"cipher\"\nnames =");
        assert_eq!(reason(&primitive), "unknown primitive `cipher`");

        let function = CIPHER.replace("\"decrypt\"", "\"unwrap\"");
        assert_eq!(reason(&function), "unknown function `unwrap`");
    }

    #[test]
    fn two_rules_cannot_share_an_id_or_what_they_match() {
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

        let same_constructor = format!("{SPEC}{}", SPEC.replace("gen-parameter", "other"));
        assert_eq!(
            reason(&same_constructor),
            "rule `java/jca/ec-gen-parameter-spec` already matches new java.security.spec.ECGenParameterSpec"
        );

        // A method and a constructor of one class are different things.
        let both = format!(
            "{CIPHER}{}",
            SPEC.replace(
                "java.security.spec.ECGenParameterSpec",
                "javax.crypto.Cipher"
            )
        );
        assert_eq!(parse(&both).unwrap().len(), 2);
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
