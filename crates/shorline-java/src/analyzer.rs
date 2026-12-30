//! The engine: parses a Java file and applies the rules to it.

mod tables;

#[cfg(test)]
pub(crate) use tables::TABLE_PACKAGE;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::ffi::OsStr;
use std::io;
use std::ops::{ControlFlow, Range};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use shorline_core::{
    Algorithm, Confidence, Digest, Finding, FindingKind, Function, LineNumber, Location,
    Parameters, Primitive, Protocol, RuleId,
};
use tree_sitter::{Language, Node, ParseOptions, ParseState, Parser, Tree};

use crate::declarations::{BodyIndex, DeclarationIndex, Declarations, Import, ImportKind, Sought};
use crate::modules::ModuleTable;
use crate::names::{NameTable, Named, hash_digest, protocol};
use crate::rules::{
    self, AlgorithmSource, ClassName, FACTORY_METHOD, Position, Rule, RuleError, Target,
};
use crate::scope::{
    Frame, Method, Names, PassedFor, Passing, Resolved, VariableIndex, VariableKind, is_on_this,
    is_type_declaration, leftmost, path_parts, qualified_name,
};
use crate::search::{Answer, Meant, Search, Sources};

/// The longest matched source text a finding carries, in characters.
const MAX_SNIPPET_CHARS: usize = 200;

/// The most source text a snippet is made from, in bytes.
///
/// A call can span any amount of source, and calls nest, so reading each
/// one whole would cost the square of a file's size.
const MAX_SNIPPET_SOURCE_BYTES: usize = 4096;

/// The most nodes of the syntax tree a snippet is made from.
///
/// The first word of `a + b + …` lies under every `+`, so a long sum takes
/// many nodes before it gives any text, and each call around it reads it
/// again. A snippet's characters never need this many in ordinary code.
const MAX_SNIPPET_NODES: usize = 4096;

/// The most expressions looked through for the names in one that is given.
/// An index, a key and a table are looked through too, which are not all
/// read for a name: twice [`MAX_VALUE_NODES`] leaves room for them.
const MAX_NAMED_NODES: usize = 128;

/// The most statements and rules of a `switch` looked through for what it
/// gives. One that names a value takes a few for each.
const MAX_SWITCH_NODES: usize = 512;

/// The longest string literal taken as an algorithm name, in characters.
///
/// A name becomes a component's name in reports. Real names stay well
/// under this; a longer literal is some other text.
const MAX_NAME_CHARS: usize = 128;

/// The rule a name constant is reported under.
const NAME_CONSTANT_RULE: &str = "java/name-constant";

/// The most names one argument may hold before its algorithm is not
/// known. Code that picks among a few names writes each; past this, the
/// call is more likely to take any name it is given.
const MAX_VALUES: usize = 8;

/// The most names followed from an argument to a value: a local holding a
/// local holding a constant is three. It also ends a chain of locals that
/// lead back to each other.
pub(crate) const MAX_VALUE_HOPS: usize = 8;

/// The most expressions looked at to read one argument: branches of `?:`,
/// values of names, returns of a method, what calls pass to one. It bounds
/// the work for one argument, however the code nests.
pub(crate) const MAX_VALUE_NODES: usize = 64;

/// The most bytes a key built from bytes is taken to have. A key is far
/// shorter; a longer array is a buffer or other data, and gives the key
/// no size. It also bounds the elements counted in an array written out.
const MAX_KEY_BYTES: usize = 1024;

/// How long the parser may take over one file.
///
/// Real files of 2 MB take well under a second. But the time can grow with
/// the square of a file's length, as with many `switch` statements that end
/// in `case NAME -> { … }`, and one such file must not hold up a scan.
///
/// The limit is on elapsed time, since the number of steps the parser
/// takes does not tell such a file from another. So a file close to the
/// limit can pass on one machine and not on a slower one.
const MAX_PARSE_TIME: Duration = Duration::from_secs(10);

/// Why a Java file could not be scanned.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ScanError {
    /// The parser refused the grammar.
    #[error("cannot set up the Java parser")]
    Parser(#[source] Box<dyn Error + Send + Sync + 'static>),
    /// The parser gave up before it produced a syntax tree.
    #[error("the Java parser produced no syntax tree")]
    NoTree,
    /// The file takes too long to parse. Others can still be scanned.
    #[error("parsing it as Java takes more than {} seconds", MAX_PARSE_TIME.as_secs())]
    TooSlow,
}

/// What a scan of one Java file found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Scan {
    /// The uses of cryptography, in the order they appear in the file.
    pub findings: Vec<Finding>,
    /// Whether part of the file did not parse as Java.
    ///
    /// The rules still ran over what did parse, so `findings` may be
    /// incomplete rather than empty.
    pub syntax_errors: bool,
    /// What the file declares, for the [`DeclarationIndex`] of its tree.
    pub declarations: Declarations,
    /// What the scan looked for in other files.
    pub sought: Sought,
}

/// A Java file that declares a class with the name of one some rule
/// matches, and is named after it, such as `Mac.java` with a class `Mac`.
///
/// [`Analyzer::class_file`] makes one, and [`ClassFiles`] holds those of a tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassFile {
    directory: PathBuf,
    /// The package the file says it is in.
    package: Option<String>,
    /// The class's own name, such as `Mac`.
    class: String,
}

/// Each [`ClassFile`] of a tree.
///
/// A scan opens only the file it is given. This tells it which classes are
/// declared beside that file: where `Mac.java` declares a `Mac` in the
/// file's own package, `Mac` is that class and not the JDK's, unless the
/// file imports the JDK's by name. The default holds no files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClassFiles {
    by_directory: HashMap<PathBuf, Vec<ClassFile>>,
}

impl ClassFiles {
    /// The classes declared in the directory of `path` and in `package`,
    /// the package of the file at `path`.
    fn beside(&self, path: &Path, package: Option<&str>) -> HashSet<&str> {
        path.parent()
            .and_then(|directory| self.by_directory.get(directory))
            .into_iter()
            .flatten()
            .filter(|file| file.package.as_deref() == package)
            .map(|file| file.class.as_str())
            .collect()
    }
}

impl FromIterator<ClassFile> for ClassFiles {
    fn from_iter<I: IntoIterator<Item = ClassFile>>(files: I) -> Self {
        let mut by_directory: HashMap<PathBuf, Vec<ClassFile>> = HashMap::new();
        for file in files {
            by_directory
                .entry(file.directory.clone())
                .or_default()
                .push(file);
        }
        Self { by_directory }
    }
}

/// Finds the code in Java source that selects a cryptographic algorithm.
///
/// An analyzer holds the rules and scans any number of files. It keeps no
/// state between scans, so one analyzer can serve several threads.
///
/// # Examples
///
/// ```
/// use std::path::Path;
///
/// use shorline_java::{Analyzer, ClassFiles};
///
/// let analyzer = Analyzer::new()?;
/// let source = br#"
///     import java.security.Signature;
///
///     class Signer {
///         Signature signer() throws Exception {
///             return Signature.getInstance("SHA256withRSA");
///         }
///     }
/// "#;
/// let scan = analyzer.scan(Path::new("Signer.java"), source, &ClassFiles::default())?;
///
/// let names: Vec<String> = scan.findings.iter().map(|f| f.variant_name()).collect();
/// assert_eq!(names, ["SHA256withRSA"]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct Analyzer {
    language: Language,
    rules: Vec<Rule>,
    /// What the names each rule gives mean, in the order of `rules`.
    rule_names: Vec<RuleNames>,
    names: NameTable,
    modules: ModuleTable,
    name_constant: RuleId,
}

/// What the names a rule gives mean, read from the name table once.
#[derive(Debug)]
struct RuleNames {
    /// The algorithm the rule fixes, in the name table or not.
    fixed: Option<Named>,
    /// The engine its class builds for itself when given none.
    default_engine: Option<Named>,
    /// The digest its class hashes with when given no argument.
    default_digest: Option<Digest>,
    /// The scheme it runs over each family its engine may have.
    engine_families: Vec<(Algorithm, Algorithm)>,
}

/// Checks the length `rule` says its hash is cut down from, where `fixed`
/// is the algorithm it names. As in the name table, only SHA-512 is cut.
fn check_cut(rule: &Rule, fixed: Option<&Named>) -> Result<(), String> {
    let is_sha2 = fixed.is_some_and(|named| named.algorithm == Algorithm::Sha2);
    match rule.truncated_from {
        Some(from) if !is_sha2 || from != 512 => Err(format!(
            "`truncated_from = {from}` is not SHA-2 cut down from SHA-512"
        )),
        _ => Ok(()),
    }
}

/// Code a rule might match: a call made on something, or a constructor.
#[derive(Clone, Copy)]
struct Candidate<'tree> {
    node: Node<'tree>,
    /// What the call is made on, or the type constructed.
    class: Node<'tree>,
    /// The method called; `None` for a constructor.
    method: Option<Node<'tree>>,
    arguments: Node<'tree>,
}

/// A call of some rule's initializer on a plain name: `kpg.initialize(…)`.
#[derive(Clone, Copy)]
struct Initialization<'tree> {
    object: Node<'tree>,
    method: Node<'tree>,
    arguments: Node<'tree>,
}

/// Code that matched a rule.
#[derive(Clone, Copy)]
struct Match<'tree> {
    candidate: Candidate<'tree>,
    rule: usize,
    class: usize,
}

/// What one pass over a file's syntax tree collects.
struct Outline<'tree> {
    /// The calls and constructors a rule might match, in the order of the file.
    candidates: Vec<Candidate<'tree>>,
    initializations: Vec<Initialization<'tree>>,
    /// The types the file declares under the name of some rule's class.
    declared: Vec<Declared>,
    names: Names<'tree>,
    /// What variables are declared with, what is assigned to them, what
    /// loops go through, and what methods return: where an argument's values
    /// can come from.
    sources: Vec<Node<'tree>>,
}

/// An expression still to read for the names one argument can hold.
#[derive(Debug, Clone, Copy)]
struct Pending<'tree> {
    node: Node<'tree>,
    /// How many names and calls it was reached through.
    hops: usize,
    calls: Calls<'tree>,
    /// Beside which constants the one of [`Calls::Made`] is read.
    among: Among,
    /// Whether the names beside it are still read where it cannot be: a call
    /// in the file passes it to a parameter, or a table holds it.
    hides_none: bool,
}

/// Whether reading a value follows a call to a method of the file, and
/// whether it already did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Calls<'tree> {
    Follow,
    /// Inside the method that `call` runs, whose body has the node id
    /// `body`. What another method returns is not followed there, and a
    /// parameter holds what `call` passes.
    Inside {
        call: Node<'tree>,
        body: usize,
    },
    /// The same for a value that was given on another call, as that of a
    /// field is. A parameter holds what any call passes.
    Stop,
    /// In the code of an enum, for the object that `constant` makes: a field
    /// of it holds what the constructors that `constant` runs give it. What
    /// a method returns is not followed there.
    Made {
        constant: Node<'tree>,
    },
}

/// Which constants of its enum a constant is read beside.
///
/// What is read before is told apart without it: a second read for the other
/// one gives no other names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Among {
    /// All of them, so that a name for any constant is one of those wanted.
    All,
    /// Only some, so that a name for another constant would be wrong.
    Some,
}

/// How a field or a method of an enum is read for a name that can hold any
/// of its constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Constants {
    /// For each constant, which leaves out what none of them can hold.
    OneByOne,
    /// Once for all of them: fewer expressions to look at.
    Together,
}

/// The constants of an enum that a name can hold.
#[derive(Debug)]
enum Held<'tree> {
    /// Any of them: the name can hold a value that the code does not fix.
    Any,
    /// These alone, each written in the file.
    Only(Vec<Node<'tree>>),
}

/// What a value is looked at for, to tell whether the code fixes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Wanted {
    /// Itself, or what it is made of.
    Value,
    /// An element of it, read with a method such as `get`. Only a list that
    /// is written out is known to give one of its elements for that: `get`
    /// of anything else gives what this file does not show.
    List,
    /// The object that a method is called on. Where that is a constant, such
    /// as `Suite.NEW`, the code fixes what the method gives.
    Object,
}

/// What a call gives, where the call itself tells.
#[derive(Debug)]
enum SettledBy<'tree> {
    /// A list or a set of just these.
    Elements(Vec<Node<'tree>>),
    /// An element of this, when it is a list.
    List(Node<'tree>),
    /// What this text names, as `valueOf` does.
    Text(Node<'tree>),
}

/// What reading a name through an enum or a table gives.
#[derive(Debug, Default)]
struct Through<'tree> {
    /// The names of constants, read with `name()`.
    names: Vec<String>,
    /// The field that was read, when it is a constant of the file.
    constant: Option<VariableIndex>,
    /// The expressions still to read.
    next: Vec<Pending<'tree>>,
    /// Whether it can give a name that is not shown.
    is_open: bool,
}

/// The names an argument can hold, and the constants they were read from.
#[derive(Debug, Default)]
struct Values {
    texts: Vec<String>,
    constants: Vec<VariableIndex>,
    /// Whether it can also hold a name given where this file does not
    /// show, so that each of `texts` is a default.
    is_open: bool,
}

/// A match, by its place among the file's matches, which is also the
/// place of its finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct MatchIndex(usize);

/// What an initializer call sets on the object it is made on.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Setting {
    /// A key size, or what a matched constructor passed in carries.
    Known {
        key_size: Option<u32>,
        curve: Option<String>,
        parameter_set: Option<String>,
        /// The matched constructor that carried it, which folds into the
        /// generator's finding.
        from: Option<MatchIndex>,
    },
    /// Something that cannot be read here.
    Unknown,
}

impl Analyzer {
    /// An analyzer with the rules that ship with Shorline.
    ///
    /// # Errors
    ///
    /// Returns [`RuleError`] when the rule, name or module table is
    /// malformed or the parser rejects the Java grammar. All of them ship
    /// inside the crate, so an error here is a defect in Shorline.
    pub fn new() -> Result<Self, RuleError> {
        Self::with_tables(crate::RULES, crate::NAMES)
    }

    fn with_tables(rules: &str, names: &str) -> Result<Self, RuleError> {
        let rules = rules::parse(rules)?;
        let names = NameTable::parse(names)?;
        let modules = ModuleTable::parse(crate::MODULES)?;
        let mut rule_names = Vec::with_capacity(rules.len());
        for rule in &rules {
            let meaning = |name: &str| {
                let meaning = names.resolve(rules::NameSyntax::Plain, name);
                if matches!(meaning.algorithm, Algorithm::Other(_)) {
                    return Err(RuleError::Rule {
                        rule: rule.id.to_string(),
                        reason: format!("algorithm `{name}` is not in the name table"),
                    });
                }
                Ok(meaning)
            };
            let fault = |reason: String| RuleError::Rule {
                rule: rule.id.to_string(),
                reason,
            };
            // A name the table explains, as a plain name or a signature,
            // gets a verdict where a call gives it, and a rule that calls
            // it unrated would hide that verdict. An unrated name has no
            // slash, so a transformation explains nothing more.
            let unrated = |name: &str| {
                let read = names.resolve(rules::NameSyntax::Plain, name);
                let signature = names.resolve(rules::NameSyntax::Signature, name);
                if [&read, &signature]
                    .iter()
                    .all(|named| matches!(named.algorithm, Algorithm::Other(_)))
                {
                    Ok(read)
                } else {
                    Err(fault(format!(
                        "the name table reads `{name}`, so it is not `unrated`"
                    )))
                }
            };
            let engine_families: Vec<(Algorithm, Algorithm)> = rule
                .engine_families
                .iter()
                .map(|(family, scheme)| {
                    let read = meaning(scheme)?;
                    // Only the family is taken, so a scheme that names
                    // more, such as a hash, would lose it.
                    if read.parameters != Parameters::default() {
                        return Err(fault(format!("scheme `{scheme}` names more than a family")));
                    }
                    Ok((family.clone(), read.algorithm))
                })
                .collect::<Result<_, RuleError>>()?;
            let default_engine = rule.default_engine.as_deref().map(meaning).transpose()?;
            let default_digest = rule
                .default_digest
                .as_deref()
                .map(|name| {
                    let read = meaning(name)?;
                    hash_digest(&read.algorithm, &read.parameters)
                        .ok_or_else(|| fault(format!("default digest `{name}` is not a hash")))
                })
                .transpose()?;
            // With no engine built to report instead, a default engine of
            // a family with no scheme would leave the code unreported.
            if let Some(engine) = &default_engine
                && !engine_families.is_empty()
                && !engine_families
                    .iter()
                    .any(|(family, _)| *family == engine.algorithm)
            {
                return Err(fault(format!(
                    "default engine `{}` is of no family `engine_family` lists",
                    engine.algorithm
                )));
            }
            let fixed = match &rule.algorithm {
                // A fixed name fails only when the table lacks it.
                AlgorithmSource::Fixed(name) => Some(meaning(name).map_err(|_| {
                    fault(format!(
                        "algorithm `{name}` is not in the name table; a name with no \
                         family goes in `unrated`"
                    ))
                })?),
                AlgorithmSource::Unrated(name) => Some(unrated(name)?),
                AlgorithmSource::Argument { .. }
                | AlgorithmSource::Engine
                | AlgorithmSource::Protocol(_) => None,
            };
            check_cut(rule, fixed.as_ref()).map_err(fault)?;
            rule_names.push(RuleNames {
                fixed,
                default_engine,
                default_digest,
                engine_families,
            });
        }
        let language = Language::new(tree_sitter_java_orchard::LANGUAGE);
        Parser::new()
            .set_language(&language)
            .map_err(|error| RuleError::Parser(Box::new(error)))?;
        Ok(Self {
            language,
            rules,
            rule_names,
            names,
            modules,
            name_constant: RuleId::new(NAME_CONSTANT_RULE),
        })
    }

    /// The identifier of every rule this analyzer applies: those of its
    /// rule table, then the one name constants are reported under.
    pub fn rule_ids(&self) -> impl Iterator<Item = &RuleId> {
        self.rules
            .iter()
            .map(|rule| &rule.id)
            .chain(std::iter::once(&self.name_constant))
    }

    /// The Java file at `path` as a [`ClassFile`], when it is one.
    ///
    /// `read` gives the file's content. It is called only for a file named
    /// like a class some rule matches, which few are. One that cannot be
    /// read or parsed, or that declares no class of its name, gives `None`:
    /// its name alone must not hide the JDK's class.
    ///
    /// The file is parsed here and again when it is scanned, each time for
    /// at most 10 seconds. One that takes longer gives `None` with no
    /// warning: the scan of that file warns, unless the file is left out.
    ///
    /// Ask for every Java file of the tree, also those that are not
    /// scanned, with the path written as [`Analyzer::scan`] is given it.
    pub fn class_file(
        &self,
        path: &Path,
        read: impl FnOnce() -> io::Result<Vec<u8>>,
    ) -> Option<ClassFile> {
        let name = path.file_stem().and_then(OsStr::to_str)?;
        let directory = path.parent()?;
        if !self.classes().any(|class| class.simple == name) {
            return None;
        }
        let source = read().ok()?;
        let tree = self.tree(&source).ok()?;
        let root = tree.root_node();
        let mut walker = root.walk();
        root.children(&mut walker)
            .filter(|child| is_type_declaration(child.kind()))
            .filter_map(|declaration| declaration.child_by_field_name("name"))
            .any(|declared| is_text(declared, name, &source))
            .then(|| ClassFile {
                directory: directory.to_path_buf(),
                package: Imports::read(root, &source, &self.modules).package,
                class: name.to_owned(),
            })
    }

    /// What the Java file at `path` declares, when it may be something of
    /// `sought`; for a file of the tree that is not scanned.
    ///
    /// `read` gives the file's content. The file is parsed only when it is
    /// named like a type that was sought, or its text holds the name of a
    /// field that was. One that cannot be read or parsed gives `None`, with
    /// no warning. A type in a file of another name is missed, unless the
    /// file holds such a field.
    pub fn declarations(
        &self,
        path: &Path,
        sought: &Sought,
        read: impl FnOnce() -> io::Result<Vec<u8>>,
    ) -> Option<Declarations> {
        let is_named = path
            .file_stem()
            .and_then(OsStr::to_str)
            .is_some_and(|stem| sought.names_file(stem));
        let source = read().ok()?;
        if !is_named && !sought.is_in(&source) {
            return None;
        }
        let tree = self.tree(&source).ok()?;
        let root = tree.root_node();
        let mut declarations = self.outline(root, &source).names.take_declarations();
        let imports = Imports::read(root, &source, &self.modules);
        declarations.place(path, imports.package.as_deref(), imports.written);
        declarations.leave_out();
        Some(declarations)
    }

    /// Scans one Java file.
    ///
    /// `path` is recorded in each finding's location and is not opened;
    /// `source` is the file's content. A file that is not valid Java is
    /// still scanned as far as it parses, and [`Scan::syntax_errors`] says so.
    ///
    /// A call or constructor matches a rule when its class is the rule's
    /// class: written in full, or by its own name with an import that
    /// brings that class in. A compact source file, whose methods sit in
    /// no class, imports `java.base` without saying so. An import of a
    /// whole package or module brings in no class of a name that
    /// `class_files` has in the file's own package and directory.
    ///
    /// A constant of another file is not read: [`Analyzer::rescan`] does
    /// that.
    ///
    /// # Errors
    ///
    /// Returns [`ScanError`] when the parser cannot be set up, produces no
    /// syntax tree, or takes more than 10 seconds.
    pub fn scan(
        &self,
        path: &Path,
        source: &[u8],
        class_files: &ClassFiles,
    ) -> Result<Scan, ScanError> {
        self.rescan(path, source, class_files, &DeclarationIndex::default())
    }

    /// Scans one Java file as [`Analyzer::scan`] does, and reads the
    /// constants of other files it uses from `index`. A class that extends one
    /// of another file is checked for methods that it inherits there, too: a
    /// call may mean one of them instead of its own.
    ///
    /// `index` holds the declarations of the tree, those of this file
    /// included. Only a file whose first scan sought something the index has
    /// gives other findings the second time: [`DeclarationIndex::answers`]
    /// tells which.
    ///
    /// # Errors
    ///
    /// The same as [`Analyzer::scan`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    ///
    /// use shorline_java::{Analyzer, ClassFiles, DeclarationIndex};
    ///
    /// let analyzer = Analyzer::new()?;
    /// let class_files = ClassFiles::default();
    /// let names = br#"class Names { static final String SEAL = "SHA-1"; }"#;
    /// let seals = br#"
    ///     class Seals {
    ///         Object seal() throws Exception {
    ///             return java.security.MessageDigest.getInstance(Names.SEAL);
    ///         }
    ///     }
    /// "#;
    /// let names = analyzer.scan(Path::new("Names.java"), names, &class_files)?;
    /// let path = Path::new("Seals.java");
    /// let first = analyzer.scan(path, seals, &class_files)?;
    /// assert_eq!(first.findings[0].variant_name(), "unknown");
    ///
    /// let mut index = DeclarationIndex::default();
    /// index.add([names.declarations, first.declarations]);
    /// assert!(index.answers(path, &first.sought));
    /// let second = analyzer.rescan(path, seals, &class_files, &index)?;
    /// assert_eq!(second.findings[0].variant_name(), "SHA-1");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn rescan(
        &self,
        path: &Path,
        source: &[u8],
        class_files: &ClassFiles,
        index: &DeclarationIndex,
    ) -> Result<Scan, ScanError> {
        let tree = self.tree(source)?;
        let root = tree.root_node();

        let Outline {
            candidates,
            initializations,
            declared,
            mut names,
            sources,
        } = self.outline(root, source);
        let mut imports = Imports::read(root, source, &self.modules);
        let mut declarations = names.take_declarations();
        declarations.place(
            path,
            imports.package.as_deref(),
            std::mem::take(&mut imports.written),
        );
        let beside = class_files.beside(path, imports.package.as_deref());
        let meanings: Vec<Vec<Meaning>> = self
            .rules
            .iter()
            .map(|rule| {
                rule.classes
                    .iter()
                    .map(|class| Meaning::read(class, &imports, &declared, &beside))
                    .collect()
            })
            .collect();
        let matches: Vec<Match<'_>> = candidates
            .iter()
            .filter_map(|candidate| self.matching(*candidate, &meanings, source))
            .collect();

        let mut uses = self.uses(&matches, &initializations, sources, source);
        uses.extend(link_calls(&mut names, &matches, source));
        let resolved = names.resolve(&uses, source);

        let search = Search::new(&declarations, index, source.len());
        let file = File {
            analyzer: self,
            path,
            source,
            resolved: &resolved,
            search: &search,
            table_classes: tables::table_classes(&imports),
            imported_classes: imports.single_names().collect(),
        };
        let mut used_constants = HashSet::new();
        // A call whose argument holds several names gives one finding for
        // each: the first stands for the call, and the others follow it.
        let mut others: Vec<Vec<Finding>> = Vec::with_capacity(matches.len());
        let mut findings: Vec<Option<(usize, Finding)>> = matches
            .iter()
            .map(|found| {
                let (first, rest) = match file.finding(found, &mut used_constants) {
                    Some((start, first, rest)) => (Some((start, first)), rest),
                    None => (None, Vec::new()),
                };
                others.push(rest);
                first
            })
            .collect();
        let by_match: HashMap<usize, MatchIndex> = matches
            .iter()
            .enumerate()
            .map(|(index, found)| (found.candidate.node.id(), MatchIndex(index)))
            .collect();
        // Code whose name is a default may run another algorithm.
        let several: HashSet<MatchIndex> = others
            .iter()
            .zip(&findings)
            .enumerate()
            .filter(|(_, (rest, first))| {
                !rest.is_empty()
                    || first
                        .as_ref()
                        .is_some_and(|(_, first)| first.confidence == Confidence::Default)
            })
            .map(|(index, _)| MatchIndex(index))
            .collect();
        file.assemble(&matches, &by_match, &mut findings, &mut used_constants);
        file.initialize(
            &matches,
            &by_match,
            &initializations,
            &several,
            &mut findings,
        );
        let mut findings: Vec<(usize, Finding)> = findings
            .into_iter()
            .zip(others)
            .filter_map(|(first, rest)| first.map(|first| (first, rest)))
            .flat_map(|((start, first), rest)| {
                std::iter::once((start, first))
                    .chain(rest.into_iter().map(move |other| (start, other)))
            })
            .collect();
        findings.extend(file.name_constants(&used_constants));
        // Calls come in the order of the file already; constants join them
        // where they are declared. The sort is stable, so nested calls
        // that start at one place keep their order.
        findings.sort_by_key(|(start, _)| *start);

        let sought = search.into_sought();
        Ok(Scan {
            findings: findings.into_iter().map(|(_, finding)| finding).collect(),
            syntax_errors: root.has_error(),
            declarations,
            sought,
        })
    }

    /// The syntax tree of a Java file.
    fn tree(&self, source: &[u8]) -> Result<Tree, ScanError> {
        let mut parser = Parser::new();
        parser
            .set_language(&self.language)
            .map_err(|error| ScanError::Parser(Box::new(error)))?;
        parse(&mut parser, source, MAX_PARSE_TIME)
    }

    /// The names to look up in a file: those the rules' arguments and the
    /// initializer calls use, and those in `sources`, where the values of
    /// those names can come from.
    fn uses<'tree>(
        &self,
        matches: &[Match<'tree>],
        initializations: &[Initialization<'tree>],
        sources: Vec<Node<'tree>>,
        source: &[u8],
    ) -> Vec<Node<'tree>> {
        let mut uses = Vec::new();
        for found in matches {
            let Some(rule) = self.rules.get(found.rule) else {
                continue;
            };
            let arguments = found.candidate.arguments;
            let named = match rule.algorithm {
                AlgorithmSource::Argument { index, .. } => placed(arguments, index),
                AlgorithmSource::Protocol(index) => argument(arguments, index),
                AlgorithmSource::Fixed(_)
                | AlgorithmSource::Unrated(_)
                | AlgorithmSource::Engine => None,
            };
            let read = [
                rule.curve_argument,
                rule.key_size_argument,
                rule.digest_argument,
                rule.key_bytes_argument,
                rule.key_length_argument,
            ]
            .into_iter()
            .flatten()
            .filter_map(|index| argument(arguments, index));
            let looked_up = |given| value_names(given, source);
            uses.extend(named.into_iter().chain(read).flat_map(looked_up));
            // The bytes of a key can be an array made in place, whose
            // length a name gives.
            uses.extend(
                rule.key_bytes_argument
                    .and_then(|index| argument(arguments, index))
                    .and_then(length_name),
            );
        }
        for initialization in initializations {
            uses.push(initialization.object);
            uses.extend(argument(initialization.arguments, 0).and_then(name_used));
        }
        // A name can hold an array whose length another name gives.
        uses.extend(sources.iter().copied().filter_map(length_name));
        uses.extend(
            sources
                .into_iter()
                .flat_map(|given| value_names(given, source)),
        );
        uses
    }

    /// Visits every node once, top down, and keeps what the rules need.
    ///
    /// This is a walk and not a tree-sitter query: on a method call whose
    /// receiver is itself a method call, many levels deep, a query takes
    /// time that grows with the square of the depth, and past some depth
    /// of nesting it reports nothing at all.
    fn outline<'tree>(&self, root: Node<'tree>, source: &[u8]) -> Outline<'tree> {
        let mut outline = Outline {
            candidates: Vec::new(),
            initializations: Vec::new(),
            declared: Vec::new(),
            names: Names::default(),
            sources: Vec::new(),
        };
        // The nodes from the root down to the parent of the one being
        // visited. Asking a node for its parent would search from the
        // root each time.
        let mut frames: Vec<Frame<'tree>> = Vec::new();
        let mut cursor = root.walk();
        loop {
            let node = cursor.node();
            let frame = outline.names.frame(node, &frames, source);
            outline.names.visit(node, &frames, source);
            match node.kind() {
                "method_invocation" => {
                    if let Some(candidate) = self.rule_call(node, source) {
                        outline.candidates.push(candidate);
                    }
                    if let Some(initialization) = self.initialization(node, source) {
                        outline.initializations.push(initialization);
                    }
                }
                "object_creation_expression" => {
                    if let Some(candidate) = self.rule_creation(node, source) {
                        outline.candidates.push(candidate);
                    }
                }
                "variable_declarator" => outline.sources.extend(node.child_by_field_name("value")),
                "assignment_expression" => {
                    outline.sources.extend(node.child_by_field_name("right"));
                }
                "enhanced_for_statement" => {
                    outline.sources.extend(node.child_by_field_name("value"));
                }
                "return_statement" => {
                    let mut walker = node.walk();
                    outline.sources.extend(
                        node.named_children(&mut walker)
                            .find(|child| !child.is_extra()),
                    );
                }
                _ => {}
            }
            // A type the file declares under the name of a class some rule
            // matches: where it is in scope, the name is not that class.
            if let Some(scope) = outline.names.type_scope(&frame)
                && let Some(class) = node.child_by_field_name("name").and_then(|name| {
                    self.classes()
                        .find(|class| is_text(name, &class.simple, source))
                })
            {
                outline.declared.push(Declared {
                    name: class.simple.clone(),
                    scope,
                });
            }

            if cursor.goto_first_child() {
                frames.push(frame);
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return outline;
                }
                frames.pop();
            }
        }
    }

    /// Every class some rule matches.
    fn classes(&self) -> impl Iterator<Item = &ClassName> {
        self.rules.iter().flat_map(|rule| &rule.classes)
    }

    /// `node` as a call, when it is made on something and its method is
    /// one a rule names.
    fn rule_call<'tree>(&self, node: Node<'tree>, source: &[u8]) -> Option<Candidate<'tree>> {
        let method = node.child_by_field_name("name")?;
        let named = self.rules.iter().any(|rule| match &rule.target {
            Target::Call { method: name } => is_text(method, name, source),
            Target::New => is_text(method, FACTORY_METHOD, source),
        });
        if !named {
            return None;
        }
        Some(Candidate {
            node,
            class: node.child_by_field_name("object")?,
            method: Some(method),
            arguments: node.child_by_field_name("arguments")?,
        })
    }

    /// `node` as a constructor, when the type it makes has the name of a
    /// class a constructor rule matches.
    fn rule_creation<'tree>(&self, node: Node<'tree>, source: &[u8]) -> Option<Candidate<'tree>> {
        let class = node.child_by_field_name("type")?;
        let simple = last_type_name(class)?;
        let named = self
            .rules
            .iter()
            .filter(|rule| rule.target == Target::New)
            .flat_map(|rule| &rule.classes)
            .any(|class| is_text(simple, &class.simple, source));
        if !named {
            return None;
        }
        Some(Candidate {
            node,
            class,
            method: None,
            arguments: node.child_by_field_name("arguments")?,
        })
    }

    /// `node` as a call of some rule's initializer on a plain name.
    fn initialization<'tree>(
        &self,
        node: Node<'tree>,
        source: &[u8],
    ) -> Option<Initialization<'tree>> {
        let method = node.child_by_field_name("name")?;
        let object = node
            .child_by_field_name("object")
            .filter(|object| object.kind() == "identifier")?;
        let named = self
            .rules
            .iter()
            .filter_map(|rule| rule.initializer.as_deref())
            .any(|name| is_text(method, name, source));
        named.then_some(Initialization {
            object,
            method,
            arguments: node.child_by_field_name("arguments")?,
        })
    }

    /// The first rule and class `candidate` matches.
    fn matching<'tree>(
        &self,
        candidate: Candidate<'tree>,
        meanings: &[Vec<Meaning>],
        source: &[u8],
    ) -> Option<Match<'tree>> {
        self.rules
            .iter()
            .zip(meanings)
            .enumerate()
            .find_map(|(rule_index, (rule, meanings))| {
                let same_target = match (&rule.target, candidate.method) {
                    (Target::Call { method }, Some(node)) => is_text(node, method, source),
                    (Target::New, None) => true,
                    // A constructor rule matches the class's factory too.
                    (Target::New, Some(node)) => is_text(node, FACTORY_METHOD, source),
                    (Target::Call { .. }, None) => false,
                };
                if !same_target {
                    return None;
                }
                let class = rule
                    .classes
                    .iter()
                    .zip(meanings)
                    .position(|(class, meaning)| names_class(&candidate, class, meaning, source))?;
                Some(Match {
                    candidate,
                    rule: rule_index,
                    class,
                })
            })
    }
}

/// One file being scanned, with what its names mean.
struct File<'scan, 'tree> {
    analyzer: &'scan Analyzer,
    path: &'scan Path,
    source: &'scan [u8],
    resolved: &'scan Resolved<'tree>,
    search: &'scan Search<'scan>,
    /// The classes of the JDK with a method that makes a table, as far as
    /// the file imports them.
    table_classes: Vec<&'static str>,
    /// The classes that the file imports by name.
    imported_classes: HashSet<&'scan str>,
}

impl<'tree> File<'_, 'tree> {
    /// The finding for `found`, where it starts, and a finding for each
    /// other name its argument can hold. A constant a call's name was read
    /// from goes into `used_constants`.
    fn finding(
        &self,
        found: &Match<'tree>,
        used_constants: &mut HashSet<VariableIndex>,
    ) -> Option<(usize, Finding, Vec<Finding>)> {
        let analyzer = self.analyzer;
        let node = found.candidate.node;
        let rule = analyzer.rules.get(found.rule)?;
        let class = rule.classes.get(found.class)?;

        let mut protocols: Vec<Protocol> = Vec::new();
        let (named, confidence): (Vec<Named>, Confidence) = match &rule.algorithm {
            AlgorithmSource::Argument { index, names } => {
                let given = placed(found.candidate.arguments, *index);
                let (texts, confidence) = self.names_given(rule, given, used_constants);
                // Two spellings of one name, such as `SHA-1` and `SHA1`,
                // are one algorithm and one finding.
                let mut named: Vec<Named> = Vec::with_capacity(texts.len());
                for written in &texts {
                    let one = analyzer.names.resolve(*names, written);
                    if !named.contains(&one) {
                        named.push(one);
                    }
                }
                (named, confidence)
            }
            AlgorithmSource::Protocol(index) => {
                let given = argument(found.candidate.arguments, *index);
                let (texts, confidence) = self.names_given(rule, given, used_constants);
                for written in &texts {
                    let one = protocol(written);
                    if !protocols.contains(&one) {
                        protocols.push(one);
                    }
                }
                (Vec::new(), confidence)
            }
            // The class itself names the algorithm.
            AlgorithmSource::Fixed(_) | AlgorithmSource::Unrated(_) => (
                analyzer
                    .rule_names
                    .get(found.rule)
                    .and_then(|named| named.fixed.clone())
                    .into_iter()
                    .collect(),
                Confidence::High,
            ),
            // The engine it is given names it; see `assemble`.
            AlgorithmSource::Engine => (Vec::new(), Confidence::High),
        };

        let symbol = match (&rule.target, found.candidate.method) {
            (Target::New, Some(_)) => format!("{}.{FACTORY_METHOD}", class.simple),
            _ => rule.symbol(class),
        };
        let mut finding = Finding::new(rule.id.clone(), rule.kind, self.location(node), confidence)
            .with_functions(rule.functions.iter().copied())
            .with_symbol(symbol)
            .with_snippet(match rule.key_bytes_argument {
                Some(index) => key_snippet(node, found.candidate.arguments, index, self.source),
                None => call_snippet(node, found.candidate.arguments, self.source),
            });
        // The size of a key is that of its bytes, whatever its name.
        if let Some(bits) = self.key_bits(rule, found.candidate.arguments) {
            finding = finding.with_material_bits(bits);
        }
        if named.is_empty() {
            if let Some(primitive) = rule.primitive {
                finding = finding.with_primitive(primitive);
            }
            let mut each = protocols
                .into_iter()
                .map(|protocol| finding.clone().with_protocol(protocol))
                .collect::<Vec<_>>()
                .into_iter();
            let first = each.next().unwrap_or(finding);
            return Some((node.start_byte(), first, each.collect()));
        }
        let mut findings = named.into_iter().map(|mut named| {
            self.configure(
                rule,
                found.candidate.arguments,
                &mut named.parameters,
                used_constants,
            );
            if let Some(digest) = self.default_digest(found) {
                named.parameters.digest = Some(digest);
            }
            if let Some(family) = self
                .analyzer
                .names
                .curve_family(&named.algorithm, &named.parameters)
            {
                named.algorithm = family.clone();
            }
            let mut one = finding.clone();
            // What the API does comes first: `Signature.getInstance` signs
            // with RSA, though RSA on its own would encrypt.
            if let Some(primitive) = rule.primitive.or(named.primitive) {
                one = one.with_primitive(primitive);
            }
            one = one
                .with_algorithm(named.algorithm)
                .with_parameters(named.parameters);
            // A `SecretKeyFactory` derives a key only where its name is
            // that of a key-derivation function, so its rule cannot say it.
            if rule.kind == FindingKind::SourceCall
                && rule.functions.is_empty()
                && one.resolved_primitive() == Some(Primitive::Kdf)
            {
                one = one.with_functions([Function::KeyDerive]);
            }
            one
        });
        let first = findings.next()?;
        Some((node.start_byte(), first, findings.collect()))
    }

    /// The digest the class of `found` hashes with by default, when the
    /// code passes no argument at all.
    fn default_digest(&self, found: &Match<'tree>) -> Option<Digest> {
        if argument(found.candidate.arguments, 0).is_some() {
            return None;
        }
        let named = self.analyzer.rule_names.get(found.rule)?;
        named.default_digest.clone()
    }

    /// The names the argument `given` of code matching `rule` can hold, and
    /// how sure they are. A constant a call's name was read from goes into
    /// `used_constants`.
    ///
    /// Each name the code can pass is one that can run. There is none when
    /// the argument is anything else, a parameter or an expression: what
    /// the call runs is then not known.
    fn names_given(
        &self,
        rule: &Rule,
        given: Option<Node<'tree>>,
        used_constants: &mut HashSet<VariableIndex>,
    ) -> (Vec<String>, Confidence) {
        let Some(values) = given.and_then(|given| self.values(given)) else {
            return (Vec::new(), Confidence::Medium);
        };
        // A key is not the use of the algorithm, so a constant only a key
        // reads is still listed.
        if rule.kind != FindingKind::KeyMaterial {
            used_constants.extend(values.constants);
        }
        // A name other code can replace is the default.
        let confidence = if values.is_open {
            Confidence::Default
        } else {
            Confidence::High
        };
        (values.texts, confidence)
    }

    /// Adds to `parameters` what the rule and the code's arguments fix: a
    /// curve, a key size, a mode, a padding.
    fn configure(
        &self,
        rule: &Rule,
        arguments: Node<'_>,
        parameters: &mut Parameters,
        used_constants: &mut HashSet<VariableIndex>,
    ) {
        if let Some(index) = rule.curve_argument
            && parameters.curve.is_none()
            && let Some(written) = self.text_argument(arguments, index, used_constants)
        {
            parameters.curve = Some(self.analyzer.names.curve(&written));
        }
        // A size the code passes wins over one the name fixes, and one it
        // passes but that cannot be read leaves the size unknown. What the
        // size is cut down from is then for the rule to say.
        if let Some(index) = rule.key_size_argument
            && let Some(given) = argument(arguments, index)
        {
            parameters.key_size = self.number(given);
            parameters.truncated_from = rule.truncated_from;
        }
        if let Some(mode) = &rule.mode {
            parameters.mode = Some(mode.clone());
        }
        if let Some(padding) = &rule.padding {
            parameters.padding = Some(padding.clone());
        }
    }

    /// Folds each match built inline as an argument with a role into the
    /// finding of the code it is passed to: `new GCMBlockCipher(new
    /// AESEngine())` is one finding, AES in GCM.
    ///
    /// - An engine gives its algorithm to a finding whose class fixes
    ///   none; where the class fixes one, it only folds in. A class that
    ///   runs a scheme over its engine takes the scheme its rule gives
    ///   the engine's family: `new IESEngine(new ECDHBasicAgreement(),
    ///   ...)` is ECIES. Over a family the rule does not list, there is
    ///   no finding for the class, and the engine keeps its own.
    /// - A digest becomes the finding's digest. One passed that cannot be
    ///   read here leaves the finding with none.
    /// - A part folds in and changes nothing.
    ///
    /// A finding that takes its algorithm from an engine not built inline
    /// is dropped: the engine is found where it is built. Its default
    /// engine stands in only when the code passes no engine at all. Over
    /// an engine built inline by a class no rule matches, the finding
    /// stays, with no algorithm, and folds in nothing else.
    fn assemble(
        &self,
        matches: &[Match<'tree>],
        by_match: &HashMap<usize, MatchIndex>,
        findings: &mut [Option<(usize, Finding)>],
        used_constants: &mut HashSet<VariableIndex>,
    ) {
        // Code nested in an argument comes after the code around it in
        // file order. Going backward, each finding is complete before the
        // one it folds into takes from it.
        for (index, found) in indexed(matches).rev() {
            let Some(rule) = self.analyzer.rules.get(found.rule) else {
                continue;
            };
            if !rule.has_roles() {
                continue;
            }
            let arguments = found.candidate.arguments;
            let held = |position: usize| {
                let given = argument(arguments, position).map(unwrapped)?;
                let inner = by_match.get(&given.id()).copied()?;
                findings
                    .get(inner.0)
                    .is_some_and(Option::is_some)
                    .then_some(inner)
            };
            let engines: Vec<MatchIndex> = rule
                .engine_arguments
                .iter()
                .filter_map(|&position| held(position))
                .collect();
            let parts: Vec<MatchIndex> = rule
                .part_arguments
                .iter()
                .filter_map(|&position| held(position))
                .collect();
            let digest = rule.digest_argument.and_then(held).and_then(|inner| {
                let (_, hash) = findings.get(inner.0)?.as_ref()?;
                Some((
                    inner,
                    hash_digest(hash.algorithm.as_ref()?, &hash.parameters)?,
                ))
            });
            let unread_digest = digest.is_none() && self.may_be_given_digest(found, rule);

            if rule.algorithm == AlgorithmSource::Engine {
                let Some((algorithm, mut parameters, confidence)) =
                    self.engine_named(found, rule, &engines, findings)
                else {
                    // An engine no rule names is reported nowhere else,
                    // whether it is built here or has folded in a finding
                    // that has no algorithm either. The finding stays, as
                    // it is: a mode on it would split the one component
                    // such findings share, and a weak digest folded into
                    // it would lose its verdict.
                    let unnamed =
                        !engines.is_empty() || self.builds_unmatched_engine(found, rule, by_match);
                    if let Some(slot) = findings.get_mut(index.0) {
                        match slot {
                            Some((_, finding)) if unnamed => {
                                finding.confidence = Confidence::Medium;
                            }
                            _ => *slot = None,
                        }
                    }
                    for inner in engines {
                        if let Some(slot) = findings.get_mut(inner.0) {
                            *slot = None;
                        }
                    }
                    continue;
                };
                let families = self
                    .analyzer
                    .rule_names
                    .get(found.rule)
                    .map_or(&[][..], |named| named.engine_families.as_slice());
                let algorithm = if families.is_empty() {
                    algorithm
                } else if let Some((_, scheme)) =
                    families.iter().find(|(family, _)| *family == algorithm)
                {
                    scheme.clone()
                } else {
                    // The rule has no scheme over this engine's family, so
                    // it cannot say what runs. The engine stays reported
                    // as it is alone, which keeps its verdict.
                    if let Some(slot) = findings.get_mut(index.0) {
                        *slot = None;
                    }
                    continue;
                };
                self.configure(rule, arguments, &mut parameters, used_constants);
                if let Some(Some((_, finding))) = findings.get_mut(index.0) {
                    finding.algorithm = Some(algorithm);
                    finding.parameters = parameters;
                    finding.confidence = confidence;
                }
            }
            if unread_digest && let Some(Some((_, finding))) = findings.get_mut(index.0) {
                finding.parameters.digest = None;
            }
            let mut folded = engines;
            folded.extend(parts);
            if let Some((inner, hash)) = digest {
                if let Some(Some((_, finding))) = findings.get_mut(index.0) {
                    finding.parameters.digest = Some(hash);
                }
                folded.push(inner);
            }
            for inner in folded {
                if let Some(slot) = findings.get_mut(inner.0) {
                    *slot = None;
                }
            }
        }
    }

    /// What names the algorithm of `found`, which takes it from an engine:
    /// the first of `engines`, the engines folding into it, or else the
    /// rule's default engine when the code passes no engine at all.
    fn engine_named(
        &self,
        found: &Match<'tree>,
        rule: &Rule,
        engines: &[MatchIndex],
        findings: &[Option<(usize, Finding)>],
    ) -> Option<(Algorithm, Parameters, Confidence)> {
        let engine = engines
            .first()
            .and_then(|&engine| findings.get(engine.0)?.as_ref());
        if let Some((_, engine)) = engine {
            return Some((
                engine.algorithm.clone()?,
                engine.parameters.clone(),
                engine.confidence,
            ));
        }
        let no_engine_given = rule
            .engine_arguments
            .iter()
            .all(|&position| argument(found.candidate.arguments, position).is_none());
        self.analyzer
            .rule_names
            .get(found.rule)
            .and_then(|named| named.default_engine.clone())
            .filter(|_| no_engine_given)
            .map(|named| (named.algorithm, named.parameters, Confidence::High))
    }

    /// Whether `found` is given an engine built inline, as `new Engine()`
    /// or `Engine.newInstance()`, by a class no rule matches.
    fn builds_unmatched_engine(
        &self,
        found: &Match<'tree>,
        rule: &Rule,
        by_match: &HashMap<usize, MatchIndex>,
    ) -> bool {
        rule.engine_arguments.iter().any(|&position| {
            argument(found.candidate.arguments, position)
                .map(unwrapped)
                .is_some_and(|given| {
                    builds_inline(given, self.source) && !by_match.contains_key(&given.id())
                })
        })
    }

    /// Adds what initializer calls set to the findings of the generators
    /// they are made on, and drops the findings that fold into them.
    ///
    /// A generator is followed through a local given that one value, in
    /// the same file. Its initializer calls must all set the same thing:
    /// where two disagree, or one passes something that cannot be read,
    /// nothing is added. `several` holds the matches whose name can be one
    /// of several or is a default. A generator among them takes nothing: a
    /// size that fits one of its algorithms may not fit another. A
    /// constructor among them gives nothing: the generator would keep one
    /// of its names and drop the others, or the mark of a default.
    fn initialize(
        &self,
        matches: &[Match<'tree>],
        by_match: &HashMap<usize, MatchIndex>,
        initializations: &[Initialization<'tree>],
        several: &HashSet<MatchIndex>,
        findings: &mut [Option<(usize, Finding)>],
    ) {
        let mut on: HashMap<VariableIndex, Vec<&Initialization<'tree>>> = HashMap::new();
        for initialization in initializations {
            if let Some(variable) = self.resolved.variable(initialization.object) {
                on.entry(variable).or_default().push(initialization);
            }
        }

        let mut folded = Vec::new();
        for (index, found) in indexed(matches) {
            if several.contains(&index) {
                continue;
            }
            let Some(initializer) = self
                .analyzer
                .rules
                .get(found.rule)
                .and_then(|rule| rule.initializer.as_deref())
            else {
                continue;
            };
            let Some(calls) = self
                .resolved
                .holder(found.candidate.node)
                .and_then(|variable| on.get(&variable))
            else {
                continue;
            };
            let Some(generator) = findings
                .get(index.0)
                .and_then(|finding| finding.as_ref())
                .and_then(|(_, finding)| finding.algorithm.clone())
            else {
                continue;
            };
            // A size on a name that is not known would split the one
            // component the unknown names share.
            if matches!(generator, Algorithm::Other(_)) {
                continue;
            }

            let settings: Vec<Setting> = calls
                .iter()
                .filter(|call| is_text(call.method, initializer, self.source))
                .map(|call| self.setting(call, &generator, by_match, several, findings))
                .collect();
            let Some(Setting::Known {
                key_size,
                curve,
                parameter_set,
                ..
            }) = settings.first()
            else {
                continue;
            };
            let agree = settings.iter().all(|other| {
                settings
                    .first()
                    .is_some_and(|first| same_setting(first, other))
            });
            if !agree {
                continue;
            }
            let (key_size, curve, set) = (*key_size, curve.clone(), parameter_set.clone());
            if let Some(Some((_, finding))) = findings.get_mut(index.0) {
                let parameters = &mut finding.parameters;
                // What the name fixes stays. A curve it fixes says the
                // size too: a size beside it would make a second asset
                // of the same algorithm.
                if parameters.key_size.is_none() && parameters.curve.is_none() {
                    parameters.key_size = key_size;
                }
                if parameters.curve.is_none() {
                    parameters.curve = curve;
                }
                if parameters.parameter_set.is_none() {
                    parameters.parameter_set = set;
                }
                // A size that picks the curve says the curve, as a name
                // that fixes one does.
                let sized = finding.algorithm.as_ref().and_then(|algorithm| {
                    self.analyzer
                        .names
                        .sized_curve(algorithm, &finding.parameters)
                        .map(str::to_owned)
                });
                if let Some(curve) = sized {
                    finding.parameters.key_size = None;
                    finding.parameters.curve = Some(curve);
                }
                let settled = finding.algorithm.as_ref().and_then(|algorithm| {
                    self.analyzer
                        .names
                        .curve_family(algorithm, &finding.parameters)
                });
                if let Some(family) = settled {
                    finding.algorithm = Some(family.clone());
                }
            }
            folded.extend(settings.iter().filter_map(|setting| match setting {
                Setting::Known { from, .. } => *from,
                Setting::Unknown => None,
            }));
        }
        for index in folded {
            if let Some(slot) = findings.get_mut(index.0) {
                *slot = None;
            }
        }
    }

    /// What one initializer call sets on a generator of `generator`.
    fn setting(
        &self,
        call: &Initialization<'tree>,
        generator: &Algorithm,
        by_match: &HashMap<usize, MatchIndex>,
        several: &HashSet<MatchIndex>,
        findings: &[Option<(usize, Finding)>],
    ) -> Setting {
        let Some(given) = argument(call.arguments, 0) else {
            return Setting::Unknown;
        };
        if let Some(bits) = self.number(given) {
            return Setting::Known {
                key_size: Some(bits),
                curve: None,
                parameter_set: None,
                from: None,
            };
        }
        // A matched constructor, passed inline or through a local.
        let made = match given.kind() {
            "object_creation_expression" => Some(given),
            "identifier" => self
                .resolved
                .variable(given)
                .filter(|&variable| {
                    self.resolved
                        .declared(variable)
                        .is_some_and(|declared| declared.kind == VariableKind::Local)
                })
                .and_then(|variable| self.resolved.value(variable, given)),
            _ => None,
        };
        let Some(index) = made.and_then(|made| by_match.get(&made.id()).copied()) else {
            return Setting::Unknown;
        };
        if several.contains(&index) {
            return Setting::Unknown;
        }
        let Some(Some((_, inner))) = findings.get(index.0) else {
            return Setting::Unknown;
        };
        let fits = inner
            .algorithm
            .as_ref()
            .is_some_and(|algorithm| same_key_family(generator, algorithm));
        let Parameters {
            key_size,
            curve,
            parameter_set,
            ..
        } = &inner.parameters;
        if !fits || (key_size.is_none() && curve.is_none() && parameter_set.is_none()) {
            return Setting::Unknown;
        }
        Setting::Known {
            key_size: *key_size,
            curve: curve.clone(),
            parameter_set: parameter_set.clone(),
            from: Some(index),
        }
    }

    /// Each constant whose value is an algorithm's name and that no
    /// matched call read, as a finding. One that only a key reads is such
    /// a constant: the call that uses the algorithm may be elsewhere.
    ///
    /// A name that also means other things, such as `EC` for a key type,
    /// is left out, as is a constant of a type with no name.
    fn name_constants(&self, used: &HashSet<VariableIndex>) -> Vec<(usize, Finding)> {
        let analyzer = self.analyzer;
        let mut findings = Vec::new();
        for (index, variable) in self.resolved.variables() {
            if variable.kind != VariableKind::Constant
                || !variable.is_string
                || used.contains(&index)
            {
                continue;
            }
            let Some(value) = variable.initializer else {
                continue;
            };
            let Some(written) = literal_text(value, self.source) else {
                continue;
            };
            let named = analyzer.names.resolve_any(&written);
            if matches!(named.algorithm, Algorithm::Other(_))
                || analyzer.names.is_ambiguous(&written)
            {
                continue;
            }
            let (Some(symbol), Some(declaration)) =
                (self.resolved.field_symbol(index), variable.declaration)
            else {
                continue;
            };
            let mut finding = Finding::new(
                analyzer.name_constant.clone(),
                FindingKind::NameConstant,
                self.location(variable.declared),
                Confidence::Low,
            )
            .with_symbol(symbol)
            .with_snippet(constant_snippet(
                declaration,
                variable.declared,
                value,
                self.source,
            ))
            .with_algorithm(named.algorithm)
            .with_parameters(named.parameters);
            if let Some(primitive) = named.primitive {
                finding = finding.with_primitive(primitive);
            }
            findings.push((variable.declared.start_byte(), finding));
        }
        findings
    }

    fn location(&self, node: Node<'_>) -> Location {
        let line = u32::try_from(node.start_position().row)
            .ok()
            .and_then(|row| row.checked_add(1))
            .and_then(LineNumber::new);
        match line {
            Some(line) => Location::new(self.path).with_line(line),
            None => Location::new(self.path),
        }
    }

    /// The text the argument at `index` fixes, when [`Self::values`]
    /// reads exactly one and it is not a default.
    fn text_argument(
        &self,
        arguments: Node<'_>,
        index: usize,
        used_constants: &mut HashSet<VariableIndex>,
    ) -> Option<String> {
        let Values {
            mut texts,
            constants,
            is_open,
        } = self.values(argument(arguments, index)?)?;
        if texts.len() != 1 || is_open {
            return None;
        }
        used_constants.extend(constants);
        texts.pop()
    }

    /// Every name `given` can hold, where the files of the tree show them.
    ///
    /// Other files, and the calls that pass a parameter its value, add names
    /// and never take one away: a read that passes a limit with what they
    /// give is done again without it. One that passes it with the constants
    /// of an enum read one by one is first done again with them together.
    fn values(&self, given: Node<'_>) -> Option<Values> {
        self.values_from(given, Sources::All, Constants::OneByOne)
            .or_else(|| {
                self.resolved
                    .has_enums()
                    .then(|| self.values_from(given, Sources::All, Constants::Together))
                    .flatten()
            })
            .or_else(|| self.values_from(given, Sources::Near, Constants::Together))
    }

    /// Every name `given` can hold, as far as `sources` show them.
    ///
    /// A name is a string literal, or what a name of this file holds: a
    /// constant, a local, a parameter or a field, with each value it can
    /// have where it is read (see `Resolved::values`). It can also be the
    /// text of a constant that another file declares. Either branch of a
    /// `?:` can be taken. A call to a method of this file gives what each
    /// of its `return`s gives, when the call is sure to run that method;
    /// what another method returns there is not followed. `null` gives no
    /// name, and neither does a method that only throws.
    ///
    /// A parameter comes in with what the calls in this file pass (see
    /// `Resolved::passed`), and where the method is read for what one call
    /// of it returns, with what that call passes. A name read through an enum
    /// or a table of this file comes in with each that it can be there (see
    /// [`Self::through_enum`] and [`Self::through_table`]).
    ///
    /// A value that cannot be read, such as what a method of another file
    /// returns, does not hide the names that can: it makes them open, as
    /// a call of another file that may pass a parameter does. Each open name
    /// is a default, which the code can pass unless something not shown here
    /// gives another. A text that cannot be a name, or a name of this file
    /// that cannot be read where it is, does hide them, except when it is what
    /// a call passes to a parameter, or an element of a table.
    ///
    /// `None` when no name can be read, or there are more than
    /// [`MAX_VALUES`].
    fn values_from(
        &self,
        given: Node<'_>,
        sources: Sources,
        constants: Constants,
    ) -> Option<Values> {
        let mut values = Values::default();
        let mut pending = vec![Pending {
            node: given,
            hops: 0,
            calls: Calls::Follow,
            among: Among::All,
            hides_none: false,
        }];
        let mut read = HashSet::new();
        let mut looked = 0_usize;
        while let Some(reading) = pending.pop() {
            looked = looked.saturating_add(1);
            if looked > MAX_VALUE_NODES {
                return None;
            }
            let node = unwrapped(reading.node);
            let calls = reading.calls;
            if sources == Sources::All
                && let Some(through) = self
                    .through_enum(node, reading, constants)
                    .or_else(|| self.through_table(node, reading))
            {
                pending.extend(values.take_in(through)?);
                continue;
            }
            // Pushed last to first, so values come in the order of the file.
            let next = match node.kind() {
                "string_literal" => {
                    match literal_text(node, self.source) {
                        Some(text) => values.add(text)?,
                        None if reading.hides_none => values.is_open = true,
                        None => return None,
                    }
                    continue;
                }
                "null_literal" => continue,
                "ternary_expression" => {
                    pending.extend(branches(node).map(|node| Pending { node, ..reading }));
                    continue;
                }
                "identifier" | "field_access" => match self.meant_in(node, sources) {
                    // Declared where it cannot be seen, or with more than
                    // one value: a value not shown here.
                    None => None,
                    Some(Meant::Text {
                        text,
                        hops: more,
                        own,
                        ..
                    }) => {
                        if reading.hops.saturating_add(more) >= MAX_VALUE_HOPS {
                            return None;
                        }
                        values.constants.extend(own);
                        values.add(text.to_string())?;
                        continue;
                    }
                    // Read here before, as a field that keeps its own value
                    // reads itself again: nothing new.
                    Some(Meant::Variable(_)) if !read.insert((node, calls)) => continue,
                    Some(Meant::Variable(variable)) => {
                        let kind = self.resolved.declared(variable)?.kind;
                        if kind == VariableKind::Constant {
                            values.constants.push(variable);
                        }
                        match self.given(variable, Pending { node, ..reading }, sources) {
                            Some((given, is_open)) => {
                                values.is_open |= is_open;
                                Some(given)
                            }
                            None if reading.hides_none => None,
                            None => return None,
                        }
                    }
                },
                "method_invocation" if calls == Calls::Follow => self
                    .resolved
                    .own_method(node, self.source, self.search, sources)
                    .map(|method| {
                        let inside = match method.body_id() {
                            Some(body) if sources == Sources::All => {
                                Calls::Inside { call: node, body }
                            }
                            _ => Calls::Stop,
                        };
                        let returned = |node| Pending {
                            node,
                            calls: inside,
                            ..reading
                        };
                        method.returns().into_iter().map(returned).collect()
                    }),
                _ => None,
            };
            let Some(next) = next else {
                values.is_open = true;
                continue;
            };
            if reading.hops >= MAX_VALUE_HOPS {
                return None;
            }
            let hops = reading.hops.saturating_add(1);
            pending.extend(next.into_iter().rev().map(|next| Pending { hops, ..next }));
        }
        (!values.texts.is_empty()).then_some(values)
    }

    /// The values that `variable` can hold where `used` reads it, and whether
    /// it can hold others.
    ///
    /// `None` for a name of this file whose values cannot be read where it
    /// is, as when it is assigned again after the read: it may hold another
    /// name of this file. The same goes for a field of an enum whose value
    /// the constant picks, when only some of the constants are written out.
    fn given<'name>(
        &self,
        variable: VariableIndex,
        used: Pending<'name>,
        sources: Sources,
    ) -> Option<(Vec<Pending<'name>>, bool)>
    where
        'tree: 'name,
    {
        let declared = self.resolved.declared(variable)?;
        let reading = self.resolved.values(variable, used.node)?;
        // What was given on another call than the one read.
        let on_another = match used.calls {
            Calls::Inside { .. } | Calls::Made { .. } => Calls::Stop,
            calls => calls,
        };
        // The constant whose object the field is read from.
        let maker = match used.calls {
            Calls::Made { constant } if self.resolved.is_field_of(variable, constant) => {
                Some(constant)
            }
            _ => None,
        };
        let calls = match declared.kind {
            VariableKind::Field if maker.is_none() => on_another,
            _ => used.calls,
        };
        let mut given: Vec<Pending<'name>> = Vec::new();
        let set = match maker {
            Some(constant) => {
                let left =
                    self.resolved
                        .left_by_making(constant, variable, reading.values, used.node);
                if used.among == Among::Some && self.is_picked_by_constant(constant, &left) {
                    return None;
                }
                left
            }
            None => reading.values,
        };
        given.extend(set.into_iter().map(|node| Pending {
            node,
            calls,
            ..used
        }));
        // A parameter that is open holds what it came in with.
        if sources == Sources::Near || declared.kind != VariableKind::Parameter || !reading.is_open
        {
            return Some((given, reading.is_open));
        }
        let passed = |node, calls| Pending {
            node,
            calls,
            hides_none: true,
            ..used
        };
        let made = match used.calls {
            Calls::Made { constant } => self.resolved.passed_making(constant, variable),
            _ => Passing::Elsewhere,
        };
        let is_open = match (used.calls, made) {
            (_, Passing::Value(value)) => {
                given.push(passed(value, used.calls));
                false
            }
            (_, Passing::Unknown) => true,
            (Calls::Inside { call, body }, _) if declared.entry_id() == Some(body) => {
                let value = self
                    .resolved
                    .passed_by(call, variable, self.source, self.search);
                given.extend(value.map(|value| passed(value, Calls::Follow)));
                value.is_none()
            }
            // Also that of a method around the one read, which another call
            // of that one may have made.
            _ => {
                let all = self.resolved.passed(variable, self.source, self.search);
                given.extend(all.values.iter().filter_map(|value| {
                    let calls = match used.calls {
                        // Setting up the object can call a method of it.
                        Calls::Made { constant } => {
                            match self.resolved.passed_for(constant, *value) {
                                PassedFor::Same => used.calls,
                                PassedFor::NotIt => return None,
                                PassedFor::Any => on_another,
                            }
                        }
                        _ => on_another,
                    };
                    Some(passed(*value, calls))
                }));
                all.is_open
            }
        };
        given.sort_by_key(|value| value.node.start_byte());
        Some((given, is_open))
    }

    /// What `node` reads through an enum of this file: `x.name()`,
    /// `x.accessor()` or `x.field`, where `x` holds a constant of the enum.
    ///
    /// `name()` gives the names of the constants that `x` can hold. A field
    /// gives what their constructors set it to, and a method with no
    /// parameters gives what it returns for them. A method is read only
    /// outside any other method read for what it returns, and neither it nor
    /// a field in an enum whose constants have bodies, which can replace the
    /// method.
    ///
    /// `None` when `node` is nothing of the kind, or what `x` holds cannot be
    /// read: it then counts as a value not shown.
    fn through_enum<'name>(
        &self,
        node: Node<'name>,
        reading: Pending<'name>,
        constants: Constants,
    ) -> Option<Through<'name>>
    where
        'tree: 'name,
    {
        if !self.resolved.has_enums() {
            return None;
        }
        let (object, member, is_call) = match node.kind() {
            "field_access" => (
                node.child_by_field_name("object")?,
                node.child_by_field_name("field")?,
                false,
            ),
            "method_invocation" => {
                let arguments = node.child_by_field_name("arguments")?;
                if argument(arguments, 0).is_some() {
                    return None;
                }
                (
                    node.child_by_field_name("object")?,
                    node.child_by_field_name("name")?,
                    true,
                )
            }
            _ => return None,
        };
        if member.kind() != "identifier" {
            return None;
        }
        let (home, held) = self.held(object, reading)?;
        let mut through = Through {
            // A constant may be in the part that did not parse.
            is_open: self.resolved.is_partial(),
            ..Through::default()
        };
        let member = text(member, self.source);
        if is_call && member == "name" {
            let constants = match &held {
                Held::Any => self.resolved.constants(home),
                Held::Only(constants) => constants,
            };
            // One more than a call can have shows that there are too many.
            through.names = constants
                .iter()
                .filter_map(|constant| constant.child_by_field_name("name"))
                .map(|name| text(name, self.source).into_owned())
                .take(MAX_VALUES.saturating_add(1))
                .collect();
            return Some(through);
        }
        if self.resolved.has_constant_bodies(home) {
            return None;
        }
        let accessor = if is_call {
            Some(self.resolved.accessor(home, &member)?)
        } else {
            None
        };
        let (objects, among, is_open) = self.objects_read(home, held, accessor, constants)?;
        through.is_open |= is_open;
        if let Some(accessor) = accessor {
            if reading.calls != Calls::Follow {
                return None;
            }
            let returns = accessor.returns();
            let read = objects.iter().flat_map(|calls| {
                let returned = |node| Pending {
                    node,
                    calls: *calls,
                    among,
                    ..reading
                };
                returns.iter().copied().map(returned)
            });
            through.next = read.take(MAX_VALUE_NODES.saturating_add(1)).collect();
        } else {
            let field = self.resolved.field_in(home, &member)?;
            let kind = self.resolved.declared(field)?.kind;
            through.constant = (kind == VariableKind::Constant).then_some(field);
            for calls in objects {
                let (given, is_open) = self.given(
                    field,
                    Pending {
                        calls,
                        among,
                        ..reading
                    },
                    Sources::All,
                )?;
                through.is_open |= is_open;
                through.next.extend(given);
            }
        }
        Some(through)
    }

    /// The objects that a field, or the method `accessor`, of the enum with
    /// the body `home` is read from: the one that each constant makes, or
    /// any. With them, which constants these are beside, and whether what one
    /// makes cannot be told, so that it may give another name.
    ///
    /// `None` when the method picks its name by the constant, and only some
    /// of the constants are written out. Which of its names it gives for
    /// these is not worked out, and the others would be wrong.
    fn objects_read<'name>(
        &self,
        home: BodyIndex,
        held: Held<'name>,
        accessor: Option<&Method<'tree>>,
        constants: Constants,
    ) -> Option<(Vec<Calls<'name>>, Among, bool)>
    where
        'tree: 'name,
    {
        let all = self.resolved.constants(home);
        let known = |constant: &Node<'_>| self.resolved.is_made_known(*constant);
        match held {
            Held::Any => {
                let is_together = constants == Constants::Together || all.len() > MAX_VALUES;
                if is_together || !all.iter().all(known) {
                    return Some((vec![Calls::Stop], Among::All, false));
                }
                let made = all.iter().copied();
                let made = made.map(|constant| Calls::Made { constant });
                Some((made.collect(), Among::All, false))
            }
            Held::Only(only) => {
                let is_some = only.len() < all.len();
                if is_some && accessor.is_some_and(|method| self.picks_by_constant(method)) {
                    return None;
                }
                let is_open = !only.iter().all(known);
                let made = only.into_iter().filter(|constant| known(constant));
                let among = if is_some { Among::Some } else { Among::All };
                let made = made.map(|constant| Calls::Made { constant });
                Some((made.collect(), among, is_open))
            }
        }
    }

    /// Whether which name `method` of an enum returns may depend on the
    /// constant it is called on. One that returns the same expression each
    /// time, and only throws or writes a message with `this`, does not.
    fn picks_by_constant(&self, method: &Method<'tree>) -> bool {
        if !self.resolved.looks_at_constant(method, self.source) {
            return false;
        }
        let mut returned = method
            .returns()
            .into_iter()
            .filter(|given| unwrapped(*given).kind() != "null_literal");
        let only = returned.next().filter(|_| returned.next().is_none());
        !only.is_some_and(|only| self.is_one_expression(only, None))
    }

    /// Whether which of `values` a field of the object that `constant` makes
    /// holds may depend on the constant, as with
    /// `this.text = old ? "MD5" : "SHA-256";`. `values` are those that the
    /// code gives the field for it.
    fn is_picked_by_constant(&self, constant: Node<'_>, values: &[Node<'tree>]) -> bool {
        let mut values = values
            .iter()
            .filter(|given| unwrapped(**given).kind() != "null_literal")
            .peekable();
        if values.peek().is_none()
            || !self
                .resolved
                .is_set_by_constant(constant, values.clone().copied(), self.source)
        {
            return false;
        }
        let only = values.next().filter(|_| values.next().is_none());
        !only.is_some_and(|only| self.is_one_expression(*only, Some(constant)))
    }

    /// Whether `given`, what a method returns or a field is given, is always
    /// the same text or field: no branch of the code picks between two. A
    /// parameter counts as what making `constant` passes for it.
    fn is_one_expression(&self, given: Node<'tree>, constant: Option<Node<'_>>) -> bool {
        let mut node = given;
        for _ in 0..MAX_VALUE_HOPS {
            node = unwrapped(node);
            let variable = match (node.kind(), self.meant(node)) {
                ("string_literal", _) | (_, Some(Meant::Text { local: None, .. })) => return true,
                (_, Some(Meant::Variable(variable))) => variable,
                // A field of what the name before it holds.
                ("field_access", None) => match node.child_by_field_name("object") {
                    Some(object) => {
                        node = object;
                        continue;
                    }
                    None => return false,
                },
                _ => return false,
            };
            let kind = self.resolved.declared(variable).map(|found| found.kind);
            if matches!(kind, Some(VariableKind::Constant | VariableKind::Field))
                || self.resolved.constant(variable).is_some()
            {
                return true;
            }
            let reading = self.resolved.values(variable, node);
            let is_as_passed = kind == Some(VariableKind::Parameter)
                && reading.as_ref().is_some_and(|read| read.values.is_empty());
            if let Some(constant) = constant.filter(|_| is_as_passed) {
                let Passing::Value(value) = self.resolved.passed_making(constant, variable) else {
                    return false;
                };
                // What the constant itself is written with is its own.
                if constant.byte_range().contains(&value.start_byte()) {
                    return true;
                }
                node = value;
                continue;
            }
            match reading.as_ref().map(|reading| reading.values.as_slice()) {
                Some([value]) => node = *value,
                _ => return false,
            }
        }
        false
    }

    /// The enum of this file whose constants `object` holds, by its body,
    /// and which of them it can hold.
    ///
    /// `object` is a constant written out, or a name declared with the type
    /// of the enum. Such a name is followed as any other:
    ///
    /// - It can hold any constant when it can hold a value that the code does
    ///   not fix: a parameter that other code can pass, a field that other
    ///   code can set, what a method returns, or an element of an array or
    ///   another collection that the code does not fix, also in a loop.
    /// - It holds the constants that the file gives it, when every value it
    ///   can hold is one written out.
    /// - Otherwise the code fixes its value where this file does not show
    ///   it, or in a way that is not followed, as with a field of another
    ///   file, `valueOf("NEW")` or a `private` field set on another object,
    ///   and it is not read: the names of all constants would take in those
    ///   that the code rules out. The same goes for an element of an array
    ///   or a list that the code writes out.
    fn held<'name>(
        &self,
        object: Node<'name>,
        used: Pending<'name>,
    ) -> Option<(BodyIndex, Held<'name>)>
    where
        'tree: 'name,
    {
        let object = unwrapped(object);
        if let Some((home, constant)) = self.enum_constant(object) {
            return Some((home, Held::Only(vec![constant])));
        }
        let Meant::Variable(variable) = self.meant(object)? else {
            return None;
        };
        let home = self
            .resolved
            .enum_held(variable, self.source, self.search)?;
        let mut only: Vec<Node<'name>> = Vec::new();
        let (mut is_any, mut is_unread) = (false, false);
        let mut seen = HashSet::new();
        let mut pending = vec![Pending {
            node: object,
            ..used
        }];
        let mut looked = 0_usize;
        while let Some(value) = pending.pop() {
            looked = looked.saturating_add(1);
            if looked > MAX_VALUE_NODES {
                return None;
            }
            let node = unwrapped(value.node);
            match node.kind() {
                "null_literal" => {}
                "ternary_expression" => {
                    pending.extend(branches(node).map(|node| Pending { node, ..value }));
                }
                "identifier" | "field_access" => {
                    if let Some((of, constant)) = self.enum_constant(node) {
                        if of != home {
                            is_unread = true;
                        } else if !only.contains(&constant) {
                            only.push(constant);
                        }
                        continue;
                    }
                    let Some(Meant::Variable(variable)) = self.meant(node) else {
                        is_unread = true;
                        continue;
                    };
                    if !seen.insert((node, value.calls)) {
                        continue;
                    }
                    if let Some(node) = self.resolved.gone_through(variable) {
                        let can_vary = self.can_vary(Pending { node, ..value });
                        is_any |= can_vary;
                        is_unread |= !can_vary;
                        continue;
                    }
                    let given = self
                        .given(variable, Pending { node, ..value }, Sources::All)
                        .filter(|_| value.hops < MAX_VALUE_HOPS);
                    let Some((given, is_open)) = given else {
                        is_unread = true;
                        continue;
                    };
                    // Not all that this file gives it may be read.
                    let is_elsewhere = self.resolved.is_set_elsewhere(variable);
                    is_any |= is_open && is_elsewhere;
                    is_unread |= is_open && !is_elsewhere;
                    let hops = value.hops.saturating_add(1);
                    pending.extend(given.into_iter().map(|next| Pending { hops, ..next }));
                }
                "method_invocation" | "array_access"
                    if self.can_vary(Pending { node, ..value })
                        || self.gives_any_constant(node, value) =>
                {
                    is_any = true;
                }
                _ => is_unread = true,
            }
        }
        if is_any {
            Some((home, Held::Any))
        } else if is_unread || only.is_empty() {
            None
        } else {
            only.sort_by_key(Node::start_byte);
            Some((home, Held::Only(only)))
        }
    }

    /// The constant of an enum of this file that a plain name or a path
    /// such as `Suite.NEW` is sure to mean, with the body of its enum.
    fn enum_constant(&self, given: Node<'_>) -> Option<(BodyIndex, Node<'tree>)> {
        let name = field_name(given)?;
        if !self.resolved.is_enum_word(&text(name, self.source)) {
            return None;
        }
        let answer = match given.kind() {
            "identifier" => self.search.field(
                &text(given, self.source),
                given.start_byte(),
                self.resolved.nearest(given),
            ),
            "field_access" if !is_on_this(given) => {
                let (types, field) = path_parts(given, self.source)?;
                let first = leftmost(given)?;
                let nearest = self.resolved.nearest(first);
                self.search
                    .field_of(&types, &field, first.start_byte(), nearest)
            }
            _ => return None,
        };
        match answer {
            Answer::Sure(Meant::Variable(variable)) => self.resolved.constant(variable),
            _ => None,
        }
    }

    /// The same as [`Self::given`], also for a field of an anonymous class.
    /// Such a field is not read for a name. It gives `None` for one that `+=`
    /// or `++` changes.
    fn given_here<'name>(
        &self,
        variable: VariableIndex,
        used: Pending<'name>,
    ) -> Option<(Vec<Pending<'name>>, bool)>
    where
        'tree: 'name,
    {
        if !self.resolved.is_in_anonymous(variable) {
            return self.given(variable, used, Sources::All);
        }
        let given = self.resolved.given_in_anonymous(variable)?.into_iter();
        let given = given.map(|node| Pending { node, ..used });
        Some((given.collect(), false))
    }

    /// Whether `given` can hold a value that the code of this file does not
    /// fix, such as what a method returns or a parameter that other code can
    /// pass. `given` is an array, another collection, an element of one, a
    /// text, or an index.
    ///
    /// Names are followed as those of an argument are. An element of an
    /// array or a list counts as that does, whatever its index, and a loop
    /// variable as what it goes through. One written out, as `{ Suite.NEW }`
    /// or `List.of(Suite.NEW)`, counts as what it is made of does, and what
    /// `valueOf` gives as the text it is passed. An object made with `new`
    /// can be a list that is filled later, so it is not fixed, and neither is
    /// `this`. What an operator such as `+` makes counts as what it is made of,
    /// and what a call gives as [`Self::made_of`] tells. Anything else is
    /// fixed: a literal, a constant, a field of another file, and a name that
    /// only this file sets, in a way that is not followed.
    fn can_vary<'name>(&self, given: Pending<'name>) -> bool
    where
        'tree: 'name,
    {
        let mut pending = vec![(given, Wanted::Value)];
        let mut seen = HashSet::new();
        let mut looked = 0_usize;
        while let Some((value, wanted)) = pending.pop() {
            looked = looked.saturating_add(1);
            if looked > MAX_VALUE_NODES || value.hops > MAX_VALUE_HOPS {
                return false;
            }
            let node = unwrapped(value.node);
            let next = |node| Pending { node, ..value };
            match (node.kind(), wanted) {
                ("ternary_expression", _) => {
                    pending.extend(branches(node).map(|node| (next(node), wanted)));
                }
                ("switch_expression", _) => match switch_results(node) {
                    Some(results) => {
                        let results = results.into_iter().map(next);
                        pending.extend(results.map(|result| (result, wanted)));
                    }
                    None => return false,
                },
                // Whatever else the name can hold tells.
                ("null_literal", _) => {}
                // `this`, or `Outer.this`: the object the code runs on.
                ("field_access", _)
                    if node
                        .child_by_field_name("field")
                        .is_some_and(|last| last.kind() == "this") =>
                {
                    return true;
                }
                ("method_invocation", _) => match self.made_of(node, value, wanted) {
                    Some(parts) => pending.extend(parts),
                    None => return true,
                },
                ("identifier" | "field_access", _) => {
                    let own = || self.own_field(node).map(Meant::Variable);
                    let variable = match self.meant(node).or_else(own) {
                        Some(Meant::Variable(variable)) => variable,
                        _ if wanted == Wanted::List => return true,
                        None if wanted == Wanted::Object && !self.is_far_field(node) => {
                            return true;
                        }
                        _ => continue,
                    };
                    if !seen.insert((node, value.calls, wanted)) {
                        continue;
                    }
                    if wanted != Wanted::List && self.resolved.constant(variable).is_some() {
                        continue;
                    }
                    let hops = value.hops.saturating_add(1);
                    if let Some(node) = self.resolved.gone_through(variable) {
                        pending.push((Pending { hops, ..next(node) }, Wanted::Value));
                        continue;
                    }
                    let Some(given) = self.fixed_to(variable, next(node), wanted) else {
                        return true;
                    };
                    let given = given.into_iter().map(|next| Pending { hops, ..next });
                    pending.extend(given.map(|next| (next, wanted)));
                }
                ("update_expression", _) => match self.own_step(node) {
                    Some(changed) => pending.push((next(changed), Wanted::Value)),
                    None => return true,
                },
                ("object_creation_expression" | "this" | "super", _) | (_, Wanted::List) => {
                    return true;
                }
                // What it gives, and what that is made from with `+=`.
                ("assignment_expression", _) => {
                    let operator = node.child_by_field_name("operator");
                    let is_plain = operator.is_some_and(|operator| operator.kind() == "=");
                    let changed = node.child_by_field_name("left").filter(|_| !is_plain);
                    let parts = node.child_by_field_name("right").into_iter().chain(changed);
                    pending.extend(parts.map(|part| (next(part), wanted)));
                }
                ("binary_expression" | "unary_expression", _) => {
                    let parts = ["right", "left", "operand"]
                        .into_iter()
                        .filter_map(|part| node.child_by_field_name(part));
                    pending.extend(parts.map(|part| (next(part), Wanted::Value)));
                }
                ("array_access", _) => {
                    let array = node.child_by_field_name("array").map(unwrapped);
                    let held = array.and_then(|array| self.variable_named(array));
                    // As with `at[0]++`, which a lambda can do and `at++` not.
                    if held.is_some_and(|held| self.resolved.has_steps(held, self.source)) {
                        return true;
                    }
                    pending.extend(array.map(|array| (next(array), Wanted::Value)));
                }
                ("array_initializer" | "array_creation_expression", Wanted::Value) => {
                    let elements = written_elements(node).into_iter().map(next);
                    pending.extend(elements.map(|element| (element, Wanted::Value)));
                }
                ("string_literal" | "class_literal", _) | (_, Wanted::Value) => {}
                (_, Wanted::Object) => return true,
            }
        }
        false
    }

    /// Whether `variable`, which holds what `given` tells where `used` reads
    /// it, can hold something else: other code can set it, or the code moves
    /// it on, as an index with `at++` in a loop. A text that is put together
    /// piece by piece there is no more fixed.
    fn is_varied(
        &self,
        variable: VariableIndex,
        used: Node<'_>,
        given: Option<&(Vec<Pending<'_>>, bool)>,
    ) -> bool {
        let is_step = |given: &Pending<'_>| self.resolved.is_step(given.node, self.source);
        let is_settled = given
            .is_some_and(|(given, is_open)| !is_open && !given.iter().any(is_step))
            && !self.resolved.is_in_step(variable, used, self.source);
        !is_settled
            && (self.resolved.is_set_unseen(variable)
                || self.resolved.is_built_up(variable, self.source))
    }

    /// The values that `variable` can hold where `used` reads it, which is
    /// looked at for `wanted`. `None` where other code can give it more, or
    /// the code moves it on.
    fn fixed_to<'name>(
        &self,
        variable: VariableIndex,
        used: Pending<'name>,
        wanted: Wanted,
    ) -> Option<Vec<Pending<'name>>>
    where
        'tree: 'name,
    {
        let given = self.given_here(variable, used);
        if self.is_varied(variable, used.node, given.as_ref()) {
            return None;
        }
        // Nothing can be asked of `null`. So where the file gives a name
        // nothing else, code that is not read does.
        let (given, is_filled) = if let Some((given, _)) = given {
            let is_null = |given: &Pending<'_>| unwrapped(given.node).kind() == "null_literal";
            let is_filled = !given.iter().all(is_null);
            (given, is_filled)
        } else {
            // Or it does so in a way that is not followed.
            let given = self.put_together(variable, used)?;
            (given, self.resolved.is_changed(variable))
        };
        (is_filled || wanted == Wanted::Value).then_some(given)
    }

    /// What `variable`, which `used` reads and [`Self::given`] does not tell
    /// of, is made of where `+=` or `++` changes it; nothing where neither
    /// does. `None` where a call that is not read can pass it more.
    fn put_together<'name>(
        &self,
        variable: VariableIndex,
        used: Pending<'name>,
    ) -> Option<Vec<Pending<'name>>>
    where
        'tree: 'name,
    {
        let Some(mut given) = self.resolved.put_together(variable) else {
            return Some(Vec::new());
        };
        let kind = self
            .resolved
            .declared(variable)
            .map(|declared| declared.kind);
        if kind == Some(VariableKind::Parameter) {
            let passed = self.resolved.passed(variable, self.source, self.search);
            if passed.is_open {
                return None;
            }
            given.extend(passed.values.iter().copied());
        }
        let given = given.into_iter().map(|node| Pending { node, ..used });
        Some(given.collect())
    }

    /// What `step`, as in `at++`, changes, when that is a variable that is known
    /// or an element of an array in one. What the code does with it tells
    /// whether it can be any; for anything else it is taken to.
    fn own_step<'name>(&self, step: Node<'name>) -> Option<Node<'name>> {
        let mut walker = step.walk();
        let mut parts = step.named_children(&mut walker);
        let changed = unwrapped(parts.find(|part| !part.is_extra())?);
        let named = if changed.kind() == "array_access" {
            unwrapped(changed.child_by_field_name("array")?)
        } else {
            changed
        };
        self.variable_named(named).map(|_| changed)
    }

    /// The number `given` fixes: an integer literal, or one held in a name
    /// of this file that can hold only that number where it is read.
    ///
    /// Unlike a name, it is not followed further: a local that holds a
    /// constant, or a call to a method, gives no number.
    fn number(&self, given: Node<'_>) -> Option<u32> {
        let given = unwrapped(given);
        if given.kind() == "decimal_integer_literal" {
            return integer(given, self.source);
        }
        let variable = self.variable_named(given)?;
        let value = self.resolved.value(variable, given)?;
        (value.kind() == "decimal_integer_literal")
            .then(|| integer(value, self.source))
            .flatten()
    }

    /// The size in bits of the key code matching `rule` builds, when the
    /// file shows how many bytes it takes: the length the code passes, or
    /// else the length of the array the bytes are in.
    ///
    /// A length passed that cannot be read gives no size: the key is then
    /// some part of the array. Neither does a length of 0, or one over
    /// [`MAX_KEY_BYTES`].
    fn key_bits(&self, rule: &Rule, arguments: Node<'_>) -> Option<u32> {
        let bytes = argument(arguments, rule.key_bytes_argument?)?;
        let length = rule
            .key_length_argument
            .and_then(|index| argument(arguments, index));
        let count = match length {
            Some(length) => self.number(length)?,
            None => self.array_length(bytes)?,
        };
        // Java refuses a key of no bytes, so a length of 0 is not a size.
        let is_key = count > 0 && usize::try_from(count).is_ok_and(|count| count <= MAX_KEY_BYTES);
        count.checked_mul(8).filter(|_| is_key)
    }

    /// How many elements the array `given` has: one made in place, as
    /// `new byte[16]` or `new byte[] {1, 2}`, or one held in a name of
    /// this file that can hold only that array where it is read.
    ///
    /// An array keeps the length it is made with, whatever is written
    /// into it later. The length is a number [`Self::number`] reads, or
    /// the count of the elements written out. As with a number, a name is
    /// not followed further. A name that also holds `null` at some point
    /// can still hold only the one array.
    fn array_length(&self, given: Node<'_>) -> Option<u32> {
        let given = unwrapped(given);
        let made = if given.kind() == "array_creation_expression" {
            given
        } else {
            let variable = self.variable_named(given)?;
            let reading = self.resolved.values(variable, given)?;
            let mut arrays = reading
                .values
                .into_iter()
                .map(unwrapped)
                .filter(|value| value.kind() != "null_literal");
            let only = arrays.next()?;
            if reading.is_open || arrays.next().is_some() {
                return None;
            }
            only
        };
        match made.kind() {
            "array_creation_expression" => match made.child_by_field_name("value") {
                Some(written) => element_count(written),
                None => self.number(length_expression(made)?),
            },
            // `byte[] key = {1, 2};`
            "array_initializer" => element_count(made),
            _ => None,
        }
    }

    /// Whether `found` is given what may be the digest it hashes with.
    ///
    /// Such a digest replaces the one the class uses by default, read or
    /// not: `new SM2Engine(digest)` does not hash with SM3. To say nothing
    /// of the hash is better than to name one the code may not use, so only
    /// a value known to be something else leaves the default.
    fn may_be_given_digest(&self, found: &Match<'tree>, rule: &Rule) -> bool {
        let given = rule
            .digest_argument
            .and_then(|position| argument(found.candidate.arguments, position));
        given.is_some_and(|given| {
            !rule
                .digest_unless
                .as_deref()
                .is_some_and(|other| self.is_of_type(given, other))
        })
    }

    /// Whether `given` is sure to be of the type with the simple name
    /// `expected`: a constant of that enum, such as `Mode.ONE`, a value cast
    /// to it, a variable or field declared as one, what a method of this
    /// file declared to return one gives, or a conditional between such.
    /// `Mode.ONE` counts where `Mode` is no type of this file: one that the
    /// file declares gives what it declares.
    ///
    /// Not known to be one, though it may be: a variable declared with
    /// `var`, a lambda parameter with no type written, a constant imported
    /// by its own name, what a method of another file returns, and a field
    /// read as `Outer.this.mode`, or through `this` where it is a record's
    /// component or is inherited.
    fn is_of_type(&self, given: Node<'_>, expected: &str) -> bool {
        let is_expected = |name: Node<'_>| is_text(name, expected, self.source);
        // A list, not recursion: parentheses and conditionals can nest as
        // deep as the file makes them.
        let mut pending = vec![given];
        while let Some(current) = pending.pop() {
            let declared = match current.kind() {
                "parenthesized_expression" => {
                    let mut walker = current.walk();
                    let Some(inner) = current
                        .named_children(&mut walker)
                        .find(|child| !child.is_extra())
                    else {
                        return false;
                    };
                    pending.push(inner);
                    continue;
                }
                "ternary_expression" => {
                    let (Some(one), Some(other)) = (
                        current.child_by_field_name("consequence"),
                        current.child_by_field_name("alternative"),
                    ) else {
                        return false;
                    };
                    pending.extend([one, other]);
                    continue;
                }
                "cast_expression" => current.child_by_field_name("type"),
                "method_invocation" => {
                    // An enum's `valueOf` gives one of its constants.
                    let is_value_of = current
                        .child_by_field_name("name")
                        .is_some_and(|name| is_text(name, "valueOf", self.source));
                    if is_value_of && self.is_on_other_type(current, expected) {
                        continue;
                    }
                    self.resolved
                        .returned_type(current, self.source, self.search)
                }
                "field_access" if self.is_on_other_type(current, expected) => continue,
                "field_access" if is_on_this(current) => {
                    this_field_type(current, self.resolved, self.source)
                }
                _ => self
                    .variable_named(current)
                    .and_then(|variable| self.resolved.declared(variable))
                    .and_then(|variable| declared_type(variable.declared)),
            };
            if !declared.and_then(last_type_name).is_some_and(is_expected) {
                return false;
            }
        }
        true
    }

    /// Whether `path`, a field read or a call, is written on a type with the
    /// simple name `expected` that this file does not declare: `Mode.ONE`
    /// or `SM2Engine.Mode.valueOf(name)`.
    ///
    /// Where the first name of the path is a variable or a type of this
    /// file, the path gives what the file declares, which may be anything.
    fn is_on_other_type(&self, path: Node<'_>, expected: &str) -> bool {
        let is_elsewhere = |first: Node<'_>| {
            self.resolved.variable(first).is_none() && !self.resolved.names_own_type(first)
        };
        owner_name(path).is_some_and(|owner| is_text(owner, expected, self.source))
            && path
                .child_by_field_name("object")
                .and_then(leftmost)
                .is_some_and(is_elsewhere)
    }

    /// The variable of this file that a plain name or a path such as
    /// `Crypto.NAME` is sure to refer to.
    fn variable_named(&self, given: Node<'_>) -> Option<VariableIndex> {
        match self.meant(given)? {
            Meant::Variable(variable) => Some(variable),
            Meant::Text { .. } => None,
        }
    }

    /// What a plain name or a path such as `Crypto.NAME` is read as.
    fn meant(&self, given: Node<'_>) -> Option<Meant> {
        let near = self.nearest_named(given);
        let answer = match given.kind() {
            "identifier" => self.search.field(
                &text(given, self.source),
                given.start_byte(),
                self.resolved.nearest(given),
            ),
            "field_access" if is_on_this(given) => return near.map(Meant::Variable),
            "field_access" => {
                let (types, field) = path_parts(given, self.source)?;
                let first = leftmost(given)?;
                let nearest = self.resolved.nearest(first);
                self.search
                    .field_of(&types, &field, first.start_byte(), nearest)
            }
            _ => return None,
        };
        let meant = match answer {
            Answer::Sure(meant) => meant,
            Answer::Unsure => return None,
            Answer::Cut => return near.map(Meant::Variable),
        };
        let is_read = match &meant {
            // An assignment is known only for the field its name means by
            // scope. So one reached by inheritance could be set where that
            // is not seen, unless it is `final`.
            Meant::Variable(variable) if near != Some(*variable) => {
                // A field of each object is not what `Type.NAME` means.
                self.resolved.is_final(*variable)
                    && (given.kind() == "identifier" || self.resolved.is_static(*variable))
            }
            Meant::Text {
                text,
                local: Some(local),
                ..
            } => self
                .resolved
                .value(*local, given)
                .and_then(|value| literal_text(unwrapped(value), self.source))
                .is_some_and(|held| *held == **text),
            Meant::Variable(_) | Meant::Text { .. } => true,
        };
        is_read.then_some(meant)
    }

    /// What a name an argument is read from holds, as far as `sources` show
    /// it. One that nothing known gives a value is noted, for a file that is
    /// not read yet may.
    fn meant_in(&self, given: Node<'_>, sources: Sources) -> Option<Meant> {
        let near = self.nearest_named(given);
        let meant = self.meant(given);
        if sources == Sources::All {
            if meant.is_none()
                && near.is_none()
                && !is_on_this(given)
                && let Some(name) = field_name(given)
            {
                self.search.seek_field(&text(name, self.source));
            }
            return meant;
        }
        let near = near?;
        let is_near = match meant? {
            Meant::Variable(variable) => variable == near,
            Meant::Text { own, local, .. } => local == Some(near) || own.contains(&near),
        };
        is_near.then_some(Meant::Variable(near))
    }

    /// The variable of this file that a name refers to by its scopes alone.
    fn nearest_named(&self, given: Node<'_>) -> Option<VariableIndex> {
        match given.kind() {
            "identifier" => self.resolved.variable(given),
            "field_access" if is_on_this(given) => self.resolved.this_field(given, self.source),
            "field_access" => {
                let (types, field) = path_parts(given, self.source)?;
                let first = leftmost(given)?;
                if self.resolved.variable(first).is_some() {
                    return None;
                }
                self.resolved.static_at_path(first, &types, &field)
            }
            _ => None,
        }
    }
}

impl Values {
    /// Adds what a read through an enum or a table gives. Gives the
    /// expressions still to read, last to first; `None` when there are then
    /// too many names, or too many hops.
    fn take_in<'tree>(
        &mut self,
        through: Through<'tree>,
    ) -> Option<impl Iterator<Item = Pending<'tree>>> {
        self.is_open |= through.is_open;
        self.constants.extend(through.constant);
        for name in through.names {
            self.add(name)?;
        }
        if through.next.iter().any(|next| next.hops >= MAX_VALUE_HOPS) {
            return None;
        }
        let next = through.next.into_iter().rev();
        Some(next.map(|next| Pending {
            hops: next.hops.saturating_add(1),
            ..next
        }))
    }

    /// Adds a name; `None` when there are then more than [`MAX_VALUES`].
    fn add(&mut self, text: String) -> Option<()> {
        if !self.texts.contains(&text) {
            self.texts.push(text);
        }
        (self.texts.len() <= MAX_VALUES).then_some(())
    }
}

/// The name of the field that `given`, a plain name or a path, ends in.
fn field_name(given: Node<'_>) -> Option<Node<'_>> {
    match given.kind() {
        "identifier" => Some(given),
        _ => given.child_by_field_name("field"),
    }
}

/// Whether two initializer calls set the same thing.
fn same_setting(left: &Setting, right: &Setting) -> bool {
    match (left, right) {
        (
            Setting::Known {
                key_size: left_size,
                curve: left_curve,
                parameter_set: left_set,
                ..
            },
            Setting::Known {
                key_size: right_size,
                curve: right_curve,
                parameter_set: right_set,
                ..
            },
        ) => left_size == right_size && left_curve == right_curve && left_set == right_set,
        _ => false,
    }
}

/// Whether what a constructor of `made` carries fits a generator of
/// `generator`: the same family, or two that share elliptic-curve keys.
fn same_key_family(generator: &Algorithm, made: &Algorithm) -> bool {
    let elliptic = |algorithm: &Algorithm| {
        matches!(
            algorithm,
            Algorithm::Ec
                | Algorithm::Ecdsa
                | Algorithm::Ecnr
                | Algorithm::Ecdh
                | Algorithm::Xdh
                | Algorithm::Ecmqv
                | Algorithm::Ecies
        )
    };
    generator == made || (elliptic(generator) && elliptic(made))
}

/// The syntax tree of `source`, unless the parser takes longer than `limit`.
fn parse(parser: &mut Parser, source: &[u8], limit: Duration) -> Result<Tree, ScanError> {
    let started = Instant::now();
    let mut is_late = false;
    // The parser asks this every few steps, and a step is short whatever
    // the source.
    let mut check = |_: &ParseState| {
        is_late = started.elapsed() >= limit;
        if is_late {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let tree = parser.parse_with_options(
        &mut |from, _| source.get(from..).unwrap_or_default(),
        None,
        Some(ParseOptions::new().progress_callback(&mut check)),
    );
    tree.ok_or(if is_late {
        ScanError::TooSlow
    } else {
        ScanError::NoTree
    })
}

/// A type the file declares, and the stretch of the file its name is in scope for.
#[derive(Debug)]
struct Declared {
    name: String,
    /// The bytes where the name means this type.
    scope: Range<usize>,
}

/// Where in one file a class is what its simple name means.
///
/// A type of that name declared in the file wins wherever it is in scope.
/// Elsewhere a single-type import decides. Without one, a class of that
/// name in the file's own package does, when a [`ClassFile`] in the same
/// directory declares it. Then an on-demand import of the class's package,
/// or of a module that has it, brings it in.
///
/// Other types declared in other files can hide the class too, and are not
/// seen here: the crate's documentation lists them.
#[derive(Debug, PartialEq, Eq)]
enum Meaning {
    /// The same answer for the whole file.
    Everywhere(bool),
    /// Everywhere but in these stretches, where a type of the same name
    /// is in scope. They are in file order and none overlaps another.
    Outside(Vec<Range<usize>>),
}

impl Meaning {
    /// Works the answer out once for a file, so that asking it for each
    /// call costs the same however many imports and types the file has.
    fn read(
        class: &ClassName,
        imports: &Imports,
        declared: &[Declared],
        beside: &HashSet<&str>,
    ) -> Self {
        let mut same_named = imports
            .single
            .iter()
            .filter(|import| {
                import
                    .rsplit_once('.')
                    .is_some_and(|(_, name)| name == class.simple)
            })
            .peekable();
        let is_imported = if same_named.peek().is_some() {
            same_named.any(|import| *import == class.full)
        } else {
            // In the class's own package, the one declared beside is it.
            let is_hidden = beside.contains(class.simple.as_str())
                && imports.package.as_ref() != Some(&class.package);
            !is_hidden && imports.on_demand.contains(&class.package)
        };
        if !is_imported {
            return Self::Everywhere(false);
        }

        let mut scopes: Vec<&Range<usize>> = declared
            .iter()
            .filter(|declared| declared.name == class.simple)
            .map(|declared| &declared.scope)
            .collect();
        // Scopes are stretches of one syntax tree, so two of them are
        // apart or one holds the other. Outermost first, an inner one
        // always follows what holds it.
        scopes.sort_by_key(|scope| (scope.start, std::cmp::Reverse(scope.end)));
        let mut outermost: Vec<Range<usize>> = Vec::new();
        for scope in scopes {
            if outermost.last().is_none_or(|last| last.end < scope.end) {
                outermost.push(scope.clone());
            }
        }
        Self::Outside(outermost)
    }

    /// Whether the name means the class at `place`.
    fn holds_at(&self, place: &Range<usize>) -> bool {
        match self {
            Self::Everywhere(answer) => *answer,
            Self::Outside(scopes) => {
                let after = scopes.partition_point(|scope| scope.start <= place.start);
                let around = after.checked_sub(1).and_then(|index| scopes.get(index));
                around.is_none_or(|scope| scope.end < place.end)
            }
        }
    }
}

/// Whether `candidate` is made on, or constructs, `class`.
fn names_class(
    candidate: &Candidate<'_>,
    class: &ClassName,
    meaning: &Meaning,
    source: &[u8],
) -> bool {
    let written = candidate.class;
    let by_simple_name = || {
        is_text(written, &class.simple, source) && meaning.holds_at(&candidate.node.byte_range())
    };
    match written.kind() {
        "identifier" | "type_identifier" => by_simple_name(),
        // `javax.crypto.Cipher.getInstance(…)`, the class written in full.
        "field_access" => is_dotted_name(written, &class.full, source),
        "scoped_type_identifier" => is_dotted_type(written, &class.full, source),
        _ => false,
    }
}

/// Whether `node` spells the dotted name `name`, such as `javax.crypto.Cipher`.
///
/// The parts are compared one at a time from the last. The expression a
/// call is made on can be most of a file, and reading it whole for each
/// call would cost the square of the file's size.
fn is_dotted_name(node: Node<'_>, name: &str, source: &[u8]) -> bool {
    let mut rest = Some(node);
    for part in name.rsplit('.') {
        let last = match rest {
            Some(node) if node.kind() == "identifier" => {
                rest = None;
                Some(node)
            }
            Some(node) if node.kind() == "field_access" => {
                rest = node.child_by_field_name("object");
                node.child_by_field_name("field")
            }
            _ => None,
        };
        if !last.is_some_and(|last| is_text(last, part, source)) {
            return false;
        }
    }
    rest.is_none()
}

/// Whether the type `node` spells the dotted name `name`, part for part
/// from the last, as [`is_dotted_name`] does for expressions.
fn is_dotted_type(node: Node<'_>, name: &str, source: &[u8]) -> bool {
    let mut rest = Some(node);
    for part in name.rsplit('.') {
        let last = match rest {
            Some(node) if node.kind() == "type_identifier" => {
                rest = None;
                Some(node)
            }
            Some(node) if node.kind() == "scoped_type_identifier" => {
                let (prefix, last) = scoped_parts(node);
                rest = prefix;
                last
            }
            _ => None,
        };
        if !last.is_some_and(|last| is_text(last, part, source)) {
            return false;
        }
    }
    rest.is_none()
}

/// The two parts of `Outer.Inner` as a type: what comes before the last
/// dot, and the name after it. Annotations on the parts are skipped.
pub(crate) fn scoped_parts(node: Node<'_>) -> (Option<Node<'_>>, Option<Node<'_>>) {
    let mut walker = node.walk();
    let parts: Vec<Node<'_>> = node
        .named_children(&mut walker)
        .filter(|child| !matches!(child.kind(), "annotation" | "marker_annotation"))
        .collect();
    match parts.as_slice() {
        [prefix, last] => (Some(*prefix), Some(*last)),
        _ => (None, None),
    }
}

/// The last name in a constructed type: `ECGenParameterSpec` in
/// `java.security.spec.ECGenParameterSpec`.
pub(crate) fn last_type_name(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "type_identifier" => Some(node),
        "scoped_type_identifier" => scoped_parts(node).1,
        _ => None,
    }
}

/// The name just before the last dot of a call or a path: `Mode` in
/// `SM2Engine.Mode.C1C3C2` and in `Mode.valueOf(name)`.
fn owner_name(node: Node<'_>) -> Option<Node<'_>> {
    let object = node.child_by_field_name("object")?;
    match object.kind() {
        "identifier" => Some(object),
        "field_access" => object.child_by_field_name("field"),
        _ => None,
    }
}

/// The type a variable is declared with, from the name it declares: of a
/// local, a field, a parameter, a loop variable or a pattern variable.
pub(crate) fn declared_type(name: Node<'_>) -> Option<Node<'_>> {
    let parent = name.parent()?;
    match parent.kind() {
        "variable_declarator" => parent.parent()?.child_by_field_name("type"),
        // `value instanceof Digest digest`
        "instanceof_expression" => parent.child_by_field_name("right"),
        // `case Digest digest ->`, and a part of a record pattern: the
        // grammar names neither part, and the type comes just before.
        "type_pattern" | "record_pattern_component" => {
            let mut before = name.prev_named_sibling();
            while let Some(comment) = before.filter(Node::is_extra) {
                before = comment.prev_named_sibling();
            }
            before
        }
        _ => parent.child_by_field_name("type"),
    }
}

/// The type the field in `access`, `this.<field>`, is declared with, when
/// the class `this` stands for declares it. A field it inherits is not
/// found.
fn this_field_type<'name, 'tree: 'name>(
    access: Node<'name>,
    resolved: &Resolved<'tree>,
    source: &[u8],
) -> Option<Node<'name>> {
    let field = access.child_by_field_name("field")?;
    let field = text(field, source);
    // The innermost class body: `this` in an anonymous class is that
    // class, and in a lambda the class around it.
    let around = resolved.nodes_around(access).map(|(node, _)| node);
    let body = around
        .filter(|node| matches!(node.kind(), "class_body" | "enum_body_declarations"))
        .last()?;
    let mut members = body.walk();
    let declaration = body
        .named_children(&mut members)
        .filter(|member| member.kind() == "field_declaration")
        .find(|member| {
            let mut declarators = member.walk();
            member
                .children_by_field_name("declarator", &mut declarators)
                .filter_map(|declarator| declarator.child_by_field_name("name"))
                .any(|name| text(name, source) == field)
        })?;
    declaration.child_by_field_name("type")
}

/// The package of one file and its imports.
#[derive(Debug, Default)]
struct Imports {
    /// The package the file says it is in.
    package: Option<String>,
    /// Every import but those of modules, `static` ones too.
    written: Vec<Import>,
    /// `import javax.crypto.Cipher;` as `javax.crypto.Cipher`. One of a
    /// `static` member is not here: no class a rule names is a member.
    single: Vec<String>,
    /// `import javax.crypto.*;` as `javax.crypto`, and the packages that
    /// the modules imported bring in.
    on_demand: Vec<String>,
}

impl Imports {
    /// The names of the classes that the file imports one by one.
    fn single_names(&self) -> impl Iterator<Item = &str> {
        let split = self.single.iter().map(|import| import.rsplit_once('.'));
        split.filter_map(|split| split.map(|(_, name)| name))
    }

    /// Whether the simple name `class` means the class of `package` by these
    /// imports, for a class that no file of the tree declares.
    fn bring_in(&self, package: &str, class: &str) -> bool {
        let mut same_named = self
            .single
            .iter()
            .filter_map(|import| import.rsplit_once('.'))
            .filter(|(_, name)| *name == class)
            .peekable();
        if same_named.peek().is_some() {
            same_named.any(|(from, _)| from == package)
        } else {
            self.on_demand.iter().any(|from| from == package)
        }
    }

    fn read(root: Node<'_>, source: &[u8], modules: &ModuleTable) -> Self {
        let mut imports = Self::default();
        let mut has_method = false;
        let mut walker = root.walk();
        for declaration in root.children(&mut walker) {
            match declaration.kind() {
                "import_declaration" | "package_declaration" => {}
                "method_declaration" => {
                    has_method = true;
                    continue;
                }
                _ => continue,
            }
            let mut is_static = false;
            let mut is_module = false;
            let mut is_on_demand = false;
            let mut name = None;
            let mut parts = declaration.walk();
            for part in declaration.children(&mut parts) {
                match part.kind() {
                    "static" => is_static = true,
                    "module" => is_module = true,
                    "asterisk" => is_on_demand = true,
                    "identifier" | "scoped_identifier" => {
                        name = Some(qualified_name(part, source));
                    }
                    _ => {}
                }
            }
            match name {
                None => {}
                Some(name) if declaration.kind() == "package_declaration" => {
                    imports.package = Some(name);
                }
                Some(name) if is_module => {
                    imports.on_demand.extend_from_slice(modules.packages(&name));
                }
                Some(name) => {
                    imports.written.push(Import {
                        path: name.as_str().into(),
                        kind: match (is_static, is_on_demand) {
                            (false, false) => ImportKind::Type,
                            (false, true) => ImportKind::OnDemand,
                            (true, false) => ImportKind::Static,
                            (true, true) => ImportKind::StaticOnDemand,
                        },
                    });
                    match (is_static, is_on_demand) {
                        (true, _) => {}
                        (false, true) => imports.on_demand.push(name),
                        (false, false) => imports.single.push(name),
                    }
                }
            }
        }
        // A compact source file, whose methods sit in no class, imports
        // `java.base` without saying so. Java gives it no package. Broken
        // code can leave a method outside its class too.
        if has_method && imports.package.is_none() && !root.has_error() {
            imports.on_demand.extend_from_slice(modules.base());
        }
        imports
    }
}

/// Finds out which calls in the file may run its own methods, and gives the
/// names to look up to read what they pass. Only an argument of `matches` is
/// ever read from that.
fn link_calls<'tree>(
    names: &mut Names<'tree>,
    matches: &[Match<'tree>],
    source: &[u8],
) -> Vec<Node<'tree>> {
    if matches.is_empty() {
        return Vec::new();
    }
    let foreign = matches.iter().map(|found| found.candidate.node.id());
    let calls = names.link_calls(foreign.collect(), source);
    let mut uses = calls.objects;
    let names = |given| value_names(given, source);
    uses.extend(calls.arguments.into_iter().flat_map(names));
    uses
}

/// Each match with its place.
fn indexed<'matches, 'tree>(
    matches: &'matches [Match<'tree>],
) -> impl DoubleEndedIterator<Item = (MatchIndex, &'matches Match<'tree>)> {
    matches
        .iter()
        .enumerate()
        .map(|(index, found)| (MatchIndex(index), found))
}

/// The argument at `index`, counted from 0. Comments between arguments
/// are named nodes too, and are not counted.
pub(crate) fn argument(arguments: Node<'_>, index: usize) -> Option<Node<'_>> {
    let mut walker = arguments.walk();
    arguments
        .named_children(&mut walker)
        .filter(|node| !node.is_extra())
        .nth(index)
}

/// The argument at `position`.
fn placed(arguments: Node<'_>, position: Position) -> Option<Node<'_>> {
    match position {
        Position::At(index) => argument(arguments, index),
        Position::Last => {
            let mut walker = arguments.walk();
            arguments
                .named_children(&mut walker)
                .filter(|node| !node.is_extra())
                .last()
        }
    }
}

/// The expression that gives the length of an array made as `new
/// byte[n]`: `n`. `None` for an array of arrays, or one made from the
/// elements written out.
fn length_expression(made: Node<'_>) -> Option<Node<'_>> {
    let mut walker = made.walk();
    let mut dimensions = made.children_by_field_name("dimensions", &mut walker);
    let only = dimensions.next().filter(|_| dimensions.next().is_none())?;
    if only.kind() != "dimensions_expr" {
        return None;
    }
    let mut walker = only.walk();
    only.named_children(&mut walker).find(|child| {
        !child.is_extra() && child.kind() != "annotation" && child.kind() != "marker_annotation"
    })
}

/// The name that has to be looked up to read the length of the array
/// `given` makes in place, as `SIZE` in `new byte[SIZE]`.
fn length_name(given: Node<'_>) -> Option<Node<'_>> {
    let made = unwrapped(given);
    if made.kind() != "array_creation_expression" {
        return None;
    }
    name_used(length_expression(made)?)
}

/// How many elements `written` lists, as 2 in `{1, 2}`; `None` past
/// [`MAX_KEY_BYTES`].
fn element_count(written: Node<'_>) -> Option<u32> {
    let mut walker = written.walk();
    // Comments are named children too, and are not elements.
    let count = written
        .named_children(&mut walker)
        .filter(|child| !child.is_extra())
        .take(MAX_KEY_BYTES.saturating_add(1))
        .count();
    u32::try_from(count).ok().filter(|_| count <= MAX_KEY_BYTES)
}

/// The expression inside any parentheses and casts around `node`:
/// `new AESEngine()` in `((BlockCipher) new AESEngine())`.
pub(crate) fn unwrapped(node: Node<'_>) -> Node<'_> {
    let mut current = node;
    loop {
        let inner = match current.kind() {
            "parenthesized_expression" => {
                let mut walker = current.walk();
                current
                    .named_children(&mut walker)
                    .find(|child| !child.is_extra())
            }
            "cast_expression" => current.child_by_field_name("value"),
            _ => None,
        };
        match inner {
            Some(inner) => current = inner,
            None => return current,
        }
    }
}

/// Whether `given` makes an object where it stands: `new Engine()`, or a
/// factory call such as `Engine.newInstance()`.
fn builds_inline(given: Node<'_>, source: &[u8]) -> bool {
    match given.kind() {
        "object_creation_expression" => true,
        "method_invocation" => {
            given.child_by_field_name("object").is_some()
                && given
                    .child_by_field_name("name")
                    .is_some_and(|name| is_text(name, FACTORY_METHOD, source))
        }
        _ => false,
    }
}

/// The two sides of the `?:` expression `ternary`, the second one first.
pub(crate) fn branches(ternary: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    ["alternative", "consequence"]
        .into_iter()
        .filter_map(move |field| ternary.child_by_field_name(field))
}

/// What `switch`, used as a value, can give, outside a `switch` inside it;
/// `None` for one too long to look through, or with another among its
/// statements, whose `yield` may be this one's.
fn switch_results(switch: Node<'_>) -> Option<Vec<Node<'_>>> {
    let mut results = Vec::new();
    let mut pending = vec![switch.child_by_field_name("body")?];
    let mut looked = 0_usize;
    while let Some(node) = pending.pop() {
        looked = looked.saturating_add(1);
        if looked > MAX_SWITCH_NODES || node.kind() == "switch_expression" {
            return None;
        }
        let mut walker = node.walk();
        let mut parts = node
            .named_children(&mut walker)
            .filter(|part| !part.is_extra() && part.kind() != "switch_label");
        match node.kind() {
            "yield_statement" => results.extend(parts.next()),
            "switch_rule" => {
                for part in parts {
                    if part.kind() == "expression_statement" {
                        let mut walker = part.walk();
                        let mut inside = part.named_children(&mut walker);
                        results.extend(inside.find(|node| !node.is_extra()));
                    } else {
                        pending.push(part);
                    }
                }
            }
            "lambda_expression" | "class_body" => {}
            _ => pending.extend(parts),
        }
    }
    Some(results)
}

/// The last argument of the call `call`.
fn last_argument(call: Node<'_>) -> Option<Node<'_>> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut walker = arguments.walk();
    arguments
        .named_children(&mut walker)
        .filter(|node| !node.is_extra())
        .last()
}

/// The methods that make a list or a set of just what they are passed, or
/// of what the collection they are passed holds, by the name of their class.
const LIST_MAKERS: [(&str, &[&str]); 7] = [
    ("Arrays", &["asList"]),
    (
        "Collections",
        &[
            "singleton",
            "singletonList",
            "unmodifiableCollection",
            "unmodifiableList",
            "unmodifiableSet",
        ],
    ),
    ("EnumSet", &["complementOf", "copyOf", "of", "range"]),
    ("ImmutableList", &["copyOf", "of"]),
    ("ImmutableSet", &["copyOf", "of"]),
    ("List", &["copyOf", "of"]),
    ("Set", &["copyOf", "of"]),
];

/// What settles which values the call `call` can give, for the few methods
/// of the JDK and of Guava whose name tells: see [`LIST_MAKERS`], `valueOf`
/// and those that give an element of a list.
fn settled_by<'tree>(call: Node<'tree>, source: &[u8]) -> Option<SettledBy<'tree>> {
    let name = text(call.child_by_field_name("name")?, source);
    if name == "valueOf" {
        return last_argument(call).map(SettledBy::Text);
    }
    let object = unwrapped(call.child_by_field_name("object")?);
    let is_element = match &*name {
        "getFirst" | "getLast" => true,
        // Without an index it is a method of some other class.
        "get" => last_argument(call).is_some(),
        _ => false,
    };
    if is_element {
        return Some(SettledBy::List(object));
    }
    let class = text(field_name(object)?, source);
    let makes_list = LIST_MAKERS
        .iter()
        .any(|(of, names)| *of == class && names.contains(&&*name));
    let arguments = call.child_by_field_name("arguments")?;
    makes_list.then(|| SettledBy::Elements(written_elements(arguments)))
}

/// The expressions written in `list`: the arguments of a call, or an array
/// that is written out, also after `new Suite[]`. One more than are looked
/// at shows that there are too many.
fn written_elements(list: Node<'_>) -> Vec<Node<'_>> {
    let written = match list.kind() {
        "array_creation_expression" => list.child_by_field_name("value"),
        _ => Some(list),
    };
    let Some(written) = written else {
        return Vec::new();
    };
    let mut walker = written.walk();
    written
        .named_children(&mut walker)
        .filter(|node| !node.is_extra())
        .take(MAX_VALUE_NODES.saturating_add(1))
        .collect()
}

/// The names in `given` that have to be looked up to read its values: a
/// name or the first part of a path such as `Crypto.NAME`, in each branch
/// of a `?:`, and the first name of what a method is called on, also inside
/// parentheses or a cast. For what can give a constant of an enum or an
/// element of a table, such as `valueOf` or `names[i]`, also those in the
/// text, the table, and the index or key.
fn value_names<'tree>(given: Node<'tree>, source: &[u8]) -> Vec<Node<'tree>> {
    let mut names = Vec::new();
    let mut pending = vec![given];
    let mut looked = 0_usize;
    while let Some(node) = pending.pop() {
        looked = looked.saturating_add(1);
        if looked > MAX_NAMED_NODES {
            break;
        }
        let node = unwrapped(node);
        match node.kind() {
            "identifier" => names.push(node),
            "field_access" => {
                let object = node.child_by_field_name("object").map(unwrapped);
                names.extend(object.and_then(leftmost));
            }
            "ternary_expression" => pending.extend(branches(node)),
            "switch_expression" => pending.extend(switch_results(node).unwrap_or_default()),
            "method_invocation" => {
                let object = node.child_by_field_name("object").map(unwrapped);
                names.extend(object.and_then(leftmost));
                let parts = tables::table_parts(node, source);
                if !parts.is_empty() {
                    pending.extend(parts);
                    continue;
                }
                match settled_by(node, source) {
                    Some(SettledBy::Elements(elements)) => pending.extend(elements),
                    Some(SettledBy::Text(text)) => pending.push(text),
                    // A plain name is noted above.
                    Some(SettledBy::List(list)) if list.kind() == "method_invocation" => {
                        pending.push(list);
                    }
                    Some(SettledBy::List(_)) => {}
                    // Such as `suites[0]` in `suites[0].id()`.
                    None => pending.extend(object.filter(|object| leftmost(*object).is_none())),
                }
            }
            "array_access" | "assignment_expression" | "binary_expression" | "unary_expression" => {
                let parts = ["array", "index", "left", "right", "operand"].into_iter();
                pending.extend(parts.filter_map(|part| node.child_by_field_name(part)));
            }
            "update_expression" => {
                let mut walker = node.walk();
                let mut parts = node.named_children(&mut walker);
                pending.extend(parts.find(|part| !part.is_extra()));
            }
            "array_initializer" | "array_creation_expression" => {
                pending.extend(written_elements(node));
            }
            _ => {}
        }
    }
    names
}

/// The name in `given` that has to be looked up to read it: the name
/// itself, or the first part of a path such as `Crypto.NAME`, also inside
/// parentheses or a cast.
fn name_used(given: Node<'_>) -> Option<Node<'_>> {
    let given = unwrapped(given);
    match given.kind() {
        "identifier" => Some(given),
        "field_access" => leftmost(given),
        _ => None,
    }
}

/// The text of a plain string literal, when it can be a name.
///
/// `None` for a text block, a literal with an escape in it, an empty
/// name, or a text too long to be a name.
pub(crate) fn literal_text(literal: Node<'_>, source: &[u8]) -> Option<String> {
    // Four bytes is the most one character takes, and two are the quotes.
    let longest = MAX_NAME_CHARS.saturating_mul(4).saturating_add(2);
    if literal.kind() != "string_literal" || literal.byte_range().len() > longest {
        return None;
    }
    let literal = text(literal, source);
    let inner = literal.strip_prefix('"')?.strip_suffix('"')?;
    // A text block still has a quote here. Decoding escapes is not worth
    // it: no algorithm name needs one.
    if inner.starts_with('"') || inner.contains('\\') {
        return None;
    }
    let name = inner.trim();
    let is_name = !name.is_empty() && name.chars().count() <= MAX_NAME_CHARS;
    is_name.then(|| name.to_owned())
}

/// The value of a decimal integer literal that fits a key size, such as
/// `2048` or `2_048`. A `long` literal is not one.
fn integer(literal: Node<'_>, source: &[u8]) -> Option<u32> {
    let written = text(literal, source);
    if written.len() > 16 || written.ends_with(['l', 'L']) {
        return None;
    }
    written.replace('_', "").parse().ok()
}

/// Whether the source text of `node` is exactly `expected`.
fn is_text(node: Node<'_>, expected: &str, source: &[u8]) -> bool {
    source.get(node.byte_range()) == Some(expected.as_bytes())
}

/// The source text of `node`; bytes that are not UTF-8 become U+FFFD.
fn text<'source>(node: Node<'_>, source: &'source [u8]) -> Cow<'source, str> {
    String::from_utf8_lossy(source.get(node.byte_range()).unwrap_or_default())
}

/// The snippet of the call or constructor `node`, up to the end of its
/// arguments. The body of an anonymous class after them is other code.
///
/// Its own arguments keep their literals: the name of an algorithm or of a
/// provider. See [`Excerpt`] for what is left out.
fn call_snippet(node: Node<'_>, arguments: Node<'_>, source: &[u8]) -> String {
    let mut excerpt = Excerpt::of_callee(node, arguments, source);
    let mut walker = arguments.walk();
    for part in arguments.children(&mut walker) {
        if excerpt.is_full() {
            break;
        }
        excerpt.add(part, Literals::Keep);
    }
    one_line(&excerpt.code)
}

/// The snippet of code that builds a key, `node`, with the bytes of the
/// key left out: `new SecretKeySpec(…, "AES")`.
///
/// The argument at `bytes`, counted from 0, can be the secret itself,
/// written as a string or an array. It stays only when it is a plain name,
/// such as `key` or `this.key`.
fn key_snippet(node: Node<'_>, arguments: Node<'_>, bytes: usize, source: &[u8]) -> String {
    let mut excerpt = Excerpt::of_callee(node, arguments, source);
    let mut walker = arguments.walk();
    let given = arguments
        .named_children(&mut walker)
        .filter(|child| !child.is_extra());
    let mut separator = "(";
    for (index, argument) in given.enumerate() {
        if excerpt.is_full() {
            break;
        }
        excerpt.push(separator);
        separator = ", ";
        if index == bytes && !is_name_or_path(argument) {
            excerpt.push("…");
        } else {
            excerpt.end = argument.start_byte();
            excerpt.add(argument, Literals::Keep);
        }
    }
    excerpt.push(if separator == "(" { "()" } else { ")" });
    one_line(&excerpt.code)
}

/// The snippet of the constant `name`, declared with the literal `value`:
/// what `declaration` says of all its constants, then this one alone.
///
/// The others can hold a secret: in `static final String ALGORITHM =
/// "AES", PASSWORD = "…";` only the first is a name.
fn constant_snippet(
    declaration: Node<'_>,
    name: Node<'_>,
    value: Node<'_>,
    source: &[u8],
) -> String {
    let mut excerpt = Excerpt::new(declaration.start_byte(), source);
    let mut walker = declaration.walk();
    for part in declaration
        .children(&mut walker)
        .take_while(|part| part.kind() != "variable_declarator")
    {
        excerpt.add(part, Literals::Hide);
    }
    excerpt.push(" ");
    excerpt.end = name.start_byte();
    excerpt.add(name, Literals::Hide);
    // A comment can stand on either side of the `=`.
    let between = name.end_byte()..value.start_byte();
    let is_plain = source.get(between).is_some_and(|between| {
        between
            .iter()
            .all(|&byte| byte == b'=' || byte.is_ascii_whitespace())
    });
    if !is_plain {
        excerpt.push(" = ");
        excerpt.end = value.start_byte();
    }
    excerpt.add(value, Literals::Keep);
    excerpt.push(";");
    one_line(&excerpt.code)
}

/// Whether the string and character literals of a part of the code stay in
/// an [`Excerpt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Literals {
    Keep,
    Hide,
}

impl Literals {
    /// What holds for `part`, a child of `node`, when `self` holds for
    /// `node`.
    ///
    /// A literal is still what the call takes inside parentheses, a cast,
    /// `"SHA" + size`, `name = "AES"` and the results of `a ? b : c` or a
    /// `switch`. Inside anything else, such as the arguments of another
    /// call, a condition or a `case` label, it is not.
    fn inside(self, node: Node<'_>, part: Node<'_>) -> Self {
        let passes = match (node.kind(), part.kind()) {
            (
                "parenthesized_expression"
                | "cast_expression"
                | "assignment_expression"
                | "expression_statement"
                | "yield_statement",
                _,
            )
            // Of the statements in a `switch`, only a rule's expression and
            // a `yield` give a result.
            | ("switch_expression", "switch_block")
            | ("switch_block", "switch_rule" | "switch_block_statement_group")
            | ("switch_rule", "expression_statement" | "block")
            | ("switch_block_statement_group", "block" | "yield_statement")
            | ("block", "yield_statement") => true,
            // Only code that does not parse has a literal as a condition.
            ("ternary_expression", _) => node.child_by_field_name("condition") != Some(part),
            ("binary_expression", _) => node
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "+"),
            _ => false,
        };
        if passes { self } else { Self::Hide }
    }
}

/// Source text for a report, without the places that can hold a secret:
/// code can write one out, and reports are passed on to others.
///
/// A string or character literal becomes `…` unless the code around it
/// keeps it, and so do the elements of an array written out and code that
/// does not parse. A comment is left out.
struct Excerpt<'source> {
    source: &'source [u8],
    code: Vec<u8>,
    /// Where the source added last ends. What lies between there and the
    /// next part added is white space.
    end: usize,
    /// How many more nodes may be looked at; none once it is cut short.
    nodes_left: usize,
}

impl<'source> Excerpt<'source> {
    /// An empty excerpt, of the source from `start` on.
    fn new(start: usize, source: &'source [u8]) -> Self {
        Self {
            source,
            code: Vec::new(),
            end: start,
            nodes_left: MAX_SNIPPET_NODES,
        }
    }

    /// The part of the call or constructor `node` before its `arguments`.
    fn of_callee(node: Node<'_>, arguments: Node<'_>, source: &'source [u8]) -> Self {
        let mut excerpt = Self::new(node.start_byte(), source);
        let mut walker = node.walk();
        for part in node
            .children(&mut walker)
            .take_while(|part| part.start_byte() < arguments.start_byte())
        {
            excerpt.add(part, Literals::Hide);
        }
        excerpt.add_source(arguments.start_byte());
        excerpt
    }

    /// Whether there is as much code as a snippet is made from.
    fn is_full(&self) -> bool {
        self.code.len() > MAX_SNIPPET_SOURCE_BYTES || self.nodes_left == 0
    }

    fn push(&mut self, text: &str) {
        self.code.extend_from_slice(text.as_bytes());
    }

    /// Adds the source up to `end`, as far as a snippet can use it and one
    /// byte more, so that longer code is still seen to be cut.
    fn add_source(&mut self, end: usize) {
        let text = self.source.get(self.end..end).unwrap_or_default();
        let most = MAX_SNIPPET_SOURCE_BYTES.saturating_add(1);
        self.code
            .extend_from_slice(text.get(..most).unwrap_or(text));
        self.end = end;
    }

    /// Adds `node`, its string and character literals as `literals` says.
    ///
    /// It goes no further than a snippet does, and ends in `…` where it
    /// runs out of nodes. It keeps its own stack, since code can nest to
    /// any depth.
    fn add(&mut self, node: Node<'_>, literals: Literals) {
        let mut pending = vec![(node, literals)];
        while let Some((node, literals)) = pending.pop() {
            if self.is_full() {
                return;
            }
            self.add_source(node.start_byte());
            let shown = match node.kind() {
                _ if node.is_error() => Some("…"),
                // A comment can part two words.
                _ if node.is_extra() => Some(" "),
                "string_literal" | "character_literal" if literals == Literals::Hide => Some("…"),
                // The second is an array in an annotation.
                "array_initializer" | "element_value_array_initializer"
                    if node.named_child_count() > 0 =>
                {
                    Some("{…}")
                }
                _ => None,
            };
            if let Some(shown) = shown {
                self.push(shown);
                self.end = node.end_byte();
            } else if node.child_count() == 0 || node.kind() == "string_literal" {
                self.add_source(node.end_byte());
            } else {
                let mut walker = node.walk();
                let parts: Vec<Node<'_>> =
                    node.children(&mut walker).take(self.nodes_left).collect();
                self.nodes_left = self.nodes_left.saturating_sub(parts.len());
                if self.nodes_left == 0 {
                    self.push("…");
                    return;
                }
                pending.extend(
                    parts
                        .into_iter()
                        .rev()
                        .map(|part| (part, literals.inside(node, part))),
                );
            }
        }
    }
}

/// Whether `node` is a name, or a path of names such as `this.key`.
fn is_name_or_path(node: Node<'_>) -> bool {
    let mut current = node;
    while current.kind() == "field_access" {
        match current.child_by_field_name("object") {
            Some(object) => current = object,
            None => return false,
        }
    }
    matches!(current.kind(), "identifier" | "this" | "super")
}

/// The start of `code` as one line of bounded length.
fn one_line(code: &[u8]) -> String {
    let end = code.len().min(MAX_SNIPPET_SOURCE_BYTES);
    let is_cut = end < code.len();
    let text = String::from_utf8_lossy(code.get(..end).unwrap_or_default());
    // The cut may fall inside a character, which then reads as U+FFFD.
    let text = if is_cut {
        text.trim_end_matches(char::REPLACEMENT_CHARACTER)
    } else {
        &text
    };

    // Words joined by single spaces, read only as far as the snippet goes.
    let mut chars = text
        .split_whitespace()
        .flat_map(|word| [" ", word])
        .skip(1)
        .flat_map(str::chars);
    let mut line: String = chars.by_ref().take(MAX_SNIPPET_CHARS).collect();
    if is_cut || chars.next().is_some() {
        line.push('…');
    }
    line
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use shorline_core::{Policy, Verdict};

    use super::*;
    use crate::scope::{MAX_ANCESTORS, MAX_DEFINITIONS, MAX_PATH_TYPES};

    fn scan(source: &str) -> Scan {
        Analyzer::new()
            .unwrap()
            .scan(
                Path::new("Sample.java"),
                source.as_bytes(),
                &ClassFiles::default(),
            )
            .unwrap()
    }

    /// The reported name and line of each finding.
    fn seen(source: &str) -> Vec<(String, u32)> {
        scan(source)
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.variant_name(),
                    finding.location.line.map_or(0, LineNumber::get),
                )
            })
            .collect()
    }

    fn named(name: &str, line: u32) -> (String, u32) {
        (name.to_owned(), line)
    }

    #[test]
    fn a_finding_carries_everything_the_rule_and_the_call_say() {
        let scan = scan(
            "import java.security.Signature;\n\
             class Signer {\n\
             \x20   Object signer() throws Exception {\n\
             \x20       return Signature.getInstance(\n\
             \x20           \"SHA256withRSA\");\n\
             \x20   }\n\
             }\n",
        );

        assert!(!scan.syntax_errors);
        let [finding] = scan.findings.as_slice() else {
            panic!("expected one finding, got {:?}", scan.findings);
        };
        assert_eq!(finding.rule_id.as_str(), "java/jca/signature");
        assert_eq!(finding.kind, FindingKind::SourceCall);
        assert_eq!(finding.algorithm, Some(Algorithm::Rsa));
        assert_eq!(finding.variant_name(), "SHA256withRSA");
        assert_eq!(finding.primitive, Some(Primitive::Signature));
        assert_eq!(
            finding.functions,
            BTreeSet::from([Function::Sign, Function::Verify])
        );
        assert_eq!(finding.symbol.as_deref(), Some("Signature.getInstance"));
        assert_eq!(finding.location.to_string(), "Sample.java:4");
        assert_eq!(finding.confidence, Confidence::High);
        assert_eq!(
            finding.snippet.as_deref(),
            Some("Signature.getInstance( \"SHA256withRSA\")")
        );
    }

    #[test]
    fn a_class_matches_through_a_single_import_an_on_demand_import_or_its_full_name() {
        let single = "import javax.crypto.Cipher;\n\
                      class A { Object a() throws Exception { return Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(single), [named("AES", 2)]);

        let on_demand = "import javax.crypto.*;\n\
                         class A { Object a() throws Exception { return Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(on_demand), [named("AES", 2)]);

        let full = "class A { Object a() throws Exception {\n\
                    return javax.crypto.Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(full), [named("AES", 2)]);

        let spaced = "class A { Object a() throws Exception {\n\
                      return javax . crypto\n    .Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(spaced), [named("AES", 2)]);
    }

    #[test]
    fn a_class_that_is_not_imported_does_not_match() {
        let source =
            "class A { Object a() throws Exception { return Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(source), []);
    }

    #[test]
    fn another_class_of_the_same_name_does_not_match() {
        // A single-type import wins over an on-demand one.
        let other_import = "import javax.crypto.*;\n\
                            import org.example.tools.Cipher;\n\
                            class A { Object a() { return Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(other_import), []);

        // So does a type the file declares.
        let declared = "import javax.crypto.*;\n\
                        class A { Object a() { return Cipher.getInstance(\"AES\"); } }\n\
                        class Cipher { static Object getInstance(String name) { return name; } }\n";
        assert_eq!(seen(declared), []);

        let nested = "import javax.crypto.*;\n\
                      class A {\n\
                      \x20   Object a() { return Mac.getInstance(\"HmacSHA256\"); }\n\
                      \x20   enum Mac { ONE; static Mac getInstance(String name) { return ONE; } }\n\
                      }\n";
        assert_eq!(seen(nested), []);

        // A local class shadows from the block it is declared in.
        let local = "import javax.crypto.*;\n\
                     class A { Object a() {\n\
                     \x20   class Mac { static Object getInstance(String name) { return name; } }\n\
                     \x20   return Mac.getInstance(\"HmacSHA256\");\n\
                     } }\n";
        assert_eq!(seen(local), []);

        let other_package = "class A { Object a() {\n\
                             return org.example.tools.Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(other_package), []);
    }

    #[test]
    fn a_module_import_brings_in_the_classes_of_its_packages() {
        let calls = "class A { void a(byte[] key) throws Exception {\n\
                     Cipher.getInstance(\"DES\");\n\
                     MessageDigest.getInstance(\"MD5\");\n\
                     new SecretKeySpec(key, \"AES\");\n\
                     new ECGenParameterSpec(\"secp256r1\");\n\
                     SSLContext.getInstance(\"TLSv1.2\");\n\
                     } }\n";
        for module in ["java.base", "java.se", "java . base"] {
            let source = format!("import module {module};\n{calls}");
            assert!(!scan(&source).syntax_errors, "{module}");
            assert_eq!(
                seen(&source)
                    .iter()
                    .map(|(_, line)| *line)
                    .collect::<Vec<_>>(),
                [3, 4, 5, 6, 7],
                "{module}"
            );
        }

        // These modules do not bring in the JCA.
        for module in ["java.sql", "java.xml.crypto", "org.example.base"] {
            let source = format!("import module {module};\n{calls}");
            assert!(!scan(&source).syntax_errors, "{module}");
            assert_eq!(seen(&source), [], "{module}");
        }
    }

    #[test]
    fn a_module_import_gives_way_to_a_single_import_and_to_a_type_of_the_file() {
        let call = "class A { Object a() { return Cipher.getInstance(\"DES\"); } }\n";
        let seen_with = |import: &str, after: &str| {
            names_seen(&format!(
                "import module java.base;\n{import}\n{call}{after}"
            ))
        };

        assert_eq!(seen_with("", ""), ["DES"]);
        assert_eq!(seen_with("import javax.crypto.Cipher;", ""), ["DES"]);
        assert_eq!(seen_with("import org.example.Cipher;", ""), [""; 0]);
        assert_eq!(seen_with("", "class Cipher {}\n"), [""; 0]);
        // A `Cipher` in that package would win, but no file here shows one.
        assert_eq!(seen_with("import org.example.*;", ""), ["DES"]);
    }

    #[test]
    fn only_a_module_import_as_java_writes_it_is_one() {
        let call = "class A { Object a() { return Cipher.getInstance(\"DES\"); } }\n";
        for import in [
            "import module java.base",
            "import static module java.base;",
            "import module java.base.*;",
        ] {
            assert!(scan(&format!("{import}\n{call}")).syntax_errors, "{import}");
        }

        // A class and a package, of a package named `module`.
        let source = format!("import module.Cipher;\nimport javax.crypto.*;\n{call}");
        assert!(!scan(&source).syntax_errors);
        assert_eq!(seen(&source), []);
        let source = format!("import module.java.base.*;\n{call}");
        assert!(!scan(&source).syntax_errors);
        assert_eq!(seen(&source), []);
    }

    #[test]
    fn a_compact_source_file_has_the_base_module_with_no_import() {
        let main = "void main() throws Exception { Cipher.getInstance(\"DES\"); }\n";
        assert_eq!(names_seen(main), ["DES"]);
        let with_class = format!("class Help {{}}\n{main}");
        assert_eq!(names_seen(&with_class), ["DES"]);
        let own = format!("{main}class Cipher {{}}\n");
        assert_eq!(seen(&own), []);

        // Java gives such a file no package.
        assert_eq!(seen(&format!("package p;\n{main}")), []);
        // A brace too many leaves a method outside its class.
        let broken = format!("class A {{ void a() {{ }} }}\n{main}}}\n");
        assert!(scan(&broken).syntax_errors);
        assert_eq!(seen(&broken), []);
        // Methods in a class are no such file.
        assert_eq!(seen(&format!("class A {{ {main} }}\n")), []);
    }

    #[test]
    fn a_class_in_a_file_beside_hides_the_import_of_a_package_or_module() {
        let analyzer = Analyzer::new().unwrap();
        let class_files: ClassFiles = [
            ("Cipher.java", "class Cipher {}"),
            ("net/Mac.java", "enum Mac { ONE }"),
            ("net/sub/Cipher.java", "class Cipher {}"),
            ("jdk/Cipher.java", "package javax.crypto; class Cipher {}"),
            ("own/Cipher.java", "package org.example; class Cipher {}"),
        ]
        .into_iter()
        .filter_map(|(path, source)| {
            analyzer.class_file(Path::new(path), || Ok(source.as_bytes().to_vec()))
        })
        .collect();
        let names = |path: &str, head: &str, class: &str| -> Vec<String> {
            let source =
                format!("{head}\nclass A {{ Object a = {class}.getInstance(\"DES\"); }}\n");
            let scan = analyzer
                .scan(Path::new(path), source.as_bytes(), &class_files)
                .unwrap();
            assert!(!scan.syntax_errors, "{source}");
            scan.findings.iter().map(Finding::variant_name).collect()
        };
        let hidden = [""; 0];

        for head in ["import javax.crypto.*;", "import module java.base;"] {
            assert_eq!(names("net/A.java", head, "Mac"), hidden, "{head}");
            assert_eq!(names("A.java", head, "Cipher"), hidden, "{head}");
            // Only a file in the same directory counts, and only for its
            // own name.
            assert_eq!(names("net/A.java", head, "Cipher"), ["DES"], "{head}");
            assert_eq!(names("other/A.java", head, "Mac"), ["DES"], "{head}");
        }

        // What names the JDK's class is not hidden.
        let single = "import javax.crypto.Mac;";
        assert_eq!(names("net/A.java", single, "Mac"), ["DES"]);
        assert_eq!(names("net/A.java", "", "javax.crypto.Mac"), ["DES"]);
        // In the package `javax.crypto`, the class beside is the JDK's.
        let jdk = "package javax.crypto;\nimport javax.crypto.*;";
        assert_eq!(names("jdk/A.java", jdk, "Cipher"), ["DES"]);
        // A class of another package is not in scope without an import.
        let own = "package org.example;\nimport javax.crypto.*;";
        assert_eq!(names("own/A.java", own, "Cipher"), hidden);
        assert_eq!(names("jdk/A.java", own, "Cipher"), ["DES"]);
        assert_eq!(
            names("own/A.java", "import javax.crypto.*;", "Cipher"),
            ["DES"]
        );
    }

    #[test]
    fn a_file_is_a_class_file_only_when_it_declares_the_class_it_is_named_after() {
        let analyzer = Analyzer::new().unwrap();
        let class_file = |path: &str, source: &str| {
            analyzer.class_file(Path::new(path), || Ok(source.as_bytes().to_vec()))
        };
        let mac = |package: Option<&str>| {
            Some(ClassFile {
                directory: PathBuf::from("net"),
                package: package.map(str::to_owned),
                class: "Mac".to_owned(),
            })
        };

        for source in [
            "class Mac {}",
            "public final class Mac {}",
            "interface Mac {}",
            "enum Mac { ONE }",
            "record Mac(String name) {}",
            "@interface Mac {}",
            "import java.util.*;\nclass Other {}\n/* here */ class Mac {}",
        ] {
            assert_eq!(class_file("net/Mac.java", source), mac(None), "{source}");
        }
        assert_eq!(
            class_file("net/Mac.java", "package org . example;\nclass Mac {}"),
            mac(Some("org.example"))
        );

        for source in [
            "",
            "/* class Mac {} */",
            "// class Mac {}",
            "class Macs {}",
            "class Other { class Mac {} }",
        ] {
            assert_eq!(class_file("net/Mac.java", source), None, "{source}");
        }
        assert_eq!(
            analyzer.class_file(Path::new("net/Mac.java"), || {
                Err(io::ErrorKind::PermissionDenied.into())
            }),
            None
        );
        // A file with any other name is not opened.
        assert_eq!(
            analyzer.class_file(Path::new("net/Macs.java"), || panic!("opened")),
            None
        );
    }

    #[test]
    fn a_full_name_matches_part_for_part() {
        let call = |object: &str| {
            format!("class A {{ Object a() {{ return {object}.getInstance(\"AES\"); }} }}\n")
        };

        assert_eq!(
            seen(&call("javax./* the JCA */crypto.Cipher")),
            [named("AES", 1)]
        );
        for other in [
            "crypto.Cipher",
            "org.example.javax.crypto.Cipher",
            "this.javax.crypto.Cipher",
            "javax.crypto.Cipher.DEFAULT",
            "javax.crypto().Cipher",
            "javax.crypt.Cipher",
            "java.crypto.Cipher",
        ] {
            assert_eq!(seen(&call(other)), [], "{other}");
        }
    }

    #[test]
    fn a_call_on_a_long_expression_that_ends_like_the_class_is_put_aside() {
        // Each call is made on everything before it. Reading that whole
        // for every call would take minutes.
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class A {{ Object a() throws Exception {{\n\
             return Cipher.getInstance(\"AES\"){}; }} }}\n",
            ".crypto.Cipher.getInstance(\"DES\")".repeat(50_000)
        );
        assert_eq!(seen(&source), [named("AES", 3)]);
    }

    #[test]
    fn many_types_of_the_same_name_each_hide_the_import_in_their_own_scope() {
        let pairs = 20_000;
        let source = format!(
            "import javax.crypto.*;\n\
             class A {{ void a() throws Exception {{\n{}}} }}\n",
            "{ class Cipher {} Cipher.getInstance(\"DES\"); { Cipher.getInstance(\"DES\"); } }\n\
             Cipher.getInstance(\"AES\");\n"
                .repeat(pairs)
        );
        let scan = scan(&source);

        assert_eq!(scan.findings.len(), pairs);
        assert!(
            scan.findings
                .iter()
                .all(|finding| finding.variant_name() == "AES")
        );
    }

    #[test]
    fn scopes_within_scopes_count_once_and_a_place_is_held_by_the_one_around_it() {
        let rules = rules::parse(crate::RULES).unwrap();
        let cipher = rules.first().unwrap().classes.first().unwrap();
        assert_eq!(cipher.simple, "Cipher");
        let imports = Imports {
            on_demand: vec!["javax.crypto".to_owned()],
            ..Imports::default()
        };
        let beside = HashSet::new();
        let declared = |name: &str, scope: Range<usize>| Declared {
            name: name.to_owned(),
            scope,
        };
        let declared = [
            declared("Cipher", 60..70),
            declared("Cipher", 20..30),
            declared("Mac", 0..100),
            declared("Cipher", 10..50),
            declared("Cipher", 10..20),
            declared("Cipher", 10..50),
        ];

        let meaning = Meaning::read(cipher, &imports, &declared, &beside);

        assert_eq!(meaning, Meaning::Outside(vec![10..50, 60..70]));
        for (place, holds) in [
            (0..10, true),
            (5..15, true),
            (10..50, false),
            (30..40, false),
            (45..55, true),
            (50..60, true),
            (60..70, false),
            (62..64, false),
            (65..75, true),
            (80..90, true),
        ] {
            assert_eq!(meaning.holds_at(&place), holds, "{place:?}");
        }
        assert_eq!(
            Meaning::read(cipher, &Imports::default(), &declared, &beside),
            Meaning::Everywhere(false)
        );

        // A single-type import of the class leaves the same stretches out.
        let single = |class: &str| Imports {
            single: vec![class.to_owned()],
            ..Imports::default()
        };
        assert_eq!(
            Meaning::read(cipher, &single("javax.crypto.Cipher"), &declared, &beside),
            meaning
        );
        assert_eq!(
            Meaning::read(
                cipher,
                &single("org.example.tools.Cipher"),
                &declared,
                &beside
            ),
            Meaning::Everywhere(false)
        );
    }

    #[test]
    fn a_type_of_the_same_name_hides_a_single_type_import_in_its_scope() {
        let source = "import javax.crypto.Mac;\n\
                      class A {\n\
                      \x20   Object a() throws Exception { return Mac.getInstance(\"HmacSHA1\"); }\n\
                      \x20   static class Ports {\n\
                      \x20       enum Mac { ONE; static Mac getInstance(String name) { return ONE; } }\n\
                      \x20       Object b() { return Mac.getInstance(\"HmacSHA256\"); }\n\
                      \x20   }\n\
                      }\n";
        assert_eq!(seen(source), [named("HMAC-SHA1", 3)]);
    }

    #[test]
    fn a_type_of_the_same_name_hides_the_import_whatever_kind_of_type_it_is() {
        for declaration in [
            "class Cipher { static Object getInstance(String name) { return name; } }",
            "interface Cipher { static Object getInstance(String name) { return name; } }",
            "enum Cipher { ONE; static Object getInstance(String name) { return name; } }",
            "record Cipher(int size) { static Object getInstance(String name) { return name; } }",
            // An annotation type has no method to call, but hides the name all the same.
            "@interface Cipher { }",
        ] {
            let source = format!(
                "import javax.crypto.*;\n\
                 class A {{\n\
                 \x20   {declaration}\n\
                 \x20   Object a() throws Exception {{ return Cipher.getInstance(\"AES\"); }}\n\
                 }}\n"
            );
            assert_eq!(seen(&source), [], "{declaration}");
        }
    }

    #[test]
    fn a_member_type_hides_the_import_before_its_declaration_too() {
        let cipher = "class Cipher { static Object getInstance(String n) { return n; } }";
        let call = "Object a() throws Exception { return Cipher.getInstance(\"AES\"); }";
        for body in [
            format!("class A {{ {call} {cipher} }}"),
            format!("interface A {{ default {call} {cipher} }}"),
            format!("@interface A {{ class Tools {{ {call} }} {cipher} }}"),
            format!("enum A {{ ONE; {call} {cipher} }}"),
            format!("record A(int size) {{ {call} {cipher} }}"),
        ] {
            let source = format!("import javax.crypto.*;\n{body}\n");
            assert_eq!(seen(&source), [], "{body}");
        }
    }

    #[test]
    fn a_local_type_hides_the_import_only_from_its_declaration_on() {
        let source = "import javax.crypto.*;\n\
                      class A {\n\
                      \x20   Object a() throws Exception {\n\
                      \x20       Object first = Cipher.getInstance(\"AES\");\n\
                      \x20       record Cipher(int size) {\n\
                      \x20           static Object getInstance(String n) { return n; }\n\
                      \x20           Object self() { return Cipher.getInstance(\"DES\"); }\n\
                      \x20       }\n\
                      \x20       { Cipher.getInstance(\"DES\"); }\n\
                      \x20       return Cipher.getInstance(\"DES\");\n\
                      \x20   }\n\
                      \x20   Object b() throws Exception { return Cipher.getInstance(\"AES\"); }\n\
                      }\n";
        assert_eq!(seen(source), [named("AES", 4), named("AES", 12)]);
    }

    #[test]
    fn a_call_matches_only_the_rule_for_its_own_method() {
        let rules = r#"
            [[call]]
            id = "test/cipher"
            classes = ["javax.crypto.Cipher"]
            method = "getInstance"
            algorithm_argument = 0
            names = "transformation"

            [[call]]
            id = "test/mac"
            classes = ["javax.crypto.Mac"]
            method = "create"
            algorithm_argument = 0
            names = "plain"
        "#;
        let analyzer = Analyzer::with_tables(rules, crate::NAMES).unwrap();
        let source = "import javax.crypto.*;\n\
                      class A { void a() throws Exception {\n\
                      \x20   Cipher.create(\"AES\");\n\
                      \x20   Mac.getInstance(\"HmacSHA1\");\n\
                      \x20   Mac.create(\"HmacSHA256\");\n\
                      \x20   Cipher.getInstance(\"DES\");\n\
                      } }\n";
        let scan = analyzer
            .scan(
                Path::new("Sample.java"),
                source.as_bytes(),
                &ClassFiles::default(),
            )
            .unwrap();

        let found: Vec<(&str, String)> = scan
            .findings
            .iter()
            .map(|finding| (finding.rule_id.as_str(), finding.variant_name()))
            .collect();
        assert_eq!(
            found,
            [
                ("test/mac", "HMAC-SHA256".to_owned()),
                ("test/cipher", "DES".to_owned())
            ]
        );
    }

    #[test]
    fn a_type_declared_out_of_scope_does_not_hide_the_import() {
        // `Mac` is a member of `Ports`, so the name means it only inside `Ports`.
        let source = "import javax.crypto.*;\n\
                      class A {\n\
                      \x20   Object a() throws Exception { return Mac.getInstance(\"HmacSHA256\"); }\n\
                      \x20   static class Ports {\n\
                      \x20       enum Mac { ONE; static Mac getInstance(String name) { return ONE; } }\n\
                      \x20       Object b() { return Mac.getInstance(\"HmacSHA1\"); }\n\
                      \x20   }\n\
                      \x20   Object c() {\n\
                      \x20       { class Cipher {} }\n\
                      \x20       return null;\n\
                      \x20   }\n\
                      \x20   Object d() throws Exception { return Cipher.getInstance(\"AES\"); }\n\
                      }\n";
        assert_eq!(seen(source), [named("HMAC-SHA256", 3), named("AES", 12)]);
    }

    #[test]
    fn an_enum_member_type_is_in_scope_for_the_enums_constants() {
        let source = "import javax.crypto.*;\n\
                      enum Port {\n\
                      \x20   WIRED(Mac.getInstance(\"HmacSHA256\"));\n\
                      \x20   Port(Object mac) {}\n\
                      \x20   static class Mac { static Object getInstance(String name) { return name; } }\n\
                      }\n";
        assert_eq!(seen(source), []);
    }

    #[test]
    fn a_static_import_does_not_bring_in_the_class() {
        let source = "import static javax.crypto.Cipher.getInstance;\n\
                      import static javax.crypto.Cipher.*;\n\
                      class A {\n\
                      \x20   Object a() throws Exception { return getInstance(\"AES\"); }\n\
                      \x20   Object b() throws Exception { return Cipher.getInstance(\"AES\"); }\n\
                      }\n";
        assert_eq!(seen(source), []);
    }

    #[test]
    fn other_methods_and_instance_calls_do_not_match() {
        let source = "import javax.crypto.Cipher;\n\
                      class A {\n\
                      \x20   Object a(Cipher cipher) throws Exception {\n\
                      \x20       cipher.getInstance(\"AES\");\n\
                      \x20       Cipher.getMaxAllowedKeyLength(\"AES\");\n\
                      \x20       return this.cipher.getInstance(\"AES\");\n\
                      \x20   }\n\
                      }\n";
        assert_eq!(seen(source), []);
    }

    #[test]
    fn an_argument_that_is_not_a_name_the_file_fixes_leaves_the_algorithm_unknown() {
        let source = "import javax.crypto.Cipher;\n\
                      class A {\n\
                      \x20   static final String NAME = \"AES\";\n\
                      \x20   void a(String chosen) throws Exception {\n\
                      \x20       Cipher.getInstance(chosen);\n\
                      \x20       Cipher.getInstance(Other.NAME);\n\
                      \x20       Cipher.getInstance(\"AES\" + \"/GCM/NoPadding\");\n\
                      \x20       Cipher.getInstance(\"\"\"\n            AES\"\"\");\n\
                      \x20       Cipher.getInstance(\"A\\u0045S\");\n\
                      \x20       Cipher.getInstance(\"\");\n\
                      \x20       Cipher.getInstance();\n\
                      \x20   }\n\
                      }\n";
        let scan = scan(source);

        // The constant no call read is reported on its own.
        let (constants, calls): (Vec<&Finding>, Vec<&Finding>) = scan
            .findings
            .iter()
            .partition(|finding| finding.kind == FindingKind::NameConstant);
        assert_eq!(constants.len(), 1, "{constants:?}");
        assert_eq!(calls.len(), 7, "{calls:?}");
        for finding in calls {
            assert_eq!(finding.algorithm, None, "{finding:?}");
            assert_eq!(finding.confidence, Confidence::Medium, "{finding:?}");
            assert_eq!(finding.rule_id.as_str(), "java/jca/cipher");
            assert_eq!(finding.symbol.as_deref(), Some("Cipher.getInstance"));
        }
    }

    #[test]
    fn a_literal_too_long_to_be_a_name_leaves_the_algorithm_unknown() {
        let call = |length: usize| {
            format!(
                "import javax.crypto.Mac;
                 class A {{ void a() throws Exception {{ Mac.getInstance(\"{}\"); }} }}
",
                "x".repeat(length)
            )
        };

        let longest = scan(&call(MAX_NAME_CHARS));
        assert_eq!(
            longest.findings[0].algorithm,
            Some(Algorithm::Other("X".repeat(MAX_NAME_CHARS)))
        );
        let longer = scan(&call(MAX_NAME_CHARS + 1));
        assert_eq!(longer.findings[0].algorithm, None);
        assert_eq!(longer.findings[0].confidence, Confidence::Medium);
    }

    #[test]
    fn one_analyzer_can_serve_several_threads() {
        fn shared<T: Send + Sync>() {}
        shared::<Analyzer>();
    }

    #[test]
    fn a_comment_before_the_argument_is_not_the_argument() {
        let source = "import javax.crypto.Cipher;\n\
                      class A { void a() throws Exception {\n\
                      \x20   Cipher.getInstance(/* provider default */ \"AES\", \"BC\");\n\
                      \x20   Cipher.getInstance( // the transformation\n        \"DES\");\n\
                      } }\n";
        assert_eq!(seen(source), [named("AES", 3), named("DES", 4)]);
    }

    #[test]
    fn findings_come_in_the_order_of_the_file() {
        let source = "import java.security.*;\n\
                      import javax.crypto.*;\n\
                      class A { void a() throws Exception {\n\
                      \x20   MessageDigest.getInstance(\"SHA-256\"); Mac.getInstance(\"HmacSHA1\");\n\
                      \x20   KeyPairGenerator.getInstance(\"EC\");\n\
                      } }\n";
        assert_eq!(
            seen(source),
            [named("SHA-256", 4), named("HMAC-SHA1", 4), named("EC", 5)]
        );
    }

    #[test]
    fn a_file_with_a_syntax_error_is_scanned_as_far_as_it_parses() {
        let source = "import javax.crypto.Cipher;\n\
                      class A {\n\
                      \x20   void a() throws Exception { Cipher.getInstance(\"AES\"); }\n\
                      \x20   void b( { }\n\
                      }\n";
        let scan = scan(source);

        assert!(scan.syntax_errors);
        assert_eq!(scan.findings.len(), 1, "{:?}", scan.findings);
    }

    #[test]
    fn bytes_that_are_not_text_do_not_stop_a_scan() {
        let mut source = b"import javax.crypto.Cipher;\nclass A { String s = \"".to_vec();
        source.extend_from_slice(&[0xff, 0xfe, 0x00]);
        source.extend_from_slice(
            b"\"; void a() throws Exception { Cipher.getInstance(\"AES\"); } }\n",
        );
        let scan = Analyzer::new()
            .unwrap()
            .scan(Path::new("Sample.java"), &source, &ClassFiles::default())
            .unwrap();

        assert_eq!(scan.findings.len(), 1, "{:?}", scan.findings);
    }

    #[test]
    fn a_long_call_is_cut_to_a_bounded_snippet() {
        let padding = "x".repeat(400);
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class A {{ void a() throws Exception {{ Cipher.getInstance(\"AES\", \"{padding}\"); }} }}\n"
        );
        let scan = scan(&source);

        let snippet = scan.findings[0].snippet.as_deref().unwrap();
        assert_eq!(snippet.chars().count(), MAX_SNIPPET_CHARS + 1);
        assert!(snippet.ends_with('…'), "{snippet}");
    }

    #[test]
    fn a_call_of_exactly_the_longest_snippet_is_kept_whole() {
        let call = |length: usize| {
            let call = format!("Cipher.getInstance(\"AES\", \"{}\")", "x".repeat(length));
            let source = format!(
                "import javax.crypto.Cipher;\n\
                 class A {{ void a() throws Exception {{ {call}; }} }}\n"
            );
            (call, scan(&source).findings[0].snippet.clone().unwrap())
        };
        // The rest of the call is 29 characters.
        let fill = MAX_SNIPPET_CHARS - 29;

        let (whole, snippet) = call(fill);
        assert_eq!(whole.chars().count(), MAX_SNIPPET_CHARS);
        assert_eq!(snippet, whole);

        let (longer, snippet) = call(fill + 1);
        let kept: String = longer.chars().take(MAX_SNIPPET_CHARS).collect();
        assert_eq!(snippet, format!("{kept}…"));
    }

    #[test]
    fn a_call_is_found_at_any_depth_of_nesting() {
        // Deep enough that a tree-sitter query reports nothing.
        let depth = 100_000;
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class A {{ Object a() throws Exception {{ return {}Cipher.getInstance(\"AES\"){}; }} }}\n",
            "(".repeat(depth),
            ")".repeat(depth)
        );
        assert_eq!(seen(&source), [named("AES", 2)]);
    }

    #[test]
    fn a_call_is_found_at_the_start_and_the_end_of_a_long_chain() {
        // Long enough that a tree-sitter query takes minutes.
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class A {{ Object a() throws Exception {{\n\
             return Cipher.getInstance(\"AES\"){}\n\
             .equals(Cipher.getInstance(\"DES\")); }} }}\n",
            ".toString()".repeat(100_000)
        );
        assert_eq!(seen(&source), [named("AES", 3), named("DES", 4)]);
    }

    #[test]
    fn calls_nested_in_each_others_arguments_are_all_found_in_order() {
        let depth = 2_000;
        let source = format!(
            "import java.security.MessageDigest;\n\
             class A {{ Object a() throws Exception {{ return {}null{}; }} }}\n",
            "MessageDigest.getInstance(\"SHA-256\", ".repeat(depth),
            ")".repeat(depth)
        );
        let scan = scan(&source);

        assert_eq!(scan.findings.len(), depth);
        assert!(
            scan.findings.iter().all(|finding| {
                finding.variant_name() == "SHA-256" && finding.snippet.is_some()
            })
        );
    }

    #[test]
    fn a_snippet_is_made_from_a_bounded_stretch_of_source() {
        // Mostly white space: short once collapsed, but cut all the same.
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class A {{ void a() throws Exception {{ Cipher.getInstance(\"AES\",{}\"BC\"); }} }}\n",
            " ".repeat(MAX_SNIPPET_SOURCE_BYTES)
        );
        let scan = scan(&source);

        assert_eq!(
            scan.findings[0].snippet.as_deref(),
            Some("Cipher.getInstance(\"AES\",…")
        );
        assert_eq!(scan.findings[0].variant_name(), "AES");
    }

    #[test]
    fn a_snippet_cut_inside_a_character_ends_before_it() {
        // The call's text up to the two-byte character is one byte short
        // of the most a snippet is made from.
        let start = "Cipher.getInstance(\"AES\",";
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class A {{ void a() throws Exception {{ {start}{}\"é\"); }} }}\n",
            " ".repeat(MAX_SNIPPET_SOURCE_BYTES - start.len() - 2)
        );
        let scan = scan(&source);

        assert_eq!(
            scan.findings[0].snippet.as_deref(),
            Some("Cipher.getInstance(\"AES\", \"…")
        );
    }

    #[test]
    fn the_rules_that_ship_load_in_the_order_of_their_table() {
        let analyzer = Analyzer::new().unwrap();
        let ids: Vec<&str> = analyzer.rule_ids().map(RuleId::as_str).collect();
        // The calls of both tables, then the constructors of both.
        assert_eq!(
            ids.get(..28),
            Some(
                &[
                    "java/jca/cipher",
                    "java/jca/signature",
                    "java/jca/key-pair-generator",
                    "java/jca/key-agreement",
                    "java/jca/key-factory",
                    "java/jca/secret-key-factory",
                    "java/jca/message-digest",
                    "java/jca/mac",
                    "java/jca/key-generator",
                    "java/jca/kem",
                    "java/jca/kdf",
                    "java/jca/algorithm-parameters",
                    "java/jca/algorithm-parameter-generator",
                    "java/jsse/ssl-context",
                    "java/bc/custom-named-curves",
                    "java/bc/sec-named-curves",
                    "java/bc/nist-named-curves",
                    "java/bc/ec-named-curve-table",
                    "java/bc/jce-ec-named-curve-table",
                    "java/bc/jce-ec-gost-named-curve-table",
                    "java/bc/x962-named-curves",
                    "java/bc/teletrust-named-curves",
                    "java/bc/anssi-named-curves",
                    "java/bc/gm-named-curves",
                    "java/bc/gost-named-curves",
                    "java/bc/gost-named-curves-by-name",
                    "java/bc/ec-util-named-curve",
                    "java/bc/ed25519-sign",
                ][..]
            )
        );
        let last_call = ids.iter().position(|id| id.ends_with("shake256")).unwrap();
        assert_eq!(
            ids.get(last_call..last_call + 5),
            Some(
                &[
                    "java/bc/digest-factory-shake256",
                    "java/jca/ec-gen-parameter-spec",
                    "java/jca/named-parameter-spec",
                    "java/jca/secret-key-spec",
                    "java/bc/rsa-engine",
                ][..]
            )
        );
        assert_eq!(
            ids.get(ids.len().saturating_sub(2)..),
            Some(&["java/bc/blake2s-digest", "java/name-constant"][..])
        );
        assert_eq!(ids.len(), 204);
    }

    /// The reported name of each finding, with how sure it is and what kind it is.
    fn found(source: &str) -> Vec<(String, Confidence, FindingKind)> {
        scan(source)
            .findings
            .iter()
            .map(|finding| (finding.variant_name(), finding.confidence, finding.kind))
            .collect()
    }

    /// The reported name of each finding.
    fn names_seen(source: &str) -> Vec<String> {
        scan(source)
            .findings
            .iter()
            .map(Finding::variant_name)
            .collect()
    }

    #[test]
    fn a_name_the_file_fixes_reads_like_a_literal() {
        let source = r#"import javax.crypto.Cipher;
interface Names { String WRAP = "AESWrap"; }
class A {
    static final String NAME = "AES/GCM/NoPadding";
    static class Inner { static final String SHORT = "DES"; }
    void a() throws Exception {
        Cipher.getInstance(NAME);
        Cipher.getInstance(A.NAME);
        Cipher.getInstance(Inner.SHORT);
        Cipher.getInstance(A.Inner.SHORT);
        Cipher.getInstance(Names.WRAP);
        Cipher.getInstance(LATER);
        String local = "RC4";
        Cipher.getInstance(local);
        String assigned;
        assigned = "DES";
        Cipher.getInstance(assigned);
    }
    static final String LATER = "ChaCha20";
}
"#;
        assert_eq!(
            seen(source),
            [
                named("AES-GCM", 7),
                named("AES-GCM", 8),
                named("DES", 9),
                named("DES", 10),
                named("AES-KW", 11),
                named("ChaCha20", 12),
                named("RC4", 14),
                named("DES", 17),
            ]
        );
        // Every constant was read by a call, so none is reported on its own.
        for (name, confidence, kind) in found(source) {
            assert_eq!(confidence, Confidence::High, "{name}");
            assert_eq!(kind, FindingKind::SourceCall, "{name}");
        }
    }

    #[test]
    fn a_nearer_declaration_of_the_name_hides_the_constant() {
        let source = r#"import javax.crypto.Cipher;
import java.util.List;
import java.util.function.Consumer;
class A {
    static final String NAME = "AES";
    void parameter(String NAME) throws Exception { Cipher.getInstance(NAME); }
    void local() throws Exception { String NAME = pick(); Cipher.getInstance(NAME); }
    void lambda() { Consumer<String> use = NAME -> Cipher.getInstance(NAME); }
    void typed() { Consumer<String> use = (String NAME) -> Cipher.getInstance(NAME); }
    void loop(List<String> all) throws Exception { for (String NAME : all) Cipher.getInstance(NAME); }
    void pattern(Object o) throws Exception { if (o instanceof String NAME) Cipher.getInstance(NAME); }
    void caught() { try { pick(); } catch (Exception NAME) { Cipher.getInstance(NAME); } }
    void resource() throws Exception { try (var NAME = open()) { Cipher.getInstance(NAME); } }
    void varargs(String... NAME) throws Exception { Cipher.getInstance(NAME); }
    static class Inner {
        static final String NAME = "DES";
        void inner() throws Exception { Cipher.getInstance(NAME); }
    }
    void anonymous() {
        new Object() {
            final String NAME = pick();
            void use() throws Exception { Cipher.getInstance(NAME); }
        };
    }
    void before() throws Exception { Cipher.getInstance(NAME); String NAME = "RC4"; }
    void after() throws Exception { { String NAME = "RC4"; } Cipher.getInstance(NAME); }
}
"#;
        assert_eq!(
            names_seen(source),
            [
                "unknown", "unknown", "unknown", "unknown", "unknown", "unknown", "unknown",
                "unknown", "unknown", "DES", "unknown", "AES", "AES",
            ]
        );
    }

    #[test]
    fn a_name_whose_value_can_change_or_is_not_known_is_not_read() {
        let source = r#"import javax.crypto.Cipher;
class Other { static final String NAME = "AES"; }
class A {
    static final String COMPUTED = "AES".trim();
    static final String JOINED = "AES" + "/GCM/NoPadding";
    void grown() throws Exception { String name = "AES"; name += "/GCM/NoPadding"; Cipher.getInstance(name); }
    void late() throws Exception { String name; Cipher.getInstance(name); name = "AES"; }
    void compounded() throws Exception { String name; name += "AES"; Cipher.getInstance(name); }
    void fields() throws Exception {
        Cipher.getInstance(COMPUTED);
        Cipher.getInstance(JOINED);
        Cipher.getInstance(Elsewhere.NAME);
    }
    void shadowedType() throws Exception { String Other = ""; Cipher.getInstance(Other.NAME); }
}
"#;
        let unknown: Vec<(String, Confidence, FindingKind)> = found(source)
            .into_iter()
            .filter(|(_, _, kind)| *kind == FindingKind::SourceCall)
            .collect();
        assert_eq!(unknown.len(), 7, "{unknown:?}");
        for (name, confidence, _) in unknown {
            assert_eq!(name, "unknown");
            assert_eq!(confidence, Confidence::Medium);
        }
    }

    #[test]
    fn a_name_given_several_values_gives_a_finding_for_each() {
        let source = r#"import java.security.MessageDigest;
import javax.crypto.Cipher;
class A {
    static final String LEGACY = "DES";
    void twice() throws Exception { String name = "AES"; name = "DES"; Cipher.getInstance(name); }
    void branches(boolean b) throws Exception {
        String name;
        if (b) { name = "AES"; } else { name = LEGACY; }
        Cipher.getInstance(name);
    }
    void cases(int k) throws Exception {
        String digest;
        switch (k) {
            case 1: digest = "SHA-1"; break;
            case 2: digest = "SHA-256"; break;
            default: throw new IllegalArgumentException();
        }
        MessageDigest.getInstance(digest);
    }
    void conditional(boolean old) throws Exception {
        MessageDigest.getInstance(old ? "MD5" : "SHA-256");
        MessageDigest.getInstance(old ? null : "SHA-512");
        MessageDigest.getInstance(old ? "SHA-512" : "SHA-512");
    }
    void through() throws Exception {
        String first = old() ? "MD5" : LEGACY_DIGEST;
        String second = first;
        MessageDigest.getInstance(second);
    }
    void replaced(boolean b) throws Exception {
        String name = "RC4";
        if (b) { name = "DES"; }
        name = "AES";
        Cipher.getInstance(name);
    }
    static final String LEGACY_DIGEST = "SHA-1";
    static boolean old() { return false; }
}
"#;
        assert_eq!(
            names_seen(source),
            [
                "DES", "AES", "DES", "SHA-1", "SHA-256", "MD5", "SHA-256", "SHA-512", "SHA-512",
                "MD5", "SHA-1", "AES",
            ]
        );
    }

    #[test]
    fn a_case_that_falls_into_another_takes_its_value() {
        let source = r#"import java.security.MessageDigest;
class A {
    void fallsThrough(int k) throws Exception {
        String d;
        switch (k) {
            case 1: d = "MD5";
            case 2: d = "SHA-256"; break;
            default: d = "SHA-512";
        }
        MessageDigest.getInstance(d);
    }
    void breaks(int k) throws Exception {
        String d;
        switch (k) {
            case 1: d = "MD5"; break;
            case 2: d = "SHA-256"; break;
            default: d = "SHA-512";
        }
        MessageDigest.getInstance(d);
    }
    void mayBreak(int k, boolean b) throws Exception {
        String d;
        switch (k) {
            case 1: d = "MD5"; if (b) break;
            default: d = "SHA-256";
        }
        MessageDigest.getInstance(d);
    }
}
"#;
        assert_eq!(
            names_seen(source),
            [
                "SHA-256", "SHA-512", "MD5", "SHA-256", "SHA-512", "MD5", "SHA-256"
            ]
        );
    }

    #[test]
    fn each_value_is_a_finding_of_its_own_at_the_same_call() {
        let source = r#"import java.security.MessageDigest;
class A {
    static final String STRONG = "SHA-256";
    void a(boolean old) throws Exception {
        MessageDigest.getInstance(old ? "MD5" : STRONG);
    }
}
"#;
        let scan = scan(source);
        // The constant is read by the call, so it is not reported on its own.
        let [weak, strong] = scan.findings.as_slice() else {
            panic!("expected two findings, got {:?}", scan.findings);
        };
        assert_eq!(weak.algorithm, Some(Algorithm::Md5));
        assert_eq!(strong.algorithm, Some(Algorithm::Sha2));
        for finding in [weak, strong] {
            assert_eq!(finding.rule_id.as_str(), "java/jca/message-digest");
            assert_eq!(finding.kind, FindingKind::SourceCall);
            assert_eq!(finding.location.to_string(), "Sample.java:5");
            assert_eq!(finding.confidence, Confidence::High);
            assert_eq!(finding.primitive, Some(Primitive::Hash));
            assert_eq!(finding.symbol.as_deref(), Some("MessageDigest.getInstance"));
        }
    }

    #[test]
    fn a_method_of_the_file_gives_what_each_of_its_returns_gives() {
        let source = r#"import java.security.MessageDigest;
class Binding {
    static final String DEFAULT = "SHA-256";
    static String digestFor(String oid) {
        switch (oid) {
            case "1": return DEFAULT;
            case "2": return "SHA-384";
            default: return null;
        }
    }
    private String chosen(boolean b) { String name = b ? "SHA-1" : "SHA-512"; return name; }
    static byte[] data(String oid) throws Exception {
        String digest = Binding.digestFor(oid);
        return MessageDigest.getInstance(digest).digest();
    }
    void own(boolean b) throws Exception {
        MessageDigest.getInstance(digestFor("1"));
        MessageDigest.getInstance(this.chosen(b));
        new Runnable() {
            public void run() { try { MessageDigest.getInstance(chosen(true)); } catch (Exception e) { } }
        };
    }
}
"#;
        // Inside the anonymous class, `chosen` could be a method it
        // inherits, so that call stays unknown.
        assert_eq!(
            names_seen(source),
            [
                "SHA-256", "SHA-384", "SHA-256", "SHA-384", "SHA-1", "SHA-512", "unknown",
            ]
        );
    }

    #[test]
    fn a_method_called_from_a_nested_class_may_be_one_it_inherits() {
        let source = r#"import javax.crypto.Cipher;
import java.security.Provider;
class Outer {
    private String getName() { return "DES"; }
    private static String pick() { return "AES"; }
    void a() {
        new Provider("x", "1", "y") {
            void use() throws Exception {
                Cipher.getInstance(getName());
                Cipher.getInstance(this.getName());
                Cipher.getInstance(Outer.pick());
            }
        };
    }
    static class Inner extends Thread {
        void use() throws Exception { Cipher.getInstance(pick()); }
    }
}
"#;
        // A call on the type's name means that type's method wherever it
        // is written.
        assert_eq!(names_seen(source), ["unknown", "unknown", "AES", "unknown"]);
    }

    #[test]
    fn a_call_with_arguments_may_run_a_method_the_class_inherits() {
        let source = r#"import java.security.MessageDigest;
class Hasher extends Base {
    private static String pick(int bits) { return "MD5"; }
    private static String plain() { return "SHA-256"; }
    void a() throws Exception {
        MessageDigest.getInstance(pick(1));
        MessageDigest.getInstance(Hasher.pick(1));
        MessageDigest.getInstance(plain());
    }
}
interface Named extends Runnable {
    private static String choose(long bits) { return "MD5"; }
    private static String name() { return "SHA-384"; }
    default void b() throws Exception {
        MessageDigest.getInstance(choose(1L));
        MessageDigest.getInstance(name());
    }
}
enum Kind implements Runnable {
    ONE;
    private static String select(short bits) { return "MD5"; }
    public void run() { try { MessageDigest.getInstance(select((short) 1)); } catch (Exception e) { } }
}
class Alone {
    private static String take(byte bits) { return "SHA-512"; }
    void c() throws Exception { MessageDigest.getInstance(take((byte) 1)); }
}
"#;
        // `Base` is in another file, and may declare `pick(String)`. An
        // interface may too, but that is not looked for.
        assert_eq!(
            names_seen(source),
            [
                "unknown", "unknown", "SHA-256", "MD5", "SHA-384", "MD5", "SHA-512",
            ]
        );
    }

    #[test]
    fn two_spellings_of_one_name_are_one_finding() {
        let source = r#"import java.security.MessageDigest;
class A {
    void a(boolean fips) throws Exception {
        MessageDigest.getInstance(fips ? "SHA-1" : "SHA1");
        MessageDigest.getInstance(fips ? "sha-256" : "SHA-256");
    }
}
"#;
        assert_eq!(names_seen(source), ["SHA-1", "SHA-256"]);
    }

    #[test]
    fn a_size_or_curve_is_read_as_a_name_is_when_it_has_one_value() {
        let source = r#"import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
class A {
    private static String curve() { return "secp256r1"; }
    void replaced() throws Exception {
        int bits = 1024;
        bits = 2048;
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(bits);
    }
    void method() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec(curve()));
    }
    void several(boolean b) throws Exception {
        int bits = b ? 2048 : 4096;
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(bits);
        KeyPairGenerator h = KeyPairGenerator.getInstance("EC");
        h.initialize(new ECGenParameterSpec(b ? "secp256r1" : "secp384r1"));
    }
}
"#;
        let scan = scan(source);
        let read: Vec<(String, Option<u32>, Option<String>)> = scan
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.variant_name(),
                    finding.parameters.key_size,
                    finding.parameters.curve.clone(),
                )
            })
            .collect();
        assert_eq!(
            read,
            [
                ("RSA-2048".to_owned(), Some(2048), None),
                (
                    "EC-secp256r1".to_owned(),
                    None,
                    Some("secp256r1".to_owned())
                ),
                ("RSA".to_owned(), None, None),
                // A spec whose curve is not read stays its own finding.
                ("EC".to_owned(), None, None),
                ("EC".to_owned(), None, None),
            ]
        );
    }

    #[test]
    fn a_name_that_may_hold_another_value_stays_unknown() {
        let source = r#"import javax.crypto.Cipher;
class A {
    void afterTheCall(boolean b) throws Exception {
        String name = "AES";
        for (int i = 0; i < 2; i++) { Cipher.getInstance(name); name = "DES"; }
    }
    void otherBranch(boolean b) throws Exception {
        String name = "AES";
        if (b) { name = "DES"; } else { Cipher.getInstance(name); }
    }
    void otherCase(int k) throws Exception {
        String name = "AES";
        switch (k) {
            case 1: name = "DES"; break;
            default: Cipher.getInstance(name);
        }
    }
    void many(int k) throws Exception {
        Cipher.getInstance(k == 0 ? "A0" : k == 1 ? "A1" : k == 2 ? "A2" : k == 3 ? "A3"
            : k == 4 ? "A4" : k == 5 ? "A5" : k == 6 ? "A6" : k == 7 ? "A7" : "A8");
    }
    void calls() throws Exception {
        Cipher.getInstance(replaceable());
        Cipher.getInstance(twoLevels());
        Cipher.getInstance(overloaded(1));
        Cipher.getInstance(Other.fixed());
        Cipher.getInstance(nothing());
        Cipher.getInstance(varargs("x"));
        Cipher.getInstance(chosen("x"));
        Cipher.getInstance(fromLibrary());
    }
    String replaceable() { return "AES"; }
    private static String twoLevels() { return fixed(); }
    private static String fixed() { return "AES"; }
    private static String overloaded(int i) { return "AES"; }
    private static String overloaded(long i) { return "DES"; }
    private static String nothing() { throw new IllegalStateException(); }
    private static String varargs(String... names) { return "AES"; }
    private static String chosen(int strength) { return "DES"; }
    private static String chosen(String... hints) { return "AES"; }
    private native String fromLibrary();
}
"#;
        let unknown: Vec<(String, Confidence, FindingKind)> = found(source)
            .into_iter()
            .filter(|(_, _, kind)| *kind == FindingKind::SourceCall)
            .collect();
        assert_eq!(unknown.len(), 12, "{unknown:?}");
        for (name, confidence, _) in unknown {
            assert_eq!(name, "unknown");
            assert_eq!(confidence, Confidence::Medium);
        }
    }

    #[test]
    fn a_name_is_read_up_to_each_limit_and_not_past_it() {
        let method = |body: &str| {
            format!(
                "import javax.crypto.Cipher;\nclass A {{\n    void a(int k) throws Exception {{\n\
                 {body}        Cipher.getInstance(name);\n    }}\n}}\n"
            )
        };
        let either = |index: usize| {
            if index.is_multiple_of(2) {
                "AES"
            } else {
                "DES"
            }
        };

        // The places a local is set in, its declaration among them.
        let set = |first: &str, assignments: usize| {
            let places: Vec<String> = (0..assignments)
                .map(|place| {
                    let name = either(place);
                    format!("        if (k == {place}) {{ name = \"{name}\"; }}\n")
                })
                .collect();
            method(&format!("        String name{first};\n{}", places.concat()))
        };
        let declared = " = \"AES\"";
        assert_eq!(names_seen(&set("", MAX_DEFINITIONS)), ["AES", "DES"]);
        assert_eq!(names_seen(&set("", MAX_DEFINITIONS + 1)), ["unknown"]);
        assert_eq!(
            names_seen(&set(declared, MAX_DEFINITIONS - 1)),
            ["AES", "DES"]
        );
        assert_eq!(names_seen(&set(declared, MAX_DEFINITIONS)), ["unknown"]);

        // The names from the argument to the value, each holding the next.
        let chain = |names: usize| {
            let links: Vec<String> = (1..names)
                .map(|link| format!("        String link{link} = link{};\n", link - 1))
                .collect();
            method(&format!(
                "        String link0 = \"AES\";\n{}        String name = link{};\n",
                links.concat(),
                names - 2
            ))
        };
        assert_eq!(names_seen(&chain(MAX_VALUE_HOPS)), ["AES"]);
        assert_eq!(names_seen(&chain(MAX_VALUE_HOPS + 1)), ["unknown"]);

        // The expressions looked at: a `?:` over this many names is one
        // fewer than twice as many, and each name it is reached through
        // is one more.
        let names = MAX_VALUE_NODES / 2;
        let branches: Vec<String> = (0..names - 1)
            .map(|branch| format!("k == {branch} ? \"{}\" : ", either(branch)))
            .collect();
        let branches = branches.concat();
        let direct = method(&format!("        String name = {branches}\"AES\";\n"));
        let through = method(&format!(
            "        String first = {branches}\"AES\";\n        String name = first;\n"
        ));
        assert_eq!(names_seen(&direct), ["AES", "DES"]);
        assert_eq!(names_seen(&through), ["unknown"]);
    }

    #[test]
    fn a_read_in_deeply_nested_code_takes_the_value_of_its_own_block() {
        let depth = 160;
        let either = |level: usize| {
            if level.is_multiple_of(2) {
                "AES"
            } else {
                "DES"
            }
        };
        let expected: Vec<&str> = (0..depth).map(either).chain(["unknown", "RC4"]).collect();
        // How each block starts, with `#` for its level.
        for open in [
            "for (int i# = 0; i# < k; i#++) {",
            "if (k > #) {",
            "while (k > #) {",
            "switch (k) { case #:",
        ] {
            let reads: Vec<String> = (0..depth)
                .map(|level| {
                    let name = either(level);
                    format!("{open} String name# = \"{name}\"; Cipher.getInstance(name#);\n")
                        .replace('#', &level.to_string())
                })
                .collect();
            // One branch of the innermost `if` does not see what the other
            // gives, and the code after it does.
            let source = format!(
                "import javax.crypto.Cipher;\n\
                 class A {{ void a(int k) throws Exception {{ String last;\n\
                 {}if (k == 0) {{ last = \"RC4\"; }} else {{ Cipher.getInstance(last); }}\n\
                 Cipher.getInstance(last);\n\
                 {} }} }}\n",
                reads.concat(),
                "}".repeat(depth)
            );
            assert!(!scan(&source).syntax_errors, "{open}");
            assert_eq!(names_seen(&source), expected, "{open}");
        }
    }

    #[test]
    fn a_local_is_read_up_to_each_limit_of_nesting_and_not_past_it() {
        let nested = |blocks: usize, code: &str| {
            format!("{}{code}{}", "{ ".repeat(blocks), " }".repeat(blocks))
        };
        let method = |body: &str| {
            format!(
                "import javax.crypto.Cipher;\n\
                 class A {{ void a() throws Exception {{ {body} }} }}\n"
            )
        };

        // From the root to the name read, itself included: the file, the
        // class and its body, the method and its body, then the blocks, the
        // statement, the call and its arguments.
        let read = |blocks: usize| {
            let read = nested(blocks, "Cipher.getInstance(name);");
            names_seen(&method(&format!("String name = \"AES\"; {read}")))
        };
        let most = MAX_ANCESTORS - 1 - 9;
        assert_eq!(read(most), ["AES"]);
        assert_eq!(read(most + 1), ["unknown"]);

        // From the body of the method to the value: the blocks, the
        // statement, the assignment and the value itself.
        let given = |blocks: usize| {
            let given = nested(blocks, "name = \"AES\";");
            names_seen(&method(&format!(
                "String name; {given} Cipher.getInstance(name);"
            )))
        };
        let most = MAX_ANCESTORS - 3;
        assert_eq!(given(most), ["AES"]);
        assert_eq!(given(most + 1), ["unknown"]);
    }

    #[test]
    fn a_field_is_read_at_any_depth_of_nesting() {
        let depth = MAX_ANCESTORS * 2;
        let nested = |code: &str| format!("{}{code}{}", "{ ".repeat(depth), " }".repeat(depth));
        // In the constructor, the first read comes before the assignment.
        // The code of a lambda runs later, and so does the constructor of
        // another class.
        let read = "Cipher.getInstance(name);";
        let source = format!(
            "import javax.crypto.Cipher;\n\
             import org.bouncycastle.crypto.engines.SM2Engine;\n\
             class A {{\n\
             private String name = \"AES\";\n\
             private SM2Engine.Mode order;\n\
             A(int k) throws Exception {{\n\
             {}\n\
             {}\n\
             name = \"DES\";\n\
             {}\n\
             {}\n\
             }}\n\
             class Inner {{ Inner() throws Exception {{ {} }} }} }}\n",
            nested(read),
            nested(&format!("Runnable later = () -> {{ {read} }};")),
            nested(read),
            nested("new SM2Engine(this.order);"),
            nested(read),
        );
        assert_eq!(
            names_seen(&source),
            ["AES", "DES", "DES", "DES", "SM2withSM3", "DES"]
        );
    }

    /// The name and confidence of each finding.
    fn read(source: &str) -> Vec<(String, Confidence)> {
        found(source)
            .into_iter()
            .map(|(name, confidence, _)| (name, confidence))
            .collect()
    }

    fn default(name: &str) -> (String, Confidence) {
        (name.to_owned(), Confidence::Default)
    }

    fn sure(name: &str) -> (String, Confidence) {
        (name.to_owned(), Confidence::High)
    }

    fn unknown() -> (String, Confidence) {
        ("unknown".to_owned(), Confidence::Medium)
    }

    #[test]
    fn a_parameter_given_a_fallback_gives_it_as_a_default() {
        let source = r#"import java.security.KeyPairGenerator;
import javax.crypto.Cipher;
class Store {
    private static final String FALLBACK = "AES/CBC/NoPadding";
    void init(String algorithm) throws Exception {
        if (algorithm == null) algorithm = FALLBACK;
        Cipher.getInstance(algorithm);
    }
    void chosen(String algorithm) throws Exception {
        Cipher.getInstance(algorithm != null ? algorithm : "AES/GCM/NoPadding");
    }
    void replaced(String algorithm) throws Exception {
        algorithm = "DES";
        Cipher.getInstance(algorithm);
    }
    void plain(String algorithm) throws Exception {
        Cipher.getInstance(algorithm);
    }
    void copied(String algorithm, boolean b) throws Exception {
        String name = "RC4";
        if (b) { name = algorithm; }
        Cipher.getInstance(name);
    }
    void generator(String algorithm) throws Exception {
        switch (algorithm) {
            case "EC": break;
            default: algorithm = "RSA"; break;
        }
        KeyPairGenerator g = KeyPairGenerator.getInstance(algorithm);
        g.initialize(2048);
    }
}
"#;
        assert_eq!(
            read(source),
            [
                default("AES-CBC-NoPadding"),
                default("AES-GCM"),
                sure("DES"),
                unknown(),
                default("RC4"),
                default("RSA"),
            ]
        );
        // A generator given another algorithm may not take the size.
        let sizes: Vec<Option<u32>> = scan(source)
            .findings
            .iter()
            .map(|finding| finding.parameters.key_size)
            .collect();
        assert_eq!(sizes.last(), Some(&None));
    }

    #[test]
    fn a_field_holds_what_it_starts_with_and_what_the_file_assigns_it() {
        let source = r#"import java.security.MessageDigest;
import javax.crypto.Cipher;
class Builder {
    private String keyAlgorithm;
    private String transformation;
    private String digest = "SHA-256";
    private final String fixed = "AES";
    private String shadowed;
    static String shared = "SHA-512";
    String visible = "SHA-384";
    private String grown = "MD5";
    private String copied = "SHA-1";
    Builder keyAlgorithm(String keyAlgorithm) { this.keyAlgorithm = keyAlgorithm; return this; }
    void legacy() { keyAlgorithm = "PBEWithMD5AndDES"; }
    void build() throws Exception {
        if (keyAlgorithm == null) { keyAlgorithm = "PBEWithHmacSHA1AndAES_128"; }
        if (transformation == null) { transformation = keyAlgorithm; }
        Cipher.getInstance(transformation);
        MessageDigest.getInstance(digest);
        Cipher.getInstance(fixed);
        Cipher.getInstance(this.fixed);
        MessageDigest.getInstance(shadowed);
        MessageDigest.getInstance(shared);
        MessageDigest.getInstance(visible);
        MessageDigest.getInstance(grown);
        MessageDigest.getInstance(copied);
        new Runnable() {
            public void run() { try { Cipher.getInstance(this.fixed); } catch (Exception e) { } }
        };
    }
    void set() { String shadowed = "MD5"; this.shadowed = "SHA-224"; }
    void grow() { grown += "x"; }
    void copy(Builder other) { other.copied = "MD2"; }
}
"#;
        // A field can be set before the call by another method, so every
        // value the file assigns it counts, in whatever order. One that
        // code in another file can assign, or that the file assigns
        // through another object, also holds what that code gives it.
        assert_eq!(
            read(source),
            [
                default("PBEWithMD5AndDES"),
                default("PBEWithHmacSHA1AndAES_128"),
                sure("SHA-256"),
                sure("AES"),
                sure("AES"),
                sure("SHA-224"),
                default("SHA-512"),
                default("SHA-384"),
                unknown(),
                default("SHA-1"),
                unknown(),
            ]
        );
    }

    #[test]
    fn a_field_value_that_setting_up_always_replaces_is_left_out() {
        let source = r#"import java.security.MessageDigest;
class Hasher {
    private String algorithm = "MD5";
    Hasher() { algorithm = "SHA-256"; }
    void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
class Configured {
    private String algorithm = "MD5";
    Configured(String algorithm) { this.algorithm = algorithm; }
    void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
class Initialized {
    private String algorithm = "MD5";
    { algorithm = "SHA-512"; }
    void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
class Delegating {
    private String algorithm = "MD5";
    Delegating() { this("SHA-384"); }
    Delegating(String algorithm) { this.algorithm = algorithm; }
    void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
class Checking {
    private String algorithm = "MD5";
    Checking(int size) { check(size); this("SHA-512/256"); }
    Checking(String algorithm) { this.algorithm = algorithm; }
    void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
class Settings {
    private static String algorithm = "MD5";
    static { algorithm = "SHA-224"; }
    static void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
class Partly {
    private String algorithm = "MD5";
    Partly() { }
    Partly(String algorithm) { this.algorithm = algorithm; }
    void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
class Early {
    private String algorithm = "MD2";
    Early(boolean b) { if (b) { return; } algorithm = "SHA-256"; }
    void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
class Shared {
    private static String algorithm = "SHA-1";
    Shared() { algorithm = "SHA-256"; }
    static void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
"#;
        // A constructor that may return first, a `static` field set by a
        // constructor, and a class made without the assignment all leave
        // the first value seen.
        assert_eq!(
            read(source),
            [
                sure("SHA-256"),
                unknown(),
                sure("SHA-512"),
                default("SHA-384"),
                unknown(),
                sure("SHA-224"),
                default("MD5"),
                sure("MD2"),
                sure("SHA-256"),
                sure("SHA-1"),
                sure("SHA-256"),
            ]
        );
    }

    #[test]
    fn setting_up_sees_a_field_value_until_an_assignment_before_it_replaces_it() {
        let source = r#"import java.security.MessageDigest;
class Copied {
    private String algorithm = "MD2";
    private String copy = algorithm;
    Copied() { algorithm = "SHA-256"; }
    void a() throws Exception { MessageDigest.getInstance(copy); }
}
class Blocked {
    private String algorithm = "SHA-1";
    { MessageDigest.getInstance(algorithm); }
    Blocked() { algorithm = "SHA-384"; }
}
class ReadFirst {
    private String algorithm = "MD5";
    ReadFirst(String given) throws Exception {
        MessageDigest.getInstance(algorithm);
        algorithm = given;
    }
}
class ReadAfter {
    private String algorithm = "MD5";
    ReadAfter() throws Exception {
        algorithm = "SHA-256";
        MessageDigest.getInstance(algorithm);
    }
}
class ReadAfterDelegating {
    private String algorithm = "MD5";
    ReadAfterDelegating(int size) throws Exception {
        check(size);
        this(null);
        MessageDigest.getInstance(algorithm);
    }
    ReadAfterDelegating(Object given) { algorithm = "SHA-384"; }
}
class Statics {
    private static String algorithm = "MD5";
    static { MessageDigest.getInstance(algorithm); }
    static { algorithm = "SHA-224"; }
    static { MessageDigest.getInstance(algorithm); }
}
class StaticsByPath {
    private static String algorithm = "MD2";
    static { MessageDigest.getInstance(StaticsByPath.algorithm); }
    static { algorithm = "SHA-384"; }
}
class Later {
    private String algorithm = "MD2";
    private final Runnable digest = () -> MessageDigest.getInstance(algorithm);
    Later() { algorithm = "SHA-512"; }
}
"#;
        // A field's values are not ordered, so every name the file assigns
        // it is among them wherever it is read. A lambda runs when it is
        // called, once setting up is done.
        assert_eq!(
            read(source),
            [
                sure("MD2"),
                sure("SHA-256"),
                sure("SHA-1"),
                sure("SHA-384"),
                default("MD5"),
                sure("SHA-256"),
                sure("SHA-384"),
                sure("MD5"),
                sure("SHA-224"),
                sure("SHA-224"),
                sure("MD2"),
                sure("SHA-384"),
                sure("SHA-512"),
            ]
        );
    }

    #[test]
    fn a_field_value_that_setting_up_only_changes_or_keeps_stays() {
        let source = r#"import java.security.MessageDigest;
class Trimmed {
    private String algorithm = "SHA-1";
    Trimmed() { algorithm = algorithm.trim(); }
    void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
class Kept {
    private String algorithm = "MD5";
    Kept(String given) { algorithm = given != null ? given : algorithm; }
    void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
class KeptThroughThis {
    private String algorithm = "MD2";
    KeptThroughThis(String algorithm) { this.algorithm = algorithm != null ? algorithm : this.algorithm; }
    void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
class Swapped {
    private String one = "SHA-256";
    private String two = "SHA-512";
    void swap() { String held = one; one = two; two = held; }
    void a() throws Exception { MessageDigest.getInstance(one); }
}
"#;
        // A field that keeps its own value reads itself once, and the
        // second time gives nothing new.
        assert_eq!(
            read(source),
            [
                default("SHA-1"),
                default("MD5"),
                default("MD2"),
                sure("SHA-256"),
                sure("SHA-512"),
            ]
        );
    }

    #[test]
    fn a_static_field_assigned_through_its_class_name_holds_that_value() {
        let source = r#"import java.security.MessageDigest;
class Config {
    private static String algorithm = "SHA-256";
    private static String other = "SHA-384";
    static void legacy() { Config.algorithm = "MD5"; }
    static { Config.other = "SHA-512"; }
    void a(Config config) throws Exception {
        MessageDigest.getInstance(algorithm);
        MessageDigest.getInstance(Config.algorithm);
        MessageDigest.getInstance(other);
    }
}
class Holder {
    private String held = "SHA-224";
    void copy(Holder from, Holder to) { to.held = from.held; }
    void a() throws Exception { MessageDigest.getInstance(held); }
}
"#;
        // A `static` block that assigns through the class name replaces
        // what the field is declared with; another object's field gives a
        // value not shown.
        assert_eq!(
            read(source),
            [
                sure("SHA-256"),
                sure("MD5"),
                sure("SHA-256"),
                sure("MD5"),
                sure("SHA-512"),
                default("SHA-224"),
            ]
        );
    }

    #[test]
    fn a_variable_with_no_value_here_makes_the_names_beside_it_defaults() {
        let source = r#"import java.security.MessageDigest;
import java.util.List;
import java.util.function.Consumer;
class A {
    void looped(List<String> names, boolean b) throws Exception {
        for (String name : names) { MessageDigest.getInstance(b ? "MD2" : name); }
    }
    Consumer<String> given(boolean b) {
        return name -> { try { MessageDigest.getInstance(b ? "MD5" : name); } catch (Exception e) { } };
    }
}
"#;
        // A loop variable and a lambda's parameter hold what the file
        // does not show.
        assert_eq!(read(source), [default("MD2"), default("MD5")]);
    }

    #[test]
    fn a_field_copied_from_another_object_is_replaced_and_one_read_through_its_type_is_kept() {
        let source = r#"import java.security.MessageDigest;
class Options { String algorithm; }
class FromOptions {
    private String algorithm = "MD5";
    FromOptions(Options options) { this.algorithm = options.algorithm; }
    void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
class Copy {
    private String algorithm = "MD2";
    Copy(Copy other) { this.algorithm = other.algorithm; }
    Copy() { this.algorithm = "SHA-256"; }
    void a() throws Exception { MessageDigest.getInstance(algorithm); }
}
class Config {
    private static String algorithm = "SHA-1";
    private static String other = "SHA-224";
    static { Config.algorithm = algorithm.trim(); }
    static { other = Config.other.trim(); }
    static void a() throws Exception {
        MessageDigest.getInstance(algorithm);
        MessageDigest.getInstance(other);
    }
}
"#;
        // Another object is set up already, so once every constructor
        // replaces the value it was declared with, that object does not
        // hold it either.
        assert_eq!(
            read(source),
            [
                unknown(),
                default("SHA-256"),
                default("SHA-1"),
                default("SHA-224")
            ]
        );
    }

    #[test]
    fn a_local_read_in_its_own_assignment_holds_what_it_held_before() {
        let source = r#"import java.security.MessageDigest;
import javax.crypto.Cipher;
class A {
    void kept(boolean b) throws Exception {
        String name = "MD5";
        name = b ? "SHA-256" : name;
        MessageDigest.getInstance(name);
    }
    void fallback(String given, boolean b) throws Exception {
        String name = "MD2";
        if (b) { name = given != null ? given : name; MessageDigest.getInstance(name); }
    }
    void loop(boolean b) throws Exception {
        String name = "AES";
        for (int i = 0; i < 2; i++) {
            Cipher.getInstance(b ? "RC4" : name);
            name = "DES";
        }
    }
}
"#;
        // A local assigned again after the read may hold that name too, so
        // the argument is not known, though one side of it is.
        assert_eq!(
            read(source),
            [sure("SHA-256"), sure("MD5"), default("MD2"), unknown()]
        );
    }

    #[test]
    fn an_assignment_replaces_every_earlier_value_for_a_read_after_it_in_its_block() {
        let source = r#"import java.security.MessageDigest;
class A {
    void inside(boolean b) throws Exception {
        String name = "MD2";
        if (b) { name = "SHA-224"; MessageDigest.getInstance(name); }
    }
    void tried() {
        String name = "SHA-1";
        try { name = "SHA-256"; MessageDigest.getInstance(name); } catch (Exception e) { }
    }
    void afterTheTry() {
        String name = "SHA-1";
        try { name = "SHA-256"; } catch (RuntimeException e) { }
        try { MessageDigest.getInstance(name); } catch (Exception e) { }
    }
    void nested() {
        String name = "MD5";
        try {
            try { name = "SHA-512"; } catch (RuntimeException e) { }
            MessageDigest.getInstance(name);
        } catch (Exception e) { }
    }
    void parameter(String name) {
        try { name = "SHA-384"; MessageDigest.getInstance(name); } catch (Exception e) { }
    }
}
"#;
        // After a `try` that holds the assignment, a `catch` may have run
        // in its place, so the earlier value is still there.
        assert_eq!(
            read(source),
            [
                sure("SHA-224"),
                sure("SHA-256"),
                sure("SHA-1"),
                sure("SHA-256"),
                sure("MD5"),
                sure("SHA-512"),
                sure("SHA-384"),
            ]
        );
    }

    #[test]
    fn a_static_field_read_through_its_class_name_is_read_as_by_its_name() {
        let source = r#"import java.security.MessageDigest;
class Config {
    static String ALGORITHM = "SHA-1";
    private static String hidden = "SHA-256";
    String perObject = "SHA-384";
    void a(Config other) throws Exception {
        MessageDigest.getInstance(ALGORITHM);
        MessageDigest.getInstance(Config.ALGORITHM);
        MessageDigest.getInstance(Config.hidden);
        MessageDigest.getInstance(other.perObject);
    }
}
"#;
        assert_eq!(
            read(source),
            [
                default("SHA-1"),
                default("SHA-1"),
                sure("SHA-256"),
                unknown(),
            ]
        );
    }

    #[test]
    fn a_name_beside_a_value_not_known_here_is_a_default() {
        let source = r#"import javax.crypto.Cipher;
class A {
    void property() throws Exception {
        String name = System.getProperty("cipher");
        if (name == null) { name = "AES"; }
        Cipher.getInstance(name);
        Cipher.getInstance(System.getProperty("other"));
    }
    void conditional(boolean b) throws Exception {
        Cipher.getInstance(b ? "DES" : System.getProperty("other"));
    }
    void caught() throws Exception {
        String name = "DES";
        try { name = pick(); name = "AES"; } catch (RuntimeException e) { }
        Cipher.getInstance(name);
    }
    void jumped(boolean b) throws Exception {
        String name = "AES";
        for (int i = 0; i < 2; i++) {
            name = pick();
            if (b) break;
            name = "RC4";
        }
        Cipher.getInstance(name);
    }
    private static String pick() { return System.getProperty("cipher"); }
}
"#;
        // Inside the `try`, and with a `break` between, a later
        // assignment does not replace the earlier value.
        assert_eq!(
            read(source),
            [
                default("AES"),
                unknown(),
                default("DES"),
                default("DES"),
                default("AES"),
                default("AES"),
                default("RC4"),
            ]
        );
    }

    #[test]
    fn a_size_in_a_field_or_a_parameter_is_read_when_it_is_the_only_one() {
        let source = r#"import java.security.KeyPairGenerator;
class A {
    private int fixed = 1024;
    private int counted = 2048;
    void grow() { this.counted++; }
    void fields() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(fixed);
        KeyPairGenerator h = KeyPairGenerator.getInstance("DSA");
        h.initialize(counted);
    }
    void parameter(int bits) throws Exception {
        if (bits == 0) bits = 3072;
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(bits);
    }
}
"#;
        let sizes: Vec<(String, Option<u32>)> = scan(source)
            .findings
            .iter()
            .map(|finding| (finding.variant_name(), finding.parameters.key_size))
            .collect();
        assert_eq!(
            sizes,
            [
                ("RSA-1024".to_owned(), Some(1024)),
                ("DSA".to_owned(), None),
                ("RSA".to_owned(), None),
            ]
        );
    }

    #[test]
    fn a_generator_whose_name_has_several_values_takes_no_size() {
        let source = r#"import java.security.KeyPairGenerator;
class A {
    void a(boolean b) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(b ? "RSA" : "DSA");
        g.initialize(2048);
    }
}
"#;
        let scan = scan(source);
        let sizes: Vec<(String, Option<u32>)> = scan
            .findings
            .iter()
            .map(|finding| (finding.variant_name(), finding.parameters.key_size))
            .collect();
        assert_eq!(sizes, [("RSA".to_owned(), None), ("DSA".to_owned(), None)]);
    }

    #[test]
    fn a_path_matches_the_types_the_file_declares_or_nothing() {
        let source = r#"import javax.crypto.Cipher;
class A {
    static class One { static class Inner { static final String NAME = "AES"; } }
    static class Two { static class Inner { static final String NAME = "DES"; } }
    void a() throws Exception {
        Cipher.getInstance(One.Inner.NAME);
        Cipher.getInstance(Two.Inner.NAME);
        Cipher.getInstance(Inner.NAME);
        Cipher.getInstance(Three.Inner.NAME);
        Cipher.getInstance(One.Inner.MISSING);
    }
}
"#;
        assert_eq!(
            names_seen(source),
            ["AES", "DES", "unknown", "unknown", "unknown"]
        );
    }

    #[test]
    fn a_path_starts_from_a_type_whose_name_is_in_scope_where_it_is_written() {
        let source = r#"import javax.crypto.Cipher;
import com.acme.Keys;
class Main {
    void a() throws Exception { Cipher.getInstance(Keys.ALG); }
}
class Other {
    static class Keys { static final String ALG = "DES"; }
    void b() throws Exception { Cipher.getInstance(Keys.ALG); }
}
class Methods {
    void c() throws Exception {
        Cipher.getInstance(Local.NAME);
        class Local { static final String NAME = "AES"; }
        Cipher.getInstance(Local.NAME);
    }
    void d() throws Exception { Cipher.getInstance(Local.NAME); }
}
"#;
        // `Keys` in `Main` is the imported class, not `Other.Keys`; a
        // local class is known from its declaration to the end of its block.
        assert_eq!(
            names_seen(source),
            ["unknown", "DES", "unknown", "AES", "unknown"]
        );
    }

    #[test]
    fn a_local_in_a_switch_group_is_in_scope_for_the_rest_of_the_switch() {
        let source = r#"import javax.crypto.Cipher;
class A {
    static final String ALG = "AES";
    void a(int k) throws Exception {
        switch (k) {
            case 1: String ALG = "DES"; break;
            default: ALG = "RC4"; Cipher.getInstance(ALG);
        }
        Cipher.getInstance(ALG);
    }
}
"#;
        // The local of the first group is what the second assigns.
        assert_eq!(names_seen(source), ["RC4", "AES"]);
    }

    #[test]
    fn a_local_type_in_a_switch_group_ends_with_its_group() {
        // The second group reads the member `Keys`: the local one ended
        // with the group that declares it.
        let source = r#"import javax.crypto.Cipher;
class A {
    static class Keys { static final String ALG = "AES"; }
    void a(int k) throws Exception {
        switch (k) {
            case 1:
                class Keys { static final String ALG = "DES"; }
                Cipher.getInstance(Keys.ALG);
                break;
            default:
                Cipher.getInstance(Keys.ALG);
        }
    }
}
"#;
        assert_eq!(names_seen(source), ["DES", "AES"]);
    }

    #[test]
    fn a_local_type_in_a_switch_group_hides_the_import_in_its_group_only() {
        let source = r#"import javax.crypto.Cipher;
class A {
    Object a(int k) throws Exception {
        switch (k) {
            case 1:
                class Cipher { static Object getInstance(String n) { return n; } }
                return Cipher.getInstance("DES");
            default:
                return Cipher.getInstance("AES");
        }
    }
}
"#;
        assert_eq!(names_seen(source), ["AES"]);
    }

    #[test]
    fn a_change_through_parentheses_is_a_change() {
        let source = r#"import java.security.KeyPairGenerator;
class A {
    void a() throws Exception {
        int bits = 1024;
        (bits)++;
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(bits);
    }
    void b() throws Exception {
        int bits;
        ((bits)) = 2048;
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(bits);
    }
}
"#;
        assert_eq!(names_seen(source), ["RSA", "RSA-2048"]);

        let source = r#"import javax.crypto.Cipher;
class A {
    void a() throws Exception { String alg = "AES"; (alg) = "DES"; Cipher.getInstance(alg); }
}
"#;
        assert_eq!(names_seen(source), ["DES"]);
    }

    #[test]
    fn a_variable_named_in_code_that_does_not_parse_has_no_known_value() {
        let source = r#"import javax.crypto.Cipher;
class A {
    void a() throws Exception { String alg = "AES"; (alg, other) = "DES"; Cipher.getInstance(alg); }
}
"#;
        let scan = scan(source);
        assert!(scan.syntax_errors);
        assert_eq!(names_seen(source), ["unknown"]);
    }

    #[test]
    fn a_file_that_takes_too_long_to_parse_is_an_error() {
        let source = format!(
            "class A {{ void a() {{ {} }} }}",
            "switch (b) { case C -> { d(); } } ".repeat(100)
        );
        let mut parser = Parser::new();
        parser
            .set_language(&Language::new(tree_sitter_java_orchard::LANGUAGE))
            .unwrap();

        let late = parse(&mut parser, source.as_bytes(), Duration::ZERO);
        assert!(matches!(late, Err(ScanError::TooSlow)), "{late:?}");
        assert_eq!(
            late.unwrap_err().to_string(),
            "parsing it as Java takes more than 10 seconds"
        );

        parser.reset();
        let tree = parse(&mut parser, source.as_bytes(), MAX_PARSE_TIME).unwrap();
        assert!(!tree.root_node().has_error());
    }

    #[test]
    fn newer_syntax_and_annotations_on_types_parse() {
        for source in [
            r#"import module java.sql;
import javax.crypto.Cipher;
class A {
    void a() throws Exception { Cipher.getInstance("DES"); }
}
"#,
            // The module is not a class named `Cipher` that hides the JDK's.
            r#"import module org.harborline.Cipher;
import javax.crypto.*;
class A {
    void a() throws Exception { Cipher.getInstance("DES"); }
}
"#,
            // Statements before `super()`.
            r#"import javax.crypto.Cipher;
class A extends B {
    A(int size) throws Exception { Cipher.getInstance("DES"); super(size); }
}
"#,
            r#"import javax.crypto.Cipher;
class A {
    void a(String @Nullable ... names) throws Exception { Cipher.getInstance("DES"); }
}
"#,
            r#"import javax.crypto.Cipher;
class A {
    void a(Object o) throws Exception {
        switch (o) {
            case @SuppressWarnings("unused") String s -> Cipher.getInstance("DES");
            case null, default -> {}
        }
    }
}
"#,
        ] {
            assert!(!scan(source).syntax_errors, "{source}");
            assert_eq!(names_seen(source), ["DES"], "{source}");
        }
    }

    #[test]
    fn many_pattern_variables_of_one_name_close_without_rescanning() {
        let patterns = 50_000;
        let source = format!(
            "import javax.crypto.Cipher;\nclass A {{ void a(Object o) throws Exception {{\n{}\
             String s = \"AES\"; Cipher.getInstance(s); }} }}\n",
            "if (o instanceof String s) {}\n".repeat(patterns)
        );
        assert_eq!(names_seen(&source), ["AES"]);
    }

    #[test]
    fn a_scope_that_closes_under_a_later_one_stops_meaning_its_name() {
        // The loop's `s` ends with the loop, while the pattern's `s`,
        // declared inside it, runs on to the end of the method.
        let source = r#"import javax.crypto.Cipher;
class A {
    static final String s = "AES";
    void a(Object o) throws Exception {
        for (String s = "DES";;) if (o instanceof String s) break;
        Cipher.getInstance(s);
    }
    void b() throws Exception { Cipher.getInstance(s); }
}
"#;
        assert_eq!(names_seen(source), ["unknown", "AES"]);
    }

    #[test]
    fn a_member_of_a_body_with_no_name_is_in_scope_for_all_of_that_body() {
        let anonymous = r#"import javax.crypto.Cipher;
class Keys { static final String ALG = "AES"; }
class Main { Object o = new Object() {
    void m() throws Exception { Cipher.getInstance(Keys.ALG); }
    class Keys { static final String ALG = "DES"; }
}; }
"#;
        let in_an_enum_constant = r#"import javax.crypto.Cipher;
class Keys { static final String ALG = "AES"; }
enum E { ONE {
    void m() throws Exception { Cipher.getInstance(Keys.ALG); }
    class Keys { static final String ALG = "DES"; }
}; }
"#;
        // The call reads the nearer `Keys`, declared after it; the outer
        // one is then a constant no call reads.
        for source in [anonymous, in_an_enum_constant] {
            assert_eq!(
                found(source),
                [
                    ("AES".to_owned(), Confidence::Low, FindingKind::NameConstant),
                    ("DES".to_owned(), Confidence::High, FindingKind::SourceCall),
                ]
            );
        }
    }

    #[test]
    fn many_fields_in_one_declaration_are_each_read_once() {
        let fields = 50_000;
        let names: Vec<String> = (0..fields).map(|field| format!("f{field}")).collect();
        let names = names.join(", ");
        let call = "static final String NAME = \"AES\";\n\
                    void a() throws Exception { Cipher.getInstance(NAME); }";
        for modifiers in [String::new(), "@Deprecated ".repeat(fields)] {
            let source = format!(
                "import javax.crypto.Cipher;\nclass A {{\n{modifiers}String {names};\n{call}\n}}\n"
            );
            assert_eq!(names_seen(&source), ["AES"]);
        }
    }

    /// The opening of `types` declared each inside the one before.
    fn nest(types: &[String]) -> String {
        format!("class {} {{ ", types.join(" { class "))
    }

    #[test]
    fn a_long_path_is_not_followed() {
        // Inside `T0`, its member `T1` is in scope: a path from it has
        // as many types as a path may, and one from `T0` has one more.
        let depth = MAX_PATH_TYPES + 1;
        let types: Vec<String> = (0..depth).map(|level| format!("T{level}")).collect();
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class T0 {{ void a() throws Exception {{\n\
             Cipher.getInstance({}.NAME); Cipher.getInstance({}.NAME); }}\n\
             {}static final String NAME = \"AES\";{}\n",
            types[1..].join("."),
            types.join("."),
            nest(&types[1..]),
            " }".repeat(depth),
        );
        assert_eq!(names_seen(&source), ["AES", "unknown"]);

        // Long enough that reading it whole for each call would show.
        let parts = "a.".repeat(100_000);
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class A {{ void a() throws Exception {{ Cipher.getInstance({parts}NAME); }} }}\n"
        );
        assert_eq!(names_seen(&source), ["unknown"]);
    }

    #[test]
    fn a_generator_takes_the_key_size_its_initializer_sets() {
        let source = r#"import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import javax.crypto.KeyGenerator;
class A {
    static final int BITS = 4096;
    void a() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        KeyPairGenerator big = KeyPairGenerator.getInstance("RSA");
        big.initialize(BITS, new SecureRandom());
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        aes.init(1_28);
        int size = 1024;
        KeyPairGenerator dsa = KeyPairGenerator.getInstance("DSA");
        dsa.initialize(size);
        dsa.initialize(1024);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
        KeyGenerator sized = KeyGenerator.getInstance("AES_256");
        sized.init(256);
        Runnable later = () -> rsa.generateKeyPair();
    }
}
"#;
        assert_eq!(
            names_seen(source),
            [
                "RSA-2048", "RSA-4096", "AES-128", "DSA-1024", "EC-256", "AES-256"
            ]
        );
    }

    #[test]
    fn a_size_that_cannot_be_settled_is_left_out() {
        let source = r#"import java.security.KeyPairGenerator;
import javax.crypto.KeyGenerator;
class A {
    KeyPairGenerator field;
    void disagree(boolean b) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        if (b) { g.initialize(2048); } else { g.initialize(4096); }
    }
    void variable(int bits) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(bits);
    }
    void reused() throws Exception {
        // One size, but which generator each call reaches is not known.
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        g = KeyPairGenerator.getInstance("DSA");
        g.initialize(2048);
    }
    void inAField() throws Exception {
        field = KeyPairGenerator.getInstance("RSA");
        field.initialize(2048);
        this.field.initialize(2048);
    }
    void unknownName(String name) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(name);
        g.initialize(2048);
    }
    void unfamiliarName() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("Twofish");
        g.init(128);
    }
    void otherMethod() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("AES");
        g.initialize(128);
    }
    void longLiteral() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("AES");
        g.init(128L);
    }
    void otherLocal() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        { KeyPairGenerator h = null; h.initialize(1024); }
    }
}
"#;
        assert_eq!(
            names_seen(source),
            [
                "RSA", "RSA", "RSA", "DSA", "RSA", "unknown", "TWOFISH", "AES", "AES", "RSA"
            ]
        );
    }

    #[test]
    fn a_curve_spec_passed_to_a_generator_is_one_finding_with_the_curve() {
        let source = r#"import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
class A {
    static final String CURVE = "secp384r1";
    void inline() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("prime256v1"));
    }
    void throughALocal() throws Exception {
        ECGenParameterSpec spec = new ECGenParameterSpec(CURVE);
        KeyPairGenerator g = KeyPairGenerator.getInstance("ECDSA");
        g.initialize(spec);
    }
    void shared() throws Exception {
        ECGenParameterSpec spec = new ECGenParameterSpec("NIST P-521");
        KeyPairGenerator one = KeyPairGenerator.getInstance("EC");
        KeyPairGenerator two = KeyPairGenerator.getInstance("ECDH");
        one.initialize(spec);
        two.initialize(spec);
    }
    void alone() {
        new ECGenParameterSpec("SECP256R1");
    }
}
"#;
        assert_eq!(
            found(source),
            [
                (
                    "EC-secp256r1".to_owned(),
                    Confidence::High,
                    FindingKind::SourceCall
                ),
                (
                    "ECDSA-secp384r1".to_owned(),
                    Confidence::High,
                    FindingKind::SourceCall
                ),
                (
                    "EC-secp521r1".to_owned(),
                    Confidence::High,
                    FindingKind::SourceCall
                ),
                (
                    "ECDH-secp521r1".to_owned(),
                    Confidence::High,
                    FindingKind::SourceCall
                ),
                (
                    "EC-secp256r1".to_owned(),
                    Confidence::High,
                    FindingKind::SourceCall
                ),
            ]
        );
        let rules: Vec<String> = scan(source)
            .findings
            .iter()
            .map(|finding| finding.rule_id.to_string())
            .collect();
        assert_eq!(
            rules.last().map(String::as_str),
            Some("java/jca/ec-gen-parameter-spec")
        );
    }

    #[test]
    fn a_kem_call_encapsulates_whatever_its_algorithm() {
        let source = r#"import javax.crypto.KEM;
class A {
    void calls(String name) throws Exception {
        KEM.getInstance("DHKEM");
        KEM.getInstance("X25519");
        KEM.getInstance("ML-KEM-768", "SunJCE");
        KEM.getInstance(name);
    }
}
"#;
        let scan = scan(source);
        let seen: Vec<(String, Option<Primitive>)> = scan
            .findings
            .iter()
            .map(|finding| (finding.variant_name(), finding.resolved_primitive()))
            .collect();
        let kem = Some(Primitive::Kem);
        assert_eq!(
            seen,
            [
                ("ECDH".to_owned(), kem),
                ("X25519".to_owned(), kem),
                ("ML-KEM-768".to_owned(), kem),
                ("unknown".to_owned(), kem),
            ]
        );
        assert!(
            scan.findings
                .iter()
                .all(|finding| finding.rule_id.as_str() == "java/jca/kem")
        );
    }

    #[test]
    fn each_integrated_encryption_class_over_xdh_is_ecies() {
        let source = r"import org.bouncycastle.crypto.agreement.XDHBasicAgreement;
import org.bouncycastle.crypto.engines.EthereumIESEngine;
import org.bouncycastle.crypto.engines.IESEngine;
import org.bouncycastle.crypto.engines.OldIESEngine;
class A {
    void engines(Object kdf, Object mac, byte[] hash) {
        new IESEngine(new XDHBasicAgreement(), kdf, mac);
        new OldIESEngine(new XDHBasicAgreement(), kdf, mac);
        new EthereumIESEngine(new XDHBasicAgreement(), kdf, mac, hash);
    }
}
";
        assert_eq!(names_seen(source), ["ECIES"; 3]);
    }

    #[test]
    fn integrated_encryption_takes_its_family_from_the_agreement_it_runs() {
        let source = r"import org.bouncycastle.crypto.BasicAgreement;
import org.bouncycastle.crypto.agreement.DHBasicAgreement;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.crypto.agreement.ECDHCBasicAgreement;
import org.bouncycastle.crypto.agreement.ECMQVBasicAgreement;
import org.bouncycastle.crypto.agreement.XDHBasicAgreement;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.engines.DESedeEngine;
import org.bouncycastle.crypto.engines.IESEngine;
import org.bouncycastle.crypto.generators.KDF2BytesGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;
class A {
    void whole() {
        new IESEngine(
            new ECDHBasicAgreement(),
            new KDF2BytesGenerator(new SHA1Digest()),
            new HMac(new SHA1Digest()),
            new PaddedBufferedBlockCipher(new CBCBlockCipher(new DESedeEngine())));
    }
    void forms(Object kdf, Object mac) {
        new IESEngine(new ECDHCBasicAgreement(), kdf, mac);
        new IESEngine(new XDHBasicAgreement(), kdf, mac);
        new IESEngine(new DHBasicAgreement(), kdf, mac);
    }
    void otherFamily(Object kdf, Object mac) {
        new IESEngine(new ECMQVBasicAgreement(), kdf, mac);
    }
    void notBuiltHere(BasicAgreement agreement, Object kdf, Object mac) {
        new IESEngine(agreement, kdf, mac);
    }
    void unmatchedClass(Object kdf, Object mac) {
        new IESEngine(new OwnAgreement(), kdf, mac);
    }
}
";
        let scan = scan(source);
        assert!(!scan.syntax_errors);
        let seen: Vec<(String, Option<Primitive>)> = scan
            .findings
            .iter()
            .map(|finding| (finding.variant_name(), finding.resolved_primitive()))
            .collect();
        let pke = Some(Primitive::Pke);
        assert_eq!(
            seen,
            [
                // The agreement folds in; the KDF, the MAC and the cipher
                // stay findings of their own.
                ("ECIES".to_owned(), pke),
                ("KDF2-SHA1".to_owned(), Some(Primitive::Kdf)),
                ("HMAC-SHA1".to_owned(), Some(Primitive::Mac)),
                ("3DES-CBC".to_owned(), Some(Primitive::BlockCipher)),
                ("ECIES".to_owned(), pke),
                ("ECIES".to_owned(), pke),
                ("DHIES".to_owned(), pke),
                // No scheme over MQV: the agreement is reported as it is
                // alone, and keeps its verdict.
                ("ECMQV".to_owned(), Some(Primitive::KeyAgree)),
                // An agreement built elsewhere is reported there, and one
                // of a class no rule matches is unknown.
                ("unknown".to_owned(), pke),
            ]
        );
        let rules: Vec<&str> = scan
            .findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect();
        assert_eq!(rules.first(), Some(&"java/bc/ies-engine"));
        assert_eq!(rules.get(7), Some(&"java/bc/ecmqv-basic-agreement"));
    }

    #[test]
    fn a_digest_passed_but_not_read_replaces_the_default_one() {
        let source = r"import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.Xof;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.engines.SM2Engine;
class A {
    private final Digest kept;
    A(Digest kept) { this.kept = kept; }
    void byDefault() { new SM2Engine(); }
    void modeOnly() { new SM2Engine(SM2Engine.Mode.C1C3C2); }
    void modeVariable(SM2Engine.Mode mode) { new SM2Engine(mode); }
    void inline() { new SM2Engine(new SHA256Digest()); }
    void parameter(Digest digest) { new SM2Engine(digest); }
    void local() {
        Digest digest = pick();
        new SM2Engine(digest, SM2Engine.Mode.C1C3C2);
    }
    void field() { new SM2Engine(kept); }
    void unmatchedClass() { new SM2Engine(new PlainDigest()); }
    Digest pick() { return null; }
    private SM2Engine.Mode order;
    void thisField() { new SM2Engine(this.kept); }
    void thisMode() { new SM2Engine(this.order); }
    void cast(Object value) { new SM2Engine((Digest) value); }
    void castMode(Object value) { new SM2Engine((SM2Engine.Mode) value); }
    void xof(SHAKEDigest shake) { new SM2Engine((Xof) shake); }
    void parenthesized(Digest digest) { new SM2Engine(((digest))); }
    void lambda() { Runnable run = () -> new SM2Engine(this.kept); }
    void anonymous() {
        new Object() {
            SM2Engine.Mode kept;
            void run() { new SM2Engine(this.kept); }
        };
    }
    enum Choice {
        ONE;
        private final Digest held = null;
        void run() { new SM2Engine(this.held); }
    }
    record Box(Digest inner) {}
    void pattern(Object value) {
        if (value instanceof Digest found) { new SM2Engine(found); }
        if (value instanceof SM2Engine.Mode found) { new SM2Engine(found); }
        switch (value) {
            case Digest /* any */ found -> new SM2Engine(found);
            default -> {}
        }
        if (value instanceof Box(Digest inner)) { new SM2Engine(inner); }
    }
}
";
        assert!(!scan(source).syntax_errors);
        assert_eq!(
            names_seen(source),
            [
                "SM2withSM3",
                "SM2withSM3",
                "SM2withSM3",
                "SM2withSHA256",
                "SM2withKDF",
                "SM2withKDF",
                "SM2withKDF",
                "SM2withKDF",
                "SM2withKDF",
                "SM2withSM3",
                "SM2withKDF",
                "SM2withSM3",
                // `Xof` is no mode, so it may be a digest.
                "SM2withKDF",
                "SM2withKDF",
                "SM2withKDF",
                // `this` in the anonymous class is that class, whose
                // `kept` is a mode.
                "SM2withSM3",
                // An enum's fields sit in a part of its body.
                "SM2withKDF",
                // Pattern variables: `instanceof`, a mode, a `case` with a
                // comment before the name, and a record's part.
                "SM2withKDF",
                "SM2withSM3",
                "SM2withKDF",
                "SM2withKDF",
            ]
        );
    }

    #[test]
    fn only_a_value_known_to_be_no_digest_leaves_the_default_one() {
        let source = r"import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.Xof;
import org.bouncycastle.crypto.engines.SM2Engine;
import org.bouncycastle.crypto.util.DigestFactory;
class A {
    Digest digest() { return null; }
    private static Xof xof() { return null; }
    void digests(boolean old, Digest given, Xof output, SM2Engine.Mode mode) {
        new SM2Engine(DigestFactory.createSHA256PRF());
        new SM2Engine(digest());
        new SM2Engine((xof()));
        new SM2Engine(Settings.mode());
        var held = given;
        new SM2Engine(held);
        new SM2Engine(output);
        new SM2Engine(Shared.DIGEST);
        new SM2Engine(old ? given : output);
        new SM2Engine(old ? mode : pick());
        new SM2Engine(old ? given : mode);
        new SM2Engine(SM2Engine.Mode.digest());
    }
    void hidden(Digest Mode, String name) {
        new SM2Engine(Mode.valueOf(name));
    }
    private static SM2Engine.Mode fixed() { return null; }
    SM2Engine.Mode replaceable() { return null; }
    void modes(boolean old, String name, SM2Engine.Mode mode) {
        new SM2Engine(fixed());
        new SM2Engine(this.replaceable());
        new SM2Engine(SM2Engine.Mode.valueOf(name));
        new SM2Engine(old ? mode : (SM2Engine.Mode.C1C2C3));
    }
}
";
        assert!(!scan(source).syntax_errors);
        let mut expected = vec!["SM2withKDF"; 12];
        expected.extend(["SM2withSM3"; 4]);
        assert_eq!(names_seen(source), expected);
    }

    #[test]
    fn a_type_of_the_file_named_as_the_mode_gives_what_it_declares() {
        let source = r"import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.engines.SM2Engine;
class Mode {
    static final Digest SHA = null;
    static final SM2Engine.Mode ORDER = null;
    static Digest valueOf(String name) { return null; }
    static SM2Engine.Mode of(String name) { return null; }
}
class Outer {
    static class Mode {
        static Digest valueOf(String name) { return null; }
    }
}
class A {
    void digests(String name) {
        new SM2Engine(Mode.SHA);
        new SM2Engine(Mode.valueOf(name));
        new SM2Engine(Mode.INHERITED);
        new SM2Engine(Outer.Mode.valueOf(name));
    }
    void modes(String name) {
        new SM2Engine(Mode.ORDER);
        new SM2Engine(Mode.of(name));
        new SM2Engine(SM2Engine.Mode.valueOf(name));
    }
}
";
        assert!(!scan(source).syntax_errors);
        let mut expected = vec!["SM2withKDF"; 4];
        expected.extend(["SM2withSM3"; 3]);
        assert_eq!(names_seen(source), expected);
    }

    #[test]
    fn a_default_digest_stands_in_only_when_no_argument_is_passed() {
        let source = r"import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.RIPEMD160Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.OpenSSLPBEParametersGenerator;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.util.DigestFactory;
class A {
    void none() {
        new PKCS5S2ParametersGenerator();
        new OpenSSLPBEParametersGenerator(/* nothing */);
    }
    void read() {
        new OpenSSLPBEParametersGenerator(new SHA256Digest());
        new OpenSSLPBEParametersGenerator(DigestFactory.createSHA512_256());
    }
    void notRead(Digest digest) {
        new OpenSSLPBEParametersGenerator(digest);
        new OpenSSLPBEParametersGenerator(pick());
        new PKCS5S2ParametersGenerator(DigestFactory.createSHA1PRF());
        new PKCS5S2ParametersGenerator(null);
    }
    void noFamily() {
        new OpenSSLPBEParametersGenerator(new RIPEMD160Digest());
    }
    Digest pick() { return null; }
}
";
        let scan = scan(source);
        assert!(!scan.syntax_errors);
        let policy = Policy::default();
        let seen: Vec<(String, Verdict)> = scan
            .findings
            .iter()
            .map(|finding| (finding.variant_name(), policy.verdict_of(finding)))
            .collect();
        let expected = [
            ("PBKDF2-HMAC-SHA1", Verdict::Fine),
            ("EVP_BytesToKey-MD5", Verdict::WeakNow),
            ("EVP_BytesToKey-SHA256", Verdict::Fine),
            ("EVP_BytesToKey-SHA512/256", Verdict::Fine),
            // MD5 would be an alert for code that may hash with another.
            ("EVP_BytesToKey", Verdict::Unknown),
            ("EVP_BytesToKey", Verdict::Unknown),
            ("PBKDF2", Verdict::Fine),
            ("PBKDF2", Verdict::Fine),
            // A digest with no family stays beside the class.
            ("EVP_BytesToKey", Verdict::Unknown),
            ("RIPEMD160", Verdict::Unknown),
        ];
        assert_eq!(
            seen,
            expected.map(|(name, verdict)| (name.to_owned(), verdict))
        );
    }

    #[test]
    fn what_derives_a_key_says_so() {
        let source = r#"import javax.crypto.KDF;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.generators.MGF1BytesGenerator;
class A {
    static final String UNUSED = "HKDF-SHA512";
    void derive(String name) throws Exception {
        KDF.getInstance("HKDF-SHA256");
        KDF.getInstance(name);
        new HKDFBytesGenerator(new SHA256Digest());
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    }
    void other(byte[] bytes) throws Exception {
        SecretKeyFactory.getInstance("DESede");
        new MGF1BytesGenerator(new SHA256Digest());
        new SecretKeySpec(bytes, "HKDF-SHA256");
    }
}
"#;
        let scan = scan(source);
        assert!(!scan.syntax_errors);
        let deriving: Vec<u32> = scan
            .findings
            .iter()
            .filter(|finding| finding.functions.contains(&Function::KeyDerive))
            .filter_map(|finding| finding.location.line.map(LineNumber::get))
            .collect();
        assert_eq!(deriving, [10, 11, 12, 13]);
        assert_eq!(scan.findings.len(), 8);
    }

    #[test]
    fn a_default_digest_must_be_a_hash_the_name_table_has() {
        let rule = |digest: &str| {
            format!(
                r#"[[new]]
                id = "a"
                classes = ["a.Derivation"]
                algorithm = "PBKDF2"
                digest_argument = 0
                default_digest = "{digest}""#
            )
        };
        assert!(Analyzer::with_tables(&rule("SHA-1"), crate::NAMES).is_ok());
        for (digest, reason) in [
            ("AES", "default digest `AES` is not a hash"),
            ("SM3", "algorithm `SM3` is not in the name table"),
        ] {
            let error = Analyzer::with_tables(&rule(digest), crate::NAMES).unwrap_err();
            assert_eq!(error.to_string(), format!("rule `a`: {reason}"));
        }
    }

    #[test]
    fn a_digest_from_the_factory_is_read_as_the_class_it_returns() {
        let source = r"import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.engines.SM2Engine;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.signers.RSADigestSigner;
import org.bouncycastle.crypto.util.DigestFactory;
class A {
    void inline() {
        new RSADigestSigner(DigestFactory.createSHA1());
        new HMac(DigestFactory.createSHA1());
        new SM2Engine(DigestFactory.createSHA256());
    }
    void twin() {
        new HMac(DigestFactory.createSHA1PRF());
    }
    void held() {
        Digest digest = DigestFactory.createMD5();
        new HMac(digest);
    }
    void noFamily() {
        new HMac(DigestFactory.createSHAKE128());
    }
}
";
        assert!(!scan(source).syntax_errors);
        assert_eq!(
            names_seen(source),
            [
                "SHA1withRSA",
                "HMAC-SHA1",
                "SM2withSHA256",
                "HMAC",
                // Held in a variable, it is a plain hash.
                "MD5",
                "HMAC",
                "HMAC",
                "SHAKE128",
            ]
        );
    }

    #[test]
    fn a_curve_spec_joins_a_generator_under_any_elliptic_curve_name() {
        let source = r#"import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
class A {
    void mqv() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ECMQV");
        g.initialize(new ECGenParameterSpec("secp256r1"));
    }
    void cofactor() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ECDHC");
        g.initialize(new ECGenParameterSpec("secp384r1"));
    }
    void jdk() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EllipticCurve");
        g.initialize(new ECGenParameterSpec("secp521r1"));
    }
    void encryption() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ECIES");
        g.initialize(new ECGenParameterSpec("secp256r1"));
    }
    void montgomery() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("XDH");
        g.initialize(new ECGenParameterSpec("X25519"));
    }
}
"#;
        assert_eq!(
            names_seen(source),
            [
                "ECMQV-secp256r1",
                "ECDH-secp384r1",
                "EC-secp521r1",
                "ECIES-secp256r1",
                "X25519"
            ]
        );
    }

    #[test]
    fn a_curve_of_one_family_settles_the_key_wherever_it_is_named() {
        let source = r#"import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
class A {
    static final ECGenParameterSpec SPEC = new ECGenParameterSpec("X25519");
    void alone() {
        ECGenParameterSpec spec = new ECGenParameterSpec("x448");
    }
    void field() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("XDH");
        g.initialize(SPEC);
    }
    void ec() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("X25519"));
    }
    void signing() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ECDSA");
        g.initialize(new ECGenParameterSpec("X25519"));
    }
    void edwards() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EdDSA");
        g.initialize(new ECGenParameterSpec("Ed25519"));
        ECGenParameterSpec alone = new ECGenParameterSpec("ed448");
    }
    void byOid() {
        ECGenParameterSpec x = new ECGenParameterSpec("1.3.101.110");
        ECGenParameterSpec ed = new ECGenParameterSpec("1.3.101.113");
    }
}
"#;
        assert_eq!(
            names_seen(source),
            [
                "X25519",
                "X448",
                "XDH",
                "X25519",
                "ECDSA-X25519",
                "EdDSA-Ed25519",
                "EdDSA-Ed448",
                "X25519",
                "EdDSA-Ed448"
            ]
        );
    }

    #[test]
    fn a_size_that_picks_the_curve_of_an_xdh_key_names_it() {
        let source = r#"import java.security.KeyPairGenerator;
class A {
    void x25519() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("XDH");
        g.initialize(255);
    }
    void x448() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("XDH");
        g.initialize(448);
    }
    void bouncy() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("XDH", "BC");
        g.initialize(256);
    }
    void other() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("XDH");
        g.initialize(384);
    }
    void named() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("X25519");
        g.initialize(448);
    }
    void elliptic() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(255);
    }
}
"#;
        assert_eq!(
            names_seen(source),
            ["X25519", "X448", "X25519", "XDH-384", "X25519", "EC-255"]
        );
    }

    #[test]
    fn a_curve_spec_that_cannot_join_a_generator_is_its_own_finding() {
        let source = r#"import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
class A {
    void unknownCurve(String curve) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec(curve));
    }
    void unknownGenerator(String name) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(name);
        g.initialize(new ECGenParameterSpec("secp256r1"));
    }
    void otherFamily() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(new ECGenParameterSpec("secp256r1"));
    }
    void disagree(boolean b) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        if (b) { g.initialize(new ECGenParameterSpec("secp256r1")); }
        else { g.initialize(new ECGenParameterSpec("secp384r1")); }
    }
    void sizeAndCurve() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(256);
        g.initialize(new ECGenParameterSpec("secp256r1"));
    }
}
"#;
        assert_eq!(
            names_seen(source),
            [
                "EC",
                "EC",
                "unknown",
                "EC-secp256r1",
                "RSA",
                "EC-secp256r1",
                "EC",
                "EC-secp256r1",
                "EC-secp384r1",
                "EC",
                "EC-secp256r1",
            ]
        );
    }

    #[test]
    fn a_named_parameter_spec_names_what_its_generator_makes() {
        let source = r#"import java.security.KeyPairGenerator;
import java.security.spec.NamedParameterSpec;
class A {
    void agreement() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("XDH");
        g.initialize(new NamedParameterSpec("X25519"));
    }
    void signing() throws Exception {
        NamedParameterSpec spec = new NamedParameterSpec("Ed448");
        KeyPairGenerator g = KeyPairGenerator.getInstance("EdDSA");
        g.initialize(spec);
    }
    void sealing() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM");
        g.initialize(new NamedParameterSpec("ML-KEM-1024"));
    }
}
"#;
        assert_eq!(names_seen(source), ["X25519", "EdDSA-Ed448", "ML-KEM-1024"]);
    }

    #[test]
    fn a_named_parameter_spec_that_cannot_join_a_generator_is_its_own_finding() {
        let source = r#"import java.security.KeyPairGenerator;
import java.security.spec.NamedParameterSpec;
class A {
    void alone() {
        new NamedParameterSpec("X448");
    }
    void unknownSet(String name) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("XDH");
        g.initialize(new NamedParameterSpec(name));
    }
    void otherFamily() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(new NamedParameterSpec("X25519"));
    }
    void constant() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("XDH");
        g.initialize(NamedParameterSpec.X25519);
    }
}
"#;
        assert_eq!(
            names_seen(source),
            ["X448", "XDH", "unknown", "RSA", "X25519", "XDH"]
        );
    }

    #[test]
    fn a_named_parameter_spec_with_several_names_or_a_default_keeps_them_all() {
        let source = r#"import java.security.KeyPairGenerator;
import java.security.spec.NamedParameterSpec;
class A {
    void inline(boolean b) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("XDH");
        g.initialize(new NamedParameterSpec(b ? "X25519" : "X448"));
    }
    void throughALocal(boolean b) throws Exception {
        NamedParameterSpec spec = new NamedParameterSpec(b ? "Ed25519" : "Ed448");
        KeyPairGenerator g = KeyPairGenerator.getInstance("EdDSA");
        g.initialize(spec);
    }
    void fallback(String name) throws Exception {
        if (name == null) name = "ML-KEM-768";
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM");
        g.initialize(new NamedParameterSpec(name));
    }
}
"#;
        let named: Vec<(String, Confidence)> = found(source)
            .into_iter()
            .map(|(name, confidence, _)| (name, confidence))
            .collect();
        assert_eq!(
            named,
            [
                ("XDH".to_owned(), Confidence::High),
                ("X25519".to_owned(), Confidence::High),
                ("X448".to_owned(), Confidence::High),
                ("EdDSA-Ed25519".to_owned(), Confidence::High),
                ("EdDSA-Ed448".to_owned(), Confidence::High),
                ("EdDSA".to_owned(), Confidence::High),
                ("ML-KEM".to_owned(), Confidence::High),
                ("ML-KEM-768".to_owned(), Confidence::Default),
            ]
        );
    }

    #[test]
    fn a_parameter_set_that_is_text_joins_a_generator_as_a_number_does() {
        let source = r#"import java.security.KeyPairGenerator;
import java.security.spec.NamedParameterSpec;
class A {
    void known() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("SLH-DSA");
        g.initialize(new NamedParameterSpec("SLH-DSA-SHA2-128s"));
    }
    void fixedByTheName() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("SLH-DSA-SHAKE-256F");
        g.initialize(new NamedParameterSpec("SLH-DSA-SHAKE-256F"));
    }
    void either(boolean small) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("SLH-DSA");
        if (small) g.initialize(new NamedParameterSpec("SLH-DSA-SHA2-192s"));
        else g.initialize(new NamedParameterSpec("SLH-DSA-SHA2-192f"));
    }
}
"#;
        assert_eq!(
            names_seen(source),
            [
                "SLH-DSA-SHA2-128s",
                "SLH-DSA-SHAKE-256f",
                "SLH-DSA",
                "SLH-DSA-SHA2-192s",
                "SLH-DSA-SHA2-192f",
            ]
        );
    }

    #[test]
    fn sm4_names_the_mode_it_runs_in_and_has_no_verdict() {
        let source = r"import org.bouncycastle.crypto.engines.SM4Engine;
import org.bouncycastle.crypto.macs.CMac;
import org.bouncycastle.crypto.modes.*;
class A {
    void a() {
        new CBCBlockCipher(new SM4Engine());
        GCMBlockCipher.newInstance(new SM4Engine());
        new CFBBlockCipher(new SM4Engine(), 128);
        new CMac(new SM4Engine());
    }
}
";
        assert_eq!(
            names_seen(source),
            ["SM4-CBC", "SM4-GCM", "SM4-CFB", "SM4-CMAC"]
        );
    }

    #[test]
    fn an_sm3_digest_passed_inline_is_reported_beside_the_class() {
        let source = r"import org.bouncycastle.crypto.digests.SM3Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.signers.SM2Signer;
class A {
    void a() {
        new HMac(new SM3Digest());
        new SM2Signer(new SM3Digest());
    }
}
";
        assert_eq!(names_seen(source), ["HMAC", "SM3", "SM2", "SM3"]);
    }

    #[test]
    fn a_feedback_mode_takes_its_engine_and_is_dropped_without_one() {
        let source = r"import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.*;
import org.bouncycastle.crypto.modes.*;
class A {
    void inline() {
        new CFBBlockCipher(new DESEngine(), 8);
        new OFBBlockCipher(new DESedeEngine(), 64);
    }
    void builtElsewhere() {
        BlockCipher engine = new AESEngine();
        new CFBBlockCipher(engine, 128);
        new OFBBlockCipher(engine, 128);
    }
    void noRuleForTheEngine() {
        new CFBBlockCipher(new TwofishEngine(), 128);
    }
}
";
        assert_eq!(
            names_seen(source),
            ["DES-CFB", "3DES-OFB", "AES", "unknown"]
        );
    }

    #[test]
    fn a_curve_spec_given_to_parameters_stays_its_own_finding() {
        let source = r#"import java.security.AlgorithmParameters;
import java.security.spec.ECGenParameterSpec;
class A {
    void known() throws Exception {
        AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
        p.init(new ECGenParameterSpec("secp256r1"));
    }
    void unknown(String curve) throws Exception {
        AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
        p.init(new ECGenParameterSpec(curve));
    }
}
"#;
        assert_eq!(names_seen(source), ["EC", "EC-secp256r1", "EC", "EC"]);
    }

    #[test]
    fn a_parameter_generator_takes_the_size_it_is_given() {
        let source = r#"import java.security.*;
class A {
    void weak() throws Exception {
        AlgorithmParameterGenerator g = AlgorithmParameterGenerator.getInstance("DH");
        g.init(512);
    }
    void withRandom() throws Exception {
        AlgorithmParameterGenerator g = AlgorithmParameterGenerator.getInstance("DSA");
        g.init(2048, new SecureRandom());
    }
    void fromTheCaller(int bits) throws Exception {
        AlgorithmParameterGenerator g = AlgorithmParameterGenerator.getInstance("DH");
        g.init(bits);
    }
}
"#;
        assert_eq!(names_seen(source), ["DH-512", "DSA-2048", "DH"]);
    }

    #[test]
    fn oaep_names_rsa_in_a_call_and_nothing_in_a_constant() {
        let source = r#"import java.security.AlgorithmParameters;
class A {
    static final String PADDING = "OAEP";
    static final String UNUSED = "OAEP";
    void literal() throws Exception { AlgorithmParameters.getInstance("OAEP"); }
    void constant() throws Exception { AlgorithmParameters.getInstance(PADDING); }
}
"#;
        assert_eq!(names_seen(source), ["RSA-OAEP", "RSA-OAEP"]);
    }

    #[test]
    fn a_curve_spec_matches_through_its_imports_or_its_full_name() {
        let source = r#"import java.security.spec.*;
class A {
    Object full() { return new java.security.spec.ECGenParameterSpec("secp256r1"); }
    Object imported() { return new ECGenParameterSpec("secp384r1"); }
    Object other() { return new org.example.ECGenParameterSpec("secp521r1"); }
    Object hidden() {
        class ECGenParameterSpec { ECGenParameterSpec(String name) {} }
        return new ECGenParameterSpec("secp521r1");
    }
}
"#;
        assert_eq!(names_seen(source), ["EC-secp256r1", "EC-secp384r1"]);

        let symbols: Vec<Option<String>> = scan(source)
            .findings
            .iter()
            .map(|finding| finding.symbol.clone())
            .collect();
        assert_eq!(
            symbols,
            [
                Some("new ECGenParameterSpec".to_owned()),
                Some("new ECGenParameterSpec".to_owned())
            ]
        );
    }

    #[test]
    fn a_constant_no_matched_call_reads_is_reported_at_low_confidence() {
        type Reported<'a> = (String, u32, Option<&'a str>, Option<&'a str>, Confidence);
        let source = r#"import javax.crypto.Cipher;
class Crypto {
    static final String READ = "AES/GCM/NoPadding";
    static final String HANDED_ON = "SHA256withRSA";
    void a() throws Exception {
        Cipher.getInstance(READ);
        wrapper(HANDED_ON);
    }
    static class Nested { static final String DIGEST = "SHA-256"; }
    void b() {
        class Local { static final String MAC = "HmacSHA256"; }
    }
}
"#;
        let scan = scan(source);
        let constants: Vec<Reported<'_>> = scan
            .findings
            .iter()
            .filter(|finding| finding.kind == FindingKind::NameConstant)
            .map(|finding| {
                (
                    finding.variant_name(),
                    finding.location.line.map_or(0, LineNumber::get),
                    finding.symbol.as_deref(),
                    finding.snippet.as_deref(),
                    finding.confidence,
                )
            })
            .collect();
        assert_eq!(
            constants,
            [
                (
                    "SHA256withRSA".to_owned(),
                    4,
                    Some("Crypto.HANDED_ON"),
                    Some("static final String HANDED_ON = \"SHA256withRSA\";"),
                    Confidence::Low
                ),
                (
                    "SHA-256".to_owned(),
                    9,
                    Some("Crypto.Nested.DIGEST"),
                    Some("static final String DIGEST = \"SHA-256\";"),
                    Confidence::Low
                ),
                (
                    "HMAC-SHA256".to_owned(),
                    11,
                    Some("Local.MAC"),
                    Some("static final String MAC = \"HmacSHA256\";"),
                    Confidence::Low
                ),
            ]
        );
        for finding in &scan.findings {
            if finding.kind == FindingKind::NameConstant {
                assert_eq!(finding.rule_id.as_str(), "java/name-constant");
                assert!(finding.functions.is_empty());
            }
        }
        // In the order of the file, calls and constants together.
        assert_eq!(
            seen(source),
            [
                named("SHA256withRSA", 4),
                named("AES-GCM", 6),
                named("SHA-256", 9),
                named("HMAC-SHA256", 11),
            ]
        );
    }

    #[test]
    fn a_signature_call_over_a_hash_the_table_lacks_keeps_its_algorithm() {
        let source = r#"import java.security.Signature;
class A {
    static final String OLD = "RIPEMD160withRSA";
    void a() throws Exception {
        Signature.getInstance("RIPEMD160withRSA");
        Signature.getInstance("SM3withSM2");
        Signature.getInstance("DSA");
        java.security.KeyPairGenerator.getInstance("DSA");
    }
}
"#;
        // Signing under the bare name `DSA` hashes with SHA-1; a DSA key has no hash.
        assert_eq!(
            names_seen(source),
            ["RIPEMD160withRSA", "SM3withSM2", "SHA1withDSA", "DSA"]
        );
    }

    #[test]
    fn a_constant_whose_name_has_other_meanings_is_not_reported() {
        for value in [
            "EC",
            "rsa",
            " DH ",
            "Sha",
            "hello",
            "Twofish",
            "IDEA",
            "tea",
            "RC5",
            "idea/plugins",
            "blowfish/images",
            "AES/GCM",
            "SHA256withNOTHING",
            "PSS",
            "DSS",
            "signWithRSA",
            "RIPEMD160withRSA",
        ] {
            let source = format!("class A {{ static final String NAME = \"{value}\"; }}\n");
            assert_eq!(names_seen(&source), Vec::<String>::new(), "{value}");
        }
        // The spellings that mean only the algorithm are reported.
        for value in [
            "RSAEncryption",
            "DiffieHellman",
            "SHA1",
            "ECDSA",
            "Blowfish",
            "IDEA/CBC/PKCS5Padding",
        ] {
            let source = format!("class A {{ static final String NAME = \"{value}\"; }}\n");
            assert_eq!(names_seen(&source).len(), 1, "{value}");
        }
    }

    #[test]
    fn a_deeply_nested_constant_names_its_innermost_types() {
        let depth = 20;
        let source = format!(
            "{}static final String NAME = \"AES\";{}\n",
            nest(
                &(0..depth)
                    .map(|level| format!("T{level}"))
                    .collect::<Vec<_>>()
            ),
            " }".repeat(depth)
        );
        let scan = scan(&source);
        let symbol = scan.findings[0].symbol.as_deref().unwrap();
        assert!(symbol.starts_with("….T12."), "{symbol}");
        assert!(symbol.ends_with(".T19.NAME"), "{symbol}");
    }

    #[test]
    fn many_locals_of_one_name_are_each_read_where_they_are_in_scope() {
        let methods = 20_000;
        let source = format!(
            "import javax.crypto.Cipher;\nclass A {{\n{}}}\n",
            "void a() throws Exception { String name = \"AES\"; Cipher.getInstance(name); }\n\
             void b(String name) throws Exception { Cipher.getInstance(name); name = \"DES\"; }\n"
                .repeat(methods)
        );
        let names = names_seen(&source);

        assert_eq!(names.len(), methods * 2);
        for pair in names.chunks(2) {
            assert_eq!(pair, ["AES", "unknown"]);
        }
    }

    #[test]
    fn many_generators_each_take_their_own_size() {
        let methods = 10_000;
        let source = format!(
            "import java.security.KeyPairGenerator;\nclass A {{\n{}}}\n",
            "void a() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(2048); }\n"
                .repeat(methods)
        );
        let names = names_seen(&source);

        assert_eq!(names.len(), methods);
        assert!(names.iter().all(|name| name == "RSA-2048"));
    }

    #[test]
    fn a_call_rule_can_read_a_curve() {
        let rules = r#"
            [[call]]
            id = "test/curves"
            classes = ["org.example.Curves"]
            method = "byName"
            algorithm = "EC"
            curve_argument = 0
        "#;
        let analyzer = Analyzer::with_tables(rules, crate::NAMES).unwrap();
        let source = "import org.example.Curves;\n\
                      class A { Object a() { return Curves.byName(\"P-256\"); } }\n";
        let scan = analyzer
            .scan(
                Path::new("Sample.java"),
                source.as_bytes(),
                &ClassFiles::default(),
            )
            .unwrap();

        let [finding] = scan.findings.as_slice() else {
            panic!("expected one finding, got {:?}", scan.findings);
        };
        assert_eq!(finding.variant_name(), "EC-secp256r1");
        assert_eq!(finding.symbol.as_deref(), Some("Curves.byName"));
        assert_eq!(finding.confidence, Confidence::High);

        // A name that fixes its curve keeps it.
        let fixed = Analyzer::with_tables(&rules.replace("\"EC\"", "\"Ed25519\""), crate::NAMES)
            .unwrap()
            .scan(
                Path::new("Sample.java"),
                source.as_bytes(),
                &ClassFiles::default(),
            )
            .unwrap();
        let names: Vec<String> = fixed.findings.iter().map(Finding::variant_name).collect();
        assert_eq!(names, ["EdDSA-Ed25519"]);
    }

    #[test]
    fn a_curve_spec_held_in_a_constant_stays_its_own_finding() {
        let source = r#"import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
class A {
    static final ECGenParameterSpec SPEC = new ECGenParameterSpec("secp256r1");
    void a() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(SPEC);
    }
}
"#;
        assert_eq!(names_seen(source), ["EC-secp256r1", "EC"]);
    }

    #[test]
    fn a_size_the_name_fixes_is_kept() {
        let source = r#"import javax.crypto.KeyGenerator;
class A { void a() throws Exception { KeyGenerator k = KeyGenerator.getInstance("AES_256"); k.init(128); } }
"#;
        assert_eq!(names_seen(source), ["AES-256"]);
    }

    #[test]
    fn a_curve_the_name_fixes_takes_no_size() {
        // The curve says the size. With one beside it, these generators
        // would be other assets than the same ones left uninitialized.
        let source = r#"import java.security.KeyPairGenerator;
class A {
    void a() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("Ed25519");
        g.initialize(255);
    }
    void b() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("Ed448");
        g.initialize(448);
    }
    void c() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EdDSA");
        g.initialize(255);
    }
}
"#;
        assert_eq!(
            names_seen(source),
            ["EdDSA-Ed25519", "EdDSA-Ed448", "EdDSA-255"]
        );
    }

    #[test]
    fn a_constant_typed_with_the_full_name_of_string_is_reported() {
        let source = "class A { static final java.lang.String NAME = \"AES\"; }\n";
        assert_eq!(names_seen(source), ["AES"]);
    }

    #[test]
    fn a_fixed_algorithm_must_be_in_the_name_table() {
        let rules = r#"
            [[new]]
            id = "test/made-up"
            classes = ["org.example.Thing"]
            algorithm = "Twofish"
        "#;
        let error = Analyzer::with_tables(rules, crate::NAMES).unwrap_err();
        assert_eq!(
            error.to_string(),
            "rule `test/made-up`: algorithm `Twofish` is not in the name table; \
             a name with no family goes in `unrated`"
        );

        let scheme = r#"
            [[new]]
            id = "test/made-up"
            classes = ["org.example.Thing"]
            engine_argument = 0
            engine_family = { ECDH = "Twofish" }
        "#;
        let error = Analyzer::with_tables(scheme, crate::NAMES).unwrap_err();
        assert_eq!(
            error.to_string(),
            "rule `test/made-up`: algorithm `Twofish` is not in the name table"
        );
        let hashed = scheme.replace("\"Twofish\"", "\"ECIESwithSHA256\"");
        let error = Analyzer::with_tables(&hashed, crate::NAMES).unwrap_err();
        assert_eq!(
            error.to_string(),
            "rule `test/made-up`: scheme `ECIESwithSHA256` names more than a family"
        );
        let unlisted = scheme.replace(
            "\"Twofish\" }",
            "\"ECIES\" }\n            default_engine = \"DH\"",
        );
        let error = Analyzer::with_tables(&unlisted, crate::NAMES).unwrap_err();
        assert_eq!(
            error.to_string(),
            "rule `test/made-up`: default engine `DH` is of no family `engine_family` lists"
        );
        let listed = unlisted.replace("\"DH\"", "\"ECDH\"");
        assert!(Analyzer::with_tables(&listed, crate::NAMES).is_ok());

        let default = r#"
            [[new]]
            id = "test/made-up"
            classes = ["org.example.Thing"]
            engine_argument = 0
            default_engine = "Twofish"
        "#;
        let error = Analyzer::with_tables(default, crate::NAMES).unwrap_err();
        assert_eq!(
            error.to_string(),
            "rule `test/made-up`: algorithm `Twofish` is not in the name table"
        );
    }

    #[test]
    fn a_rule_cuts_down_only_sha_512() {
        let rules = |algorithm: &str, from: u32| {
            format!(
                "[[new]]\nid = \"test/cut\"\nclasses = [\"org.example.Cut\"]\n\
                 {algorithm}\nkey_size_argument = 0\ntruncated_from = {from}\n"
            )
        };
        let sha2 = "algorithm = \"SHA-512/256\"";
        assert!(Analyzer::with_tables(&rules(sha2, 512), crate::NAMES).is_ok());
        for (algorithm, from) in [
            (sha2, 521),
            ("algorithm = \"SHA3-512\"", 512),
            ("unrated = \"ODD\"", 512),
        ] {
            let error = Analyzer::with_tables(&rules(algorithm, from), crate::NAMES).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "rule `test/cut`: `truncated_from = {from}` is not SHA-2 cut down from SHA-512"
                )
            );
        }
    }

    #[test]
    fn an_unrated_algorithm_must_not_be_in_the_name_table() {
        let rules = r#"
            [[new]]
            id = "test/made-up"
            classes = ["org.example.Thing"]
            unrated = "SHA-256"
        "#;
        let error = Analyzer::with_tables(rules, crate::NAMES).unwrap_err();
        assert_eq!(
            error.to_string(),
            "rule `test/made-up`: the name table reads `SHA-256`, so it is not `unrated`"
        );
        // A name the table reads through a pattern counts too, and so does
        // one it reads only as a signature.
        for known in ["HMACSHA256", "SHA256WITHRSA"] {
            let named = rules.replace("SHA-256", known);
            assert!(
                Analyzer::with_tables(&named, crate::NAMES).is_err(),
                "{known}"
            );
        }
        let lacking = rules.replace("SHA-256", "WHIRLPOOL");
        assert!(Analyzer::with_tables(&lacking, crate::NAMES).is_ok());
    }

    /// The imports of BouncyCastle's lightweight API that the tests use.
    const BC: &str = "import org.bouncycastle.crypto.engines.*;\n\
                      import org.bouncycastle.crypto.modes.*;\n\
                      import org.bouncycastle.crypto.encodings.*;\n\
                      import org.bouncycastle.crypto.signers.*;\n\
                      import org.bouncycastle.crypto.macs.*;\n\
                      import org.bouncycastle.crypto.digests.*;\n";

    #[test]
    fn code_built_inline_in_a_role_folds_into_what_it_is_passed_to() {
        let source = format!(
            "{BC}class A {{ void a() {{
    GCMBlockCipher.newInstance(AESEngine.newInstance());
    new OCBBlockCipher(new AESEngine(), new AESEngine());
    new GCMSIVBlockCipher();
    new ChaCha20Poly1305();
    new ChaCha20Poly1305(new Poly1305());
    new OAEPEncoding(new RSABlindedEngine());
    new PSSSigner(new RSAEngine(), new SHA256Digest(), 32);
    new DSADigestSigner(new ECDSASigner(), new SHA256Digest());
    new RSADigestSigner(new SHA256Digest());
    new HMac(new SHA256Digest());
    new CMac(new AESEngine());
    new GMac(GCMBlockCipher.newInstance(AESEngine.newInstance()));
    new Poly1305();
    new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));
}} }}
"
        );
        assert_eq!(
            seen(&source),
            [
                named("AES-GCM", 8),
                named("AES-OCB", 9),
                named("AES-GCM-SIV", 10),
                named("ChaCha20-Poly1305", 11),
                named("ChaCha20-Poly1305", 12),
                named("RSA-OAEP", 13),
                named("SHA256withRSA-PSS", 14),
                named("SHA256withECDSA", 15),
                named("SHA256withRSA", 16),
                named("HMAC-SHA256", 17),
                named("AES-CMAC", 18),
                named("AES-GMAC", 19),
                named("Poly1305", 20),
                // The HMAC derives the nonce; its digest is not the signature's.
                named("ECDSA", 21),
                named("HMAC-SHA256", 21),
            ]
        );
    }

    #[test]
    fn a_folded_finding_keeps_the_outer_codes_rule_symbol_and_use() {
        let source = format!(
            "{BC}class A {{ Object a() {{ return GCMBlockCipher.newInstance(AESEngine.newInstance()); }} }}\n"
        );
        let scanned = scan(&source);
        let [finding] = scanned.findings.as_slice() else {
            panic!("expected one finding, got {:?}", scanned.findings);
        };
        assert_eq!(finding.rule_id.as_str(), "java/bc/gcm-block-cipher");
        assert_eq!(
            finding.symbol.as_deref(),
            Some("GCMBlockCipher.newInstance")
        );
        assert_eq!(finding.confidence, Confidence::High);
        assert_eq!(finding.resolved_primitive(), Some(Primitive::Ae));
        assert_eq!(
            finding.functions,
            BTreeSet::from([Function::Encrypt, Function::Decrypt])
        );

        let source = format!("{BC}class A {{ Object a() {{ return new AESEngine(); }} }}\n");
        let symbols: Vec<Option<String>> = scan(&source)
            .findings
            .into_iter()
            .map(|finding| finding.symbol)
            .collect();
        assert_eq!(symbols, [Some("new AESEngine".to_owned())]);
    }

    #[test]
    fn a_wrapper_given_an_engine_built_elsewhere_is_not_reported() {
        let source = format!(
            "{BC}class A {{ void a(BlockCipher engine, Mac mac) {{
    new GCMBlockCipher(engine);
    BlockCipher aes = new AESEngine();
    CBCBlockCipher.newInstance(aes);
    new GCMSIVBlockCipher(engine);
    new OAEPEncoding(engine, new SHA256Digest());
    new GMac(new GCMBlockCipher(engine));
    new DSADigestSigner(signer(), new SHA1Digest());
    new ChaCha20Poly1305(mac);
}} }}
"
        );
        // The engine is found where it is built. What a dropped wrapper
        // was also given is reported on its own, and a class that fixes
        // its algorithm is reported whatever it is given.
        assert_eq!(
            seen(&source),
            [
                named("AES", 9),
                named("SHA-256", 12),
                named("SHA-1", 14),
                named("ChaCha20-Poly1305", 15),
            ]
        );
    }

    #[test]
    fn a_second_engine_names_the_algorithm_when_the_first_is_built_elsewhere() {
        let source = format!(
            "{BC}class A {{ void a(BlockCipher engine) {{ new OCBBlockCipher(engine, new DESedeEngine()); }} }}\n"
        );
        assert_eq!(seen(&source), [named("3DES-OCB", 7)]);
    }

    #[test]
    fn a_class_that_fixes_its_algorithm_needs_no_engine_built_inline() {
        let source = format!(
            "{BC}class A {{ void a(AsymmetricBlockCipher engine) {{ new PSSSigner(engine, new SHA512Digest(), 64); }} }}\n"
        );
        assert_eq!(seen(&source), [named("SHA512withRSA-PSS", 7)]);
    }

    #[test]
    fn the_first_engine_that_folds_in_names_the_algorithm() {
        // BouncyCastle refuses both at run time; what is built still shows.
        let source = format!(
            "{BC}class A {{ void a(BlockCipher engine) {{
    new OCBBlockCipher(new AESEngine(), new DESedeEngine());
    new OCBBlockCipher(new CBCBlockCipher(engine), new DESedeEngine());
}} }}
"
        );
        assert_eq!(seen(&source), [named("AES-OCB", 8), named("3DES-OCB", 9)]);
    }

    #[test]
    fn a_default_engine_needs_every_engine_argument_left_out() {
        let rules = r#"
            [[new]]
            id = "test/engine"
            classes = ["org.example.Engine"]
            algorithm = "DES"

            [[new]]
            id = "test/pair"
            classes = ["org.example.Pair"]
            engine_argument = [0, 1]
            default_engine = "AES"
        "#;
        let analyzer = Analyzer::with_tables(rules, crate::NAMES).unwrap();
        let source = "import org.example.*;\n\
                      class A { void a(Engine engine) {\n\
                      new Pair();\n\
                      new Pair(engine);\n\
                      new Pair(new Engine());\n\
                      } }\n";
        let names: Vec<String> = analyzer
            .scan(
                Path::new("Sample.java"),
                source.as_bytes(),
                &ClassFiles::default(),
            )
            .unwrap()
            .findings
            .iter()
            .map(Finding::variant_name)
            .collect();
        assert_eq!(names, ["AES", "DES"]);
    }

    #[test]
    fn an_engine_in_parentheses_or_a_cast_still_folds() {
        let source = format!(
            "{BC}class A {{ void a() {{
    new GCMBlockCipher((BlockCipher) (new AESEngine()));
    new HMac(((Digest) new SHA1Digest()));
    new CMac(( /* the engine */ new DESedeEngine()));
}} }}
"
        );
        assert_eq!(
            seen(&source),
            [
                named("AES-GCM", 8),
                named("HMAC-SHA1", 9),
                named("3DES-CMAC", 10)
            ]
        );
    }

    #[test]
    fn a_mask_generation_digest_folds_in_as_a_part() {
        let source = format!(
            "{BC}class A {{ void a() {{
    new OAEPEncoding(new RSAEngine(), new SHA256Digest(), new SHA1Digest(), null);
    new PSSSigner(new RSAEngine(), new SHA256Digest(), new SHA1Digest(), 32);
}} }}
"
        );
        assert_eq!(names_seen(&source), ["RSA-OAEP", "SHA256withRSA-PSS"]);
    }

    #[test]
    fn a_digest_folds_in_with_its_length_and_truncation() {
        let source = format!(
            "{BC}class A {{ void a() {{
    new HMac(new SHA3Digest(512));
    new HMac(new MD5Digest());
}} }}
"
        );
        assert_eq!(names_seen(&source), ["HMAC-SHA3-512", "HMAC-MD5"]);

        let rules = r#"
            [[new]]
            id = "test/cut"
            classes = ["org.example.Cut"]
            algorithm = "SHA-512/256"

            [[new]]
            id = "test/tagger"
            classes = ["org.example.Tagger"]
            algorithm = "HMAC"
            digest_argument = 0
        "#;
        let analyzer = Analyzer::with_tables(rules, crate::NAMES).unwrap();
        let source = "import org.example.*;\n\
                      class A { void a() { new Tagger(new Cut()); } }\n";
        let names: Vec<String> = analyzer
            .scan(
                Path::new("Sample.java"),
                source.as_bytes(),
                &ClassFiles::default(),
            )
            .unwrap()
            .findings
            .iter()
            .map(Finding::variant_name)
            .collect();
        assert_eq!(names, ["HMAC-SHA512/256"]);
    }

    #[test]
    fn a_digest_role_takes_only_a_hash() {
        // Java would not compile this. A digest role still folds in only
        // a hash, so nothing is lost.
        let source = format!("{BC}class A {{ void a() {{ new HMac(new AESEngine()); }} }}\n");
        assert_eq!(seen(&source), [named("HMAC", 7), named("AES", 7)]);
    }

    #[test]
    fn a_nested_match_outside_any_role_is_its_own_finding() {
        let source =
            format!("{BC}class A {{ void a() {{ new SM2Signer(new SHA256Digest()); }} }}\n");
        assert_eq!(seen(&source), [named("SM2", 7), named("SHA-256", 7)]);
    }

    #[test]
    fn a_class_with_an_unrated_algorithm_reads_as_its_jca_name_does() {
        let source = format!(
            "{BC}import java.security.MessageDigest;
class A {{ void a() throws Exception {{
    new RIPEMD160Digest();
    MessageDigest.getInstance(\"ripemd160\");
}} }}
"
        );
        let scan = scan(&source);
        let [class, jca] = scan.findings.as_slice() else {
            panic!("expected two findings, got {:?}", scan.findings);
        };
        assert_eq!(class.rule_id.as_str(), "java/bc/ripemd160-digest");
        assert_eq!(
            class.algorithm,
            Some(Algorithm::Other("RIPEMD160".to_owned()))
        );
        assert_eq!(class.algorithm, jca.algorithm);
        assert_eq!(class.parameters, jca.parameters);
        assert_eq!(class.variant_name(), "RIPEMD160");
        assert_eq!(class.resolved_primitive(), jca.resolved_primitive());
        assert_eq!(class.primitive, Some(Primitive::Hash));
        assert_eq!(class.functions, BTreeSet::from([Function::Digest]));
        assert_eq!(class.symbol.as_deref(), Some("new RIPEMD160Digest"));
        assert_eq!(class.confidence, Confidence::High);
    }

    #[test]
    fn an_unrated_digest_built_inline_is_reported_beside_what_takes_it() {
        // The class that takes it stays as it is when the digest cannot
        // be read: it has no digest, and the same name and verdict.
        let source = format!(
            "{BC}class A {{ void a(Digest held) {{
    new HMac(new RIPEMD160Digest());
    new HMac(held);
    new RSADigestSigner(new RIPEMD160Digest());
    new RSADigestSigner(held);
    new PSSSigner(new RSAEngine(), new RIPEMD160Digest(), 20);
    new OAEPEncoding(new RSAEngine(), new SHA256Digest(), new RIPEMD160Digest(), null);
}} }}
"
        );
        assert_eq!(
            seen(&source),
            [
                named("HMAC", 8),
                named("RIPEMD160", 8),
                named("HMAC", 9),
                named("RSA", 10),
                named("RIPEMD160", 10),
                named("RSA", 11),
                named("RSA-PSS", 12),
                named("RIPEMD160", 12),
                // A part folds in and changes nothing, whatever it is.
                named("RSA-OAEP", 13),
            ]
        );
    }

    #[test]
    fn a_constructor_rule_reads_a_name_from_its_argument() {
        let source = r#"import java.security.PrivateKey;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
class A {
    static final String NAME = "SHA256withECDSA";
    void a(PrivateKey key) throws Exception {
        new JcaContentSignerBuilder("SHA256WithRSAEncryption").build(key);
        new JcaContentSignerBuilder(NAME).setProvider("BC").build(key);
        new JcaContentSignerBuilder("SHA256withRSAandMGF1");
        new JcaContentSignerBuilder(key.getAlgorithm());
    }
}
"#;
        // The constant a constructor reads is not reported on its own.
        assert_eq!(
            seen(source),
            [
                named("SHA256withRSA", 6),
                named("SHA256withECDSA", 7),
                named("SHA256withRSA-PSS", 8),
                named("unknown", 9),
            ]
        );
        let scan = scan(source);
        let first = &scan.findings[0];
        assert_eq!(first.rule_id.as_str(), "java/bc/jca-content-signer-builder");
        assert_eq!(first.kind, FindingKind::SourceCall);
        assert_eq!(first.symbol.as_deref(), Some("new JcaContentSignerBuilder"));
        assert_eq!(first.primitive, Some(Primitive::Signature));
        assert_eq!(first.functions, BTreeSet::from([Function::Sign]));
        assert_eq!(first.confidence, Confidence::High);
        assert_eq!(scan.findings[3].confidence, Confidence::Medium);
    }

    #[test]
    fn a_secret_key_factory_reads_a_plain_name() {
        let source = r#"import javax.crypto.SecretKeyFactory;
class A {
    void a(String name) throws Exception {
        SecretKeyFactory.getInstance("DES");
        SecretKeyFactory.getInstance("DESede", "SunJCE");
        SecretKeyFactory.getInstance("PBEWithMD5AndDES");
        SecretKeyFactory.getInstance("PBEWithHmacSHA256AndAES_256");
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        SecretKeyFactory.getInstance(name);
    }
}
"#;
        assert_eq!(
            seen(source),
            [
                named("DES", 4),
                named("3DES", 5),
                named("PBEWithMD5AndDES", 6),
                named("PBEWithHmacSHA256AndAES_256", 7),
                named("PBKDF2-HMAC-SHA256", 8),
                named("unknown", 9),
            ]
        );
        let scan = scan(source);
        assert_eq!(
            scan.findings[0].symbol.as_deref(),
            Some("SecretKeyFactory.getInstance")
        );
        assert_eq!(
            scan.findings[0].rule_id.as_str(),
            "java/jca/secret-key-factory"
        );
    }

    #[test]
    fn a_nist_curve_lookup_reads_the_curve_by_its_nist_name() {
        let source = r#"import org.bouncycastle.asn1.nist.NISTNamedCurves;
class A {
    void a(String name) {
        NISTNamedCurves.getByName("P-256");
        NISTNamedCurves.getByName(name);
        NISTNamedCurves.getName(null);
    }
}
"#;
        assert_eq!(seen(source), [named("EC-secp256r1", 4), named("EC", 5)]);
    }

    #[test]
    fn a_default_engine_stands_in_only_when_no_engine_is_passed() {
        let source = format!(
            "{BC}class A {{ void a(BlockCipher engine) {{
    new GCMSIVBlockCipher();
    new GCMSIVBlockCipher(new DESedeEngine());
    new GCMSIVBlockCipher(engine);
    new GCMSIVBlockCipher(new CamelliaEngine());
}} }}
"
        );
        assert_eq!(
            seen(&source),
            [
                named("AES-GCM-SIV", 8),
                named("3DES-GCM-SIV", 9),
                named("unknown", 11)
            ]
        );
    }

    #[test]
    fn an_inline_engine_no_rule_names_leaves_a_finding_with_no_algorithm() {
        let source = format!(
            "{BC}class A {{ void a(BlockCipher engine, Engines engines) {{
    new CBCBlockCipher(new SerpentEngine());
    new CMac((BlockCipher) (TwofishEngine.newInstance()));
    new GCMBlockCipher(new BlockCipher() {{ }});
    new GMac(new GCMBlockCipher(new CamelliaEngine()));
    new CBCBlockCipher(engine);
    new GMac(new GCMBlockCipher(engine));
    new CBCBlockCipher(engines.next());
    new CBCBlockCipher(newInstance());
}} }}
"
        );
        let scan = scan(&source);
        let found: Vec<(&str, u32)> = scan
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.rule_id.as_str(),
                    finding.location.line.map_or(0, LineNumber::get),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("java/bc/cbc-block-cipher", 8),
                ("java/bc/cmac", 9),
                ("java/bc/gcm-block-cipher", 10),
                ("java/bc/gmac", 11)
            ]
        );
        // No mode either: findings with no algorithm share one component.
        for finding in &scan.findings {
            assert_eq!(finding.algorithm, None);
            assert_eq!(finding.parameters, Parameters::default());
            assert_eq!(finding.confidence, Confidence::Medium);
        }
        assert_eq!(
            scan.findings.first().and_then(|f| f.snippet.as_deref()),
            Some("new CBCBlockCipher(new SerpentEngine())")
        );
    }

    #[test]
    fn a_finding_with_no_algorithm_folds_in_nothing_but_its_engine() {
        // The SHA-1 here must keep its own verdict.
        let source = format!(
            "{BC}class A {{ void a() {{
    new DSADigestSigner(new GOST3410Signer(), new SHA1Digest());
    new OAEPEncoding(new NaccacheSternEngine(), new SHA256Digest());
    new CBCBlockCipher(new Logged(new AESEngine()));
}} }}
"
        );
        assert_eq!(
            seen(&source),
            [
                named("unknown", 8),
                named("SHA-1", 8),
                named("unknown", 9),
                named("SHA-256", 9),
                named("unknown", 10),
                named("AES", 10)
            ]
        );
    }

    #[test]
    fn a_key_size_argument_wins_over_the_size_the_name_fixes() {
        let source = format!(
            "{BC}class A {{
    static final int SIZE = 384;
    void a(int bits, byte[] state) {{
        new SHA3Digest();
        new SHA3Digest(512);
        new SHA3Digest(SIZE);
        new SHA3Digest((224));
        new SHA3Digest((int) (SIZE));
        new SHA3Digest(bits);
        new SHA3Digest(state);
    }}
}}
"
        );
        assert_eq!(
            names_seen(&source),
            [
                "SHA3-256", "SHA3-512", "SHA3-384", "SHA3-224", "SHA3-384", "SHA-3", "SHA-3"
            ]
        );

        // A size the code passes replaces a truncation the name fixes too.
        let rules = r#"
            [[new]]
            id = "test/cut"
            classes = ["org.example.Cut"]
            algorithm = "SHA-512/256"
            key_size_argument = 0
        "#;
        let analyzer = Analyzer::with_tables(rules, crate::NAMES).unwrap();
        let source = "import org.example.Cut;\n\
                      class A { void a() { new Cut(); new Cut(384); } }\n";
        let names: Vec<String> = analyzer
            .scan(
                Path::new("Sample.java"),
                source.as_bytes(),
                &ClassFiles::default(),
            )
            .unwrap()
            .findings
            .iter()
            .map(Finding::variant_name)
            .collect();
        assert_eq!(names, ["SHA-512/256", "SHA-384"]);

        // `SHA512tDigest` says what the size is cut down from.
        let source = format!(
            "{BC}class A {{ void a(int bits) {{
        new SHA512tDigest(256);
        new SHA512tDigest(224);
        new SHA512tDigest(bits);
        new HMac(new SHA512tDigest(256));
        new RSADigestSigner(new SHA384Digest());
    }}
}}
"
        );
        assert_eq!(
            names_seen(&source),
            [
                "SHA-512/256",
                "SHA-512/224",
                "SHA-512/t",
                "HMAC-SHA512/256",
                "SHA384withRSA"
            ]
        );
    }

    #[test]
    fn rsa_key_generation_parameters_fold_into_the_generator_they_initialize() {
        let source = "import java.math.BigInteger;
import java.security.SecureRandom;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;
class A {
    void a(BigInteger e, SecureRandom random) {
        RSAKeyPairGenerator inline = new RSAKeyPairGenerator();
        inline.init(new RSAKeyGenerationParameters(e, random, 2048, 80));
    }
    void b(BigInteger e, SecureRandom random) {
        RSAKeyGenerationParameters parameters = new RSAKeyGenerationParameters(e, random, 3072, 80);
        RSAKeyPairGenerator local = new RSAKeyPairGenerator();
        local.init(parameters);
    }
    Object c(BigInteger e, SecureRandom random) {
        return new RSAKeyGenerationParameters(e, random, 1024, 80);
    }
}
";
        assert_eq!(
            seen(source),
            [
                named("RSA-2048", 7),
                named("RSA-3072", 12),
                named("RSA-1024", 16)
            ]
        );
    }

    #[test]
    fn a_curve_looked_up_by_name_is_ec_on_that_curve() {
        let source = "import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;
class A {
    static final X9ECParameters CURVE = CustomNamedCurves.getByName(\"secp256k1\");
    Object a() { return org.bouncycastle.asn1.sec.SECNamedCurves.getByName(\"P-256\"); }
    Object b() { return org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec(\"prime256v1\"); }
    Object c(String name) { return org.bouncycastle.asn1.x9.ECNamedCurveTable.getByName(name); }
}
";
        assert_eq!(
            seen(source),
            [
                named("EC-secp256k1", 4),
                named("EC-secp256r1", 5),
                named("EC-secp256r1", 6),
                named("EC", 7),
            ]
        );
    }

    #[test]
    fn a_post_quantum_class_matches_under_its_old_package_too() {
        let source = "import java.security.SecureRandom;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
class A { Object a(SecureRandom random) { return new MLKEMGenerator(random); } }
";
        assert_eq!(seen(source), [named("ML-KEM", 3)]);
    }

    #[test]
    fn streamlined_ntru_prime_has_one_name_and_no_verdict_by_class_or_by_jca_name() {
        let source = "import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import org.bouncycastle.pqc.crypto.ntruprime.*;
class A { void a(SecureRandom random, SNTRUPrimePrivateKeyParameters key) throws Exception {
    new SNTRUPrimeKeyPairGenerator();
    new SNTRUPrimeKEMGenerator(random);
    new SNTRUPrimeKEMExtractor(key);
    KeyPairGenerator.getInstance(\"SNTRUPrime\", \"BCPQC\");
} }
";
        let scan = scan(source);
        let [pair, generator, extractor, jca] = scan.findings.as_slice() else {
            panic!("expected four findings, got {:?}", scan.findings);
        };
        // No family in the name table, so no verdict, by class or by name.
        let unrated = Some(Algorithm::Other("SNTRUPRIME".to_owned()));
        for finding in [pair, generator, extractor, jca] {
            assert_eq!(finding.algorithm, unrated);
            assert_eq!(finding.confidence, Confidence::High);
        }
        assert_eq!(
            pair.rule_id.as_str(),
            "java/bc/sntruprime-key-pair-generator"
        );
        assert_eq!(pair.functions, BTreeSet::from([Function::Keygen]));
        assert_eq!(generator.functions, BTreeSet::from([Function::Encapsulate]));
        assert_eq!(extractor.functions, BTreeSet::from([Function::Decapsulate]));
        // The classes say what the algorithm is for. The name alone does
        // not, so a report keeps a key made by name apart from the classes.
        for class in [pair, generator, extractor] {
            assert_eq!(class.primitive, Some(Primitive::Kem));
        }
        assert_eq!(jca.primitive, None);
    }

    #[test]
    fn a_factory_matches_only_by_its_own_name_on_a_class_a_rule_constructs() {
        let source = format!(
            "{BC}import javax.crypto.Cipher;
class A {{ void a() throws Exception {{
    AESEngine.create();
    AESEngine.getInstance(\"AES\");
    Cipher.newInstance(\"AES\");
    new AESEngine().newInstance();
    org.bouncycastle.crypto.engines.DESEngine.newInstance();
}} }}
"
        );
        assert_eq!(seen(&source), [named("AES", 12), named("DES", 13)]);
    }

    #[test]
    fn an_ssl_context_selects_a_protocol() {
        let source = r#"import javax.net.ssl.SSLContext;
import javax.crypto.Cipher;
class A {
    private static final String OLD = "TLSv1.1";
    private String version = "TLSv1.2";
    void setVersion(String version) { this.version = version; }
    void a(String given, boolean old) throws Exception {
        SSLContext.getInstance("TLS");
        SSLContext.getInstance("tlsv1", "BCJSSE");
        SSLContext.getInstance(OLD);
        SSLContext.getInstance(old ? "TLSv1" : "TLSv1.3");
        SSLContext.getInstance(old ? "TLS" : "Default");
        SSLContext.getInstance(version);
        SSLContext.getInstance(given);
        SSLContext.getInstance();
        SSLContext.getDefault();
        Cipher.getInstance("TLS");
    }
}
"#;
        let seen: Vec<(String, Confidence, FindingKind)> = found(source);
        let context = |name: &str, confidence| (name.to_owned(), confidence, FindingKind::Protocol);
        assert_eq!(
            seen,
            [
                context("TLS", Confidence::High),
                context("TLS 1.0", Confidence::High),
                context("TLS 1.1", Confidence::High),
                context("TLS 1.0", Confidence::High),
                context("TLS 1.3", Confidence::High),
                // `Default` is for TLS, so both names are one protocol.
                context("TLS", Confidence::High),
                context("TLS 1.2", Confidence::Default),
                context("unknown protocol", Confidence::Medium),
                context("unknown protocol", Confidence::Medium),
                // The name means a protocol only where one is asked for.
                ("TLS".to_owned(), Confidence::High, FindingKind::SourceCall),
            ]
        );
        let first = &scan(source).findings[0];
        assert_eq!(first.algorithm, None);
        assert_eq!(first.protocol, Some(Protocol::Tls));
        assert_eq!(first.symbol.as_deref(), Some("SSLContext.getInstance"));
        assert_eq!(
            first.snippet.as_deref(),
            Some("SSLContext.getInstance(\"TLS\")")
        );
    }

    /// Each key built from bytes: its name, how sure it is, and its size
    /// in bits.
    fn keys(source: &str) -> Vec<(String, Confidence, Option<u32>)> {
        scan(source)
            .findings
            .iter()
            .filter(|finding| finding.kind == FindingKind::KeyMaterial)
            .map(|finding| {
                (
                    finding.variant_name(),
                    finding.confidence,
                    finding.material_bits,
                )
            })
            .collect()
    }

    fn key(name: &str, bits: Option<u32>) -> (String, Confidence, Option<u32>) {
        (name.to_owned(), Confidence::High, bits)
    }

    #[test]
    fn a_key_built_from_bytes_is_key_material_named_by_its_last_argument() {
        let source = r#"import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
class A {
    static final String MAC = "HmacSHA256";
    void a(byte[] bytes, String name, boolean b) throws Exception {
        new SecretKeySpec(bytes, "AES");
        new SecretKeySpec(bytes, 0, 16, "DESede");
        new SecretKeySpec(bytes, MAC);
        new SecretKeySpec(bytes, name);
        new SecretKeySpec(bytes, b ? "AES" : "ChaCha20");
        new SecretKeySpec(bytes, name == null ? "RC4" : name);
        new SecretKeySpec(bytes, "AES/GCM/NoPadding");
        Cipher.getInstance("AES");
    }
}
"#;
        assert_eq!(
            found(source),
            [
                (
                    "HMAC-SHA256".to_owned(),
                    Confidence::Low,
                    FindingKind::NameConstant
                ),
                ("AES".to_owned(), Confidence::High, FindingKind::KeyMaterial),
                (
                    "3DES".to_owned(),
                    Confidence::High,
                    FindingKind::KeyMaterial
                ),
                (
                    "HMAC-SHA256".to_owned(),
                    Confidence::High,
                    FindingKind::KeyMaterial
                ),
                (
                    "unknown".to_owned(),
                    Confidence::Medium,
                    FindingKind::KeyMaterial
                ),
                ("AES".to_owned(), Confidence::High, FindingKind::KeyMaterial),
                (
                    "ChaCha20".to_owned(),
                    Confidence::High,
                    FindingKind::KeyMaterial
                ),
                (
                    "RC4".to_owned(),
                    Confidence::Default,
                    FindingKind::KeyMaterial
                ),
                // A transformation names the key by its first part.
                ("AES".to_owned(), Confidence::High, FindingKind::KeyMaterial),
                ("AES".to_owned(), Confidence::High, FindingKind::SourceCall),
            ]
        );
        let scan = scan(source);
        assert_eq!(
            scan.findings[3].symbol.as_deref(),
            Some("new SecretKeySpec")
        );
        assert_eq!(
            scan.findings[3].rule_id.as_str(),
            "java/jca/secret-key-spec"
        );
    }

    #[test]
    fn a_constant_only_a_key_reads_is_still_reported() {
        let source = r#"import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
class A {
    public static final String SHARED = "AES/GCM/NoPadding";
    static final String BOTH = "DES";
    void a(byte[] bytes) throws Exception {
        new SecretKeySpec(bytes, SHARED);
        new SecretKeySpec(bytes, BOTH);
        Cipher.getInstance(BOTH);
    }
}
"#;
        // A call in another file may use `SHARED`, with its mode. `BOTH`
        // is read by a call here, so it is not reported again.
        assert_eq!(
            found(source),
            [
                (
                    "AES-GCM".to_owned(),
                    Confidence::Low,
                    FindingKind::NameConstant
                ),
                ("AES".to_owned(), Confidence::High, FindingKind::KeyMaterial),
                ("DES".to_owned(), Confidence::High, FindingKind::KeyMaterial),
                ("DES".to_owned(), Confidence::High, FindingKind::SourceCall),
            ]
        );
    }

    #[test]
    fn the_source_text_holds_the_constant_or_the_call_and_nothing_beside_it() {
        let source = r#"import org.bouncycastle.crypto.engines.AESEngine;
class A {
    private static final String
        DIGEST = "MD5", PASSWORD = "s3cret", OTHER = "SHA-224";
    static final String PLAIN = "SHA-384" /* s3cret */ ;
    Object a() { return new AESEngine() { String note = "s3cret"; }; }
}
"#;
        assert_eq!(
            snippets(source),
            [
                "private static final String DIGEST = \"MD5\";",
                "private static final String OTHER = \"SHA-224\";",
                "static final String PLAIN = \"SHA-384\";",
                "new AESEngine()",
            ]
        );
    }

    /// The source text of each finding, in the order of the file.
    fn snippets(source: &str) -> Vec<String> {
        scan(source)
            .findings
            .into_iter()
            .filter_map(|finding| finding.snippet)
            .collect()
    }

    #[test]
    fn the_source_text_keeps_the_literals_the_call_itself_takes() {
        let source = r#"import javax.crypto.Cipher;
class A {
    void a(boolean old, String bits) throws Exception {
        Cipher.getInstance("AES", "BC");
        Cipher.getInstance(("DES"));
        Cipher.getInstance((String) "DES");
        Cipher.getInstance(old ? "RC4" : (bits == null ? "AES" : "DES"));
        Cipher.getInstance("AES_" + bits + "/GCM/NoPadding");
        Cipher.getInstance("""
            s3cret""");
    }
}
"#;
        assert_eq!(
            snippets(source),
            [
                "Cipher.getInstance(\"AES\", \"BC\")",
                "Cipher.getInstance((\"DES\"))",
                "Cipher.getInstance((String) \"DES\")",
                "Cipher.getInstance(old ? \"RC4\" : (bits == null ? \"AES\" : \"DES\"))",
                "Cipher.getInstance(old ? \"RC4\" : (bits == null ? \"AES\" : \"DES\"))",
                "Cipher.getInstance(old ? \"RC4\" : (bits == null ? \"AES\" : \"DES\"))",
                "Cipher.getInstance(\"AES_\" + bits + \"/GCM/NoPadding\")",
                "Cipher.getInstance(\"\"\" s3cret\"\"\")",
            ]
        );
    }

    #[test]
    fn the_source_text_keeps_the_names_a_switch_or_an_assignment_gives() {
        // No name is read here, so a reader has to look at the code.
        let source = r#"import javax.crypto.Cipher;
class A {
    void a(String kind, String name) throws Exception {
        Cipher.getInstance(name = "AES");
        Cipher.getInstance(switch (kind) { case "s3cret" -> "AES"; default -> "DES"; });
        Cipher.getInstance(switch (load("s3cret")) {
            case "s3cret": yield "AES";
            default: { log("s3cret"); yield "DES"; }
        });
        Cipher.getInstance(switch ("s3cret") {
            case 1 -> { name = "s3cret"; yield "RC4"; }
            default -> load("s3cret");
        });
    }
}
"#;
        assert_eq!(
            snippets(source),
            [
                "Cipher.getInstance(name = \"AES\")",
                "Cipher.getInstance(switch (kind) { case … -> \"AES\"; default -> \"DES\"; })",
                "Cipher.getInstance(switch (load(…)) { case …: yield \"AES\"; default: { log(…); yield \"DES\"; } })",
                "Cipher.getInstance(switch (…) { case 1 -> { name = …; yield \"RC4\"; } default -> load(…); })",
            ]
        );
    }

    #[test]
    fn the_source_text_leaves_out_what_can_hold_a_secret() {
        let source = r#"import javax.crypto.Cipher;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.kems.RSAKEMExtractor;
class A {
    Object key;
    void a(Object given, String name) throws Exception {
        new MLKEMExtractor(new MLKEMPrivateKeyParameters(P.ml_kem_768, Hex.decode("s3cret")));
        new RSAKEMExtractor(new RSAKeyParameters(true, n, new BigInteger("s3cret", 16)), 32, kdf);
        new MLKEMGenerator(new SecureRandom("s3cret".getBytes()));
        new MLKEMGenerator(new SecureRandom(new byte[] {83, 51}));
        new MLKEMExtractor(new Parameters() { String note = "s3cret"; });
        new MLKEMExtractor(load('s', '3'));
        new MLKEMExtractor(/* s3cret */ given /* s3cret */);
        new MLKEMExtractor(this./* s3cret */key);
        new/* s3cret */MLKEMExtractor(given);
        Cipher.getInstance("AES", load("s3cret"));
        Cipher.getInstance(name.equals("s3cret") ? "AES" : "DES");
        Cipher.getInstance(name == "s3cret" ? "AES" : "DES");
        Cipher.getInstance("AES" // s3cret
            );
    }
}
"#;
        assert_eq!(
            snippets(source),
            [
                "new MLKEMExtractor(new MLKEMPrivateKeyParameters(P.ml_kem_768, Hex.decode(…)))",
                "new RSAKEMExtractor(new RSAKeyParameters(true, n, new BigInteger(…, 16)), 32, kdf)",
                "new MLKEMGenerator(new SecureRandom(….getBytes()))",
                "new MLKEMGenerator(new SecureRandom(new byte[] {…}))",
                "new MLKEMExtractor(new Parameters() { String note = …; })",
                "new MLKEMExtractor(load(…, …))",
                "new MLKEMExtractor( given )",
                "new MLKEMExtractor(this. key)",
                "new MLKEMExtractor(given)",
                "Cipher.getInstance(\"AES\", load(…))",
                "Cipher.getInstance(name.equals(…) ? \"AES\" : \"DES\")",
                "Cipher.getInstance(name.equals(…) ? \"AES\" : \"DES\")",
                "Cipher.getInstance(name == … ? \"AES\" : \"DES\")",
                "Cipher.getInstance(name == … ? \"AES\" : \"DES\")",
                "Cipher.getInstance(\"AES\" )",
            ]
        );
    }

    #[test]
    fn the_source_text_of_code_that_does_not_parse_leaves_the_same_parts_out() {
        for (argument, shown) in [
            ("@ \"s3cret\".getBytes()", "… ….getBytes()"),
            ("# \"s3cret\".getBytes()", "… ….getBytes()"),
            ("given, \"s3cret\".getBytes( ", "given, ….getBytes( "),
            ("Hex.decode(\"s3cret\" \"s3cret\")", "Hex.decode(… …)"),
            // Parses, but a text is no condition: left by a broken call.
            ("(\"s3cret\") ? given : \"x\"", "(…) ? given : \"x\""),
        ] {
            let source = format!(
                "import org.bouncycastle.crypto.kems.MLKEMExtractor;\n\
                 class A {{\n    Object a(Object given) {{\n        \
                 return new MLKEMExtractor({argument});\n    }}\n}}\n"
            );
            assert_eq!(snippets(&source), [format!("new MLKEMExtractor({shown})")]);
        }
    }

    #[test]
    fn the_source_text_of_a_constant_holds_its_own_value_alone() {
        let source = r#"class A {
    @Named("s3cret") static final /* s3cret */ String FIRST = "SHA-224";
    static final String SECOND /* s3cret */ = /* s3cret */ "SHA-384";
    static final String
        THIRD="SHA-512";
    @Key(bytes = {83, 51}) static final String FOURTH = "SHA-256";
}
"#;
        assert_eq!(
            snippets(source),
            [
                "@Named(…) static final String FIRST = \"SHA-224\";",
                "static final String SECOND = \"SHA-384\";",
                "static final String THIRD=\"SHA-512\";",
                "@Key(bytes = {…}) static final String FOURTH = \"SHA-256\";",
            ]
        );
    }

    #[test]
    fn the_source_text_of_a_long_sum_is_cut_after_a_bounded_number_of_nodes() {
        // The first text of a sum lies under every `+`.
        let snippet = |terms: usize| {
            let source = format!(
                "import javax.crypto.Cipher;\n\
                 class A {{ void a() throws Exception {{ Cipher.getInstance({}); }} }}\n",
                vec!["a"; terms].join(" + ")
            );
            scan(&source).findings[0].snippet.clone().unwrap()
        };
        let long = snippet(1_000);
        assert!(long.starts_with("Cipher.getInstance(a + a + a"), "{long}");
        assert!(long.ends_with('…'), "{long}");
        assert_eq!(snippet(50_000), "Cipher.getInstance(…");
    }

    #[test]
    fn the_source_text_of_a_key_leaves_its_bytes_out() {
        let source = r#"import javax.crypto.spec.SecretKeySpec;
class A {
    byte[] held;
    void a(byte[] given, A other) {
        new SecretKeySpec("s3cret".getBytes(), "AES");
        new SecretKeySpec(decode("s3cret"), 0, 16, "AES");
        new SecretKeySpec(new byte[] {83, 51}, "AES");
        new SecretKeySpec(/* s3cret */ given /* s3cret */, "AES");
        new SecretKeySpec((byte[]) given, "AES");
        new SecretKeySpec(decode("s3cret").bytes, "AES");
        new SecretKeySpec(this.held, "AES");
        new SecretKeySpec(other.held, "AES");
        new SecretKeySpec(this./* s3cret */held, "AES");
        new SecretKeySpec(given, nameFor("s3cret"));
        new javax.crypto.spec.SecretKeySpec(
            given,
            "AES") { String note = "s3cret"; };
        new SecretKeySpec();
    }
}
"#;
        assert_eq!(
            snippets(source),
            [
                "new SecretKeySpec(…, \"AES\")",
                "new SecretKeySpec(…, 0, 16, \"AES\")",
                "new SecretKeySpec(…, \"AES\")",
                "new SecretKeySpec(given, \"AES\")",
                "new SecretKeySpec(…, \"AES\")",
                "new SecretKeySpec(…, \"AES\")",
                "new SecretKeySpec(this.held, \"AES\")",
                "new SecretKeySpec(other.held, \"AES\")",
                "new SecretKeySpec(this. held, \"AES\")",
                "new SecretKeySpec(given, nameFor(…))",
                "new javax.crypto.spec.SecretKeySpec(given, \"AES\")",
                "new SecretKeySpec()",
            ]
        );
    }

    #[test]
    fn the_source_text_of_a_long_key_is_cut_and_holds_none_of_its_bytes() {
        let source = format!(
            "import javax.crypto.spec.SecretKeySpec;\n\
             class A {{ void a() {{ new SecretKeySpec(\"{}\".getBytes(), \"{}\"); }} }}\n",
            "s".repeat(MAX_SNIPPET_SOURCE_BYTES * 2),
            "n".repeat(MAX_SNIPPET_SOURCE_BYTES * 2),
        );
        let snippet = scan(&source).findings[0].snippet.clone().unwrap();
        assert!(
            snippet.starts_with("new SecretKeySpec(…, \"nnn"),
            "{snippet}"
        );
        assert!(snippet.ends_with("n…"), "{snippet}");
        assert_eq!(snippet.chars().count(), MAX_SNIPPET_CHARS + 1);
    }

    #[test]
    fn a_key_whose_name_is_null_at_first_takes_the_size_of_its_array() {
        let source = r#"import javax.crypto.spec.SecretKeySpec;
class A {
    private byte[] held = null;
    private byte[] never = null;
    byte[] open = null;
    void set() { held = new byte[32]; open = new byte[32]; }
    void a() {
        new SecretKeySpec(held, "AES");
        byte[] local = null;
        try { local = new byte[16]; } finally { }
        new SecretKeySpec(local, "AES");
        new SecretKeySpec(never, "AES");
        new SecretKeySpec(open, "AES");
    }
}
"#;
        assert_eq!(
            keys(source),
            [
                key("AES", Some(256)),
                key("AES", Some(128)),
                key("AES", None),
                key("AES", None),
            ]
        );
    }

    #[test]
    fn a_key_takes_its_size_from_the_bytes_the_file_shows() {
        let source = r#"import javax.crypto.spec.SecretKeySpec;
class A {
    static final int SIZE = 32;
    static final byte[] FIXED = {1, 2, 3, 4, /* five */ 5, 6, 7, 8};
    private final byte[] held = new byte[24];
    void a(byte[] given, boolean b) {
        new SecretKeySpec(new byte[16], "AES");
        byte[] local = new byte[SIZE];
        fill(local);
        new SecretKeySpec(local, "AES");
        new SecretKeySpec(FIXED, "DES");
        new SecretKeySpec(new byte[] {1, 2, 3, 4}, "RC4");
        new SecretKeySpec((byte[]) (held), "DESede");
        new SecretKeySpec(this.held, "DESede");
        new SecretKeySpec(given, 8, 16, "AES");
        new SecretKeySpec(given, 0, SIZE, "HmacSHA256");
        new SecretKeySpec(new byte[16], b ? "AES" : "SM4");
        byte[] late;
        late = new byte[2_0];
        new SecretKeySpec(late, "HmacSHA1");
    }
    void fill(byte[] bytes) { }
}
"#;
        assert_eq!(
            keys(source),
            [
                key("AES", Some(128)),
                key("AES", Some(256)),
                key("DES", Some(64)),
                key("RC4", Some(32)),
                key("3DES", Some(192)),
                key("3DES", Some(192)),
                key("AES", Some(128)),
                key("HMAC-SHA256", Some(256)),
                // Each name the key can have is a key of that size.
                key("AES", Some(128)),
                key("SM4", Some(128)),
                key("HMAC-SHA1", Some(160)),
            ]
        );
    }

    #[test]
    fn a_key_whose_bytes_the_file_does_not_size_has_no_size() {
        let source = r#"import javax.crypto.spec.SecretKeySpec;
class A {
    byte[] shared = new byte[16];
    void a(byte[] given, int count, boolean b) {
        new SecretKeySpec(given, "AES");
        new SecretKeySpec(new byte[count], "AES");
        new SecretKeySpec(new byte[256 / 8], "AES");
        new SecretKeySpec(make(), "AES");
        new SecretKeySpec(given, 0, count, "AES");
        new SecretKeySpec(new byte[16], 0, count, "AES");
        new SecretKeySpec(new byte[0], "AES");
        new SecretKeySpec(new byte[16L], "AES");
        byte[] twice = new byte[16];
        if (b) { twice = new byte[32]; }
        new SecretKeySpec(twice, "AES");
        byte[] copied = given;
        new SecretKeySpec(copied, "AES");
        byte[] grown = new byte[16];
        grown = java.util.Arrays.copyOf(grown, 32);
        new SecretKeySpec(grown, "AES");
        new SecretKeySpec(shared, "AES");
        new SecretKeySpec(b ? new byte[16] : new byte[16], "AES");
    }
    byte[] make() { return new byte[16]; }
}
"#;
        // The last but one is a field that code in another file can assign.
        let expected: Vec<_> = std::iter::repeat_n(key("AES", None), 13).collect();
        assert_eq!(keys(source), expected);
    }

    #[test]
    fn an_array_longer_than_any_key_gives_no_size() {
        let elements = |count: usize| vec!["1"; count].join(", ");
        let source = |count: usize| {
            format!(
                "import javax.crypto.spec.SecretKeySpec;\n\
                 class A {{\n\
                 static final byte[] DATA = {{{}}};\n\
                 void a() {{ new SecretKeySpec(DATA, \"AES\"); }}\n\
                 }}\n",
                elements(count)
            )
        };
        assert_eq!(
            keys(&source(MAX_KEY_BYTES)),
            [key("AES", u32::try_from(MAX_KEY_BYTES * 8).ok())]
        );
        assert_eq!(keys(&source(MAX_KEY_BYTES + 1)), [key("AES", None)]);

        // The same holds for an array made with a length, and for a
        // length the constructor is passed.
        let made = "import javax.crypto.spec.SecretKeySpec;
class A {
    void a(byte[] given) {
        new SecretKeySpec(new byte[1024], \"AES\");
        new SecretKeySpec(new byte[1025], \"AES\");
        byte[] buffer = new byte[8192];
        new SecretKeySpec(buffer, \"AES\");
        new SecretKeySpec(given, 0, 1024, \"AES\");
        new SecretKeySpec(given, 0, 1025, \"AES\");
        new SecretKeySpec(buffer, 0, 16, \"AES\");
    }
}
";
        assert_eq!(
            keys(made),
            [
                key("AES", Some(8192)),
                key("AES", None),
                key("AES", None),
                key("AES", Some(8192)),
                key("AES", None),
                key("AES", Some(128)),
            ]
        );
    }

    #[test]
    fn a_key_with_no_name_the_file_shows_keeps_its_size() {
        let source = r#"import javax.crypto.spec.SecretKeySpec;
class A {
    void a(String name) {
        new SecretKeySpec(new byte[32], name);
        new SecretKeySpec(new byte[32], "Twofish");
    }
}
"#;
        assert_eq!(
            keys(source),
            [
                ("unknown".to_owned(), Confidence::Medium, Some(256)),
                key("TWOFISH", Some(256)),
            ]
        );
    }
}
