//! Gradle build files: the crypto libraries that build scripts, version
//! catalogs and lockfiles name.
//!
//! As for Maven, reading happens in two steps. [`GradleAnalyzer::read`]
//! reads one file on its own, so files can be read in parallel.
//! [`GradleAnalyzer::findings`] then looks across all of them: a script's
//! version may be set in any script or `gradle.properties` of its build, or
//! come from the `gradle.lockfile` beside it.

mod catalog;
mod lexer;
mod script;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use shorline_core::{Confidence, Finding, FindingKind, Library, LineNumber, Location, RuleId};

use self::catalog::Listed;
use self::lexer::{Dialect, Part};
use self::script::{Assigned, Declaration, Form, Projects, Script, catalog_key};
use crate::MAX_BUILD_FILE_BYTES;
use crate::libraries::{LibraryEntry, LibraryTable};
use crate::rules::RuleError;

/// The rule of a dependency a build script declares.
const SCRIPT_RULE: &str = "java/gradle/dependency";

/// The rule of a library a version catalog lists.
const CATALOG_RULE: &str = "java/gradle/catalog";

/// The rule of a library a `gradle.lockfile` pins.
const LOCKFILE_RULE: &str = "java/gradle/lockfile";

/// How many directories up from a file the top of its build is looked for.
/// Real builds nest a few deep; the bound keeps the work for a crafted tree
/// in step with its size.
const MAX_DIRECTORIES: usize = 16;

/// The files that mark the top directory of a build.
const SETTINGS_FILES: [&str; 2] = ["settings.gradle", "settings.gradle.kts"];

/// The directory of a build's own plugins. It is a build of its own, with
/// or without a settings file.
const BUILD_SRC: &str = "buildSrc";

/// Where a build of plugins keeps convention plugins: scripts that run not
/// in that build but in each project that applies them.
const PLUGIN_SOURCES: [&str; 2] = ["src/main/groovy", "src/main/kotlin"];

/// The build script of a project. Any other script may be one that several
/// projects apply.
const BUILD_FILES: [&str; 2] = ["build.gradle", "build.gradle.kts"];

/// The file that gives every project of a build values.
const PROPERTIES_FILE: &str = "gradle.properties";

/// The configuration of what a build script itself runs with. Gradle pins it
/// in another file, `buildscript-gradle.lockfile`.
const CLASSPATH: &str = "classpath";

/// The longest a coordinate may grow while its references are worked out,
/// and the longest version taken from another place, in bytes. One long
/// value that many libraries refer to could otherwise fill the memory.
const MAX_EXPANDED_LEN: usize = 512;

/// Stands for a reference that cannot be worked out, while coordinates are
/// put together. No coordinate holds it.
const UNKNOWN: char = '\0';

/// Why a Gradle build file could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GradleError {
    /// The file is larger than [`MAX_BUILD_FILE_BYTES`].
    #[error("larger than the {limit}-byte limit for a build file")]
    TooLarge {
        /// The limit, in bytes.
        limit: u64,
    },
    /// The file is not UTF-8 text.
    #[error("not UTF-8 text")]
    NotUtf8,
    /// A version catalog that is not TOML, or not shaped as a catalog.
    #[error("not readable as a version catalog: {reason}")]
    Catalog {
        /// What the TOML parser said, with the line.
        reason: String,
    },
    /// The file is none that [`is_gradle_file`] accepts.
    #[error("not a Gradle build file")]
    NotAGradleFile,
}

/// Whether `path` names a Gradle file Shorline reads: a build script
/// (`*.gradle` or `*.gradle.kts`), `gradle.properties`, `gradle.lockfile`,
/// or a version catalog (`*.versions.toml` in a directory named `gradle`).
#[must_use]
pub fn is_gradle_file(path: &Path) -> bool {
    kind_of(path).is_some()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Script(Dialect),
    Properties,
    Catalog,
    Lockfile,
}

fn kind_of(path: &Path) -> Option<Kind> {
    let name = path.file_name()?.to_str()?;
    let named = |suffix: &str| name.len() > suffix.len() && name.ends_with(suffix);
    if name == PROPERTIES_FILE {
        Some(Kind::Properties)
    } else if name == "gradle.lockfile" {
        Some(Kind::Lockfile)
    } else if named(".gradle.kts") {
        Some(Kind::Script(Dialect::Kotlin))
    } else if named(".gradle") {
        Some(Kind::Script(Dialect::Groovy))
    } else if named(".versions.toml") && path.parent()?.file_name()?.to_str()? == "gradle" {
        Some(Kind::Catalog)
    } else {
        None
    }
}

/// One Gradle file, read but not yet resolved against the others, or
/// known only by its path because it could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GradleFile {
    /// The file, relative to the scan root.
    path: PathBuf,
    content: Content,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Content {
    Script(Box<Script>),
    /// `gradle.properties`: each name and its value.
    Properties(HashMap<String, String>),
    Catalog(Vec<Listed>),
    Lockfile(Vec<Locked>),
    /// The file could not be read.
    Unread,
}

impl GradleFile {
    /// A Gradle file that is there but could not be read, at `path`
    /// relative to the scan root.
    ///
    /// It gives no findings. Passed to [`GradleAnalyzer::findings`] with
    /// the files that were read, it keeps their look-ups honest: a script or
    /// a `gradle.properties` not read may set any name of its build, and a
    /// settings file still marks the top of one.
    #[must_use]
    pub fn unread(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            content: Content::Unread,
        }
    }

    /// The file, relative to the scan root.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// A version, as far as it is known.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Given {
    Value(String),
    /// A version is set, but in a way Shorline does not work out.
    Unknown,
    /// No version is set.
    Absent,
}

/// One library a `gradle.lockfile` pins.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Locked {
    group: String,
    artifact: String,
    version: String,
    /// The configurations it is resolved in, such as `runtimeClasspath`.
    configurations: Vec<String>,
    line: Option<LineNumber>,
}

/// Finds the crypto libraries that Gradle build files name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GradleAnalyzer {
    libraries: LibraryTable,
}

impl GradleAnalyzer {
    /// An analyzer with the library table that ships with Shorline.
    ///
    /// # Errors
    ///
    /// Returns [`RuleError`] when the library table is malformed. It ships
    /// inside the crate, so an error here is a defect in Shorline.
    pub fn new() -> Result<Self, RuleError> {
        Ok(Self {
            libraries: LibraryTable::parse(crate::LIBRARIES)?,
        })
    }

    /// Reads one Gradle file; `path` is where it sits, relative to the scan
    /// root, and says what kind of file it is.
    ///
    /// Only what dependency findings need is kept: the coordinates of
    /// libraries in the table, and the values a script's versions may
    /// refer to.
    ///
    /// # Errors
    ///
    /// Returns [`GradleError`] when the file is too large, not UTF-8, a
    /// version catalog that is not TOML, or none of the files
    /// [`is_gradle_file`] accepts. A `gradle.properties` is read as
    /// ISO 8859-1, as Gradle does, so it is never of the wrong encoding.
    pub fn read(&self, path: &Path, source: &[u8]) -> Result<GradleFile, GradleError> {
        let kind = kind_of(path).ok_or(GradleError::NotAGradleFile)?;
        if u64::try_from(source.len()).map_or(true, |len| len > MAX_BUILD_FILE_BYTES) {
            return Err(GradleError::TooLarge {
                limit: MAX_BUILD_FILE_BYTES,
            });
        }
        let text = if kind == Kind::Properties {
            // ISO 8859-1: each byte is the character of that number.
            Cow::Owned(source.iter().copied().map(char::from).collect())
        } else {
            let text = std::str::from_utf8(source).map_err(|_| GradleError::NotUtf8)?;
            Cow::Borrowed(text.strip_prefix('\u{feff}').unwrap_or(text))
        };
        let wanted = |group: &str, artifact: &str| self.libraries.find(group, artifact).is_some();
        let content = match kind {
            Kind::Script(dialect) => {
                let has_group = |group: &str| self.libraries.has_group(group);
                Content::Script(Box::new(script::read(&text, dialect, has_group)))
            }
            Kind::Properties => Content::Properties(properties(&text)),
            Kind::Catalog => Content::Catalog(
                catalog::read(&text, wanted).map_err(|reason| GradleError::Catalog { reason })?,
            ),
            Kind::Lockfile => Content::Lockfile(lockfile(&text, wanted)),
        };
        Ok(GradleFile {
            path: path.to_path_buf(),
            content,
        })
    }

    /// The dependency findings of `files`, every Gradle file of one scan,
    /// in the order of `files` and then of each file. All are at low
    /// confidence.
    ///
    /// - **Build scripts:** each string literal that holds the coordinates of
    ///   a library in the table, wherever it sits, each map of `group`,
    ///   `name` and `version`, each `library(…)` a settings script adds to a
    ///   catalog, and each Kotlin call that declares a dependency and is
    ///   given the three in that order with no keys, or the group first with
    ///   no key. What is given to `exclude` is left out, and so is what names
    ///   a capability or picks a library for one. The scope is the
    ///   call the coordinates are given to, such as `implementation`, or the
    ///   name in `add("implementation", …)` and `"implementation"(…)`; a
    ///   library added to a catalog has none.
    ///
    ///   A reference such as `$bcVersion` to a local name, one declared with
    ///   `def`, `val` or a type, has the string that name is given, in the
    ///   block that declares it. Any other name is known where the whole
    ///   build gives it one string: every script, wherever and on whatever
    ///   it sets the name, and every `gradle.properties`. A Kotlin script
    ///   reads such a name only where it declares it, as in `val bcVersion:
    ///   String by project`, and a class does not read it. Gradle has an order
    ///   for values that differ, which depends on more than the files, so
    ///   such a name is unknown. So is every name of a build with a script or
    ///   a `gradle.properties` that could not be read.
    ///
    ///   A build reaches down from the directory with its `settings.gradle`
    ///   or `settings.gradle.kts`, read or not, or else from the topmost one
    ///   with a build script or a `gradle.properties`. `buildSrc` is a build
    ///   of its own, and so is a source set, such as `src/test`: a build file
    ///   in one is a template or test data. A convention plugin, under
    ///   `src/main/groovy` or `src/main/kotlin`, is part of the build that
    ///   holds its `buildSrc`. One of any other build may run in each build
    ///   there is: it counts in all of them, and all files count for it.
    ///
    ///   A version still not known, or one that leaves the choice to Gradle,
    ///   such as `1.+` or a range, comes from the `gradle.lockfile` in the
    ///   script's directory, when that file pins exactly one version of the
    ///   library. One in a block for other projects does not, nor does one
    ///   of the `classpath` that a build script itself runs with.
    /// - **Version catalogs:** each library of `[libraries]`, with its
    ///   version or `version.ref`. A `version.ref` is unknown where a script
    ///   of the build gives a catalog another version of that name. The
    ///   library has no scope.
    /// - **Lockfiles:** each line of a `gradle.lockfile` that pins a library;
    ///   its configurations are the scopes. A lockfile lists what other
    ///   libraries bring in too.
    ///
    /// # Limits
    ///
    /// - A version from a `platform(…)` BOM, a property path such as
    ///   `$versions.bc` or any other expression is unknown. So is a name that
    ///   a function, a closure or a loop takes or that the script imports, a
    ///   value that holds a space and is no range, and a `gradle.properties`
    ///   value that holds a backslash. A Groovy script with `import static`
    ///   of all that a class holds, other than one of Java or Gradle, knows
    ///   only its local names.
    /// - A version may be another than the one Gradle takes where a script
    ///   sets a name it works out, as in `ext[key] = value`, or sets one
    ///   inside a string, where `gradle.properties` sets it as a system
    ///   property or with an escape in its name, or where the value comes
    ///   from outside the build's files as told above. The same goes for a
    ///   `val` of a Kotlin script, used in a block that works on something
    ///   with a property of that name.
    /// - A version joined on with `+` is unknown, unless it is a string. So is
    ///   one in a string that a `.replace(…)` or a `.format(…)` changes.
    /// - A version that Gradle changes while it resolves, as with the
    ///   `useVersion` of a `resolutionStrategy`, is reported as declared.
    /// - The libraries in a `dependencySet` of Spring's dependency
    ///   management plugin are not seen.
    /// - Coordinates held whole in a reference such as `"$coordinates"`, or
    ///   joined from strings of which the first holds no `:`, are not seen.
    ///   Nor are those whose artifact name is not known in full.
    /// - Rich versions (`strictly`, `prefer` and the like) are unknown, in a
    ///   catalog and in the `version { … }` of a library's block.
    /// - A catalog's libraries are reported whether or not a script uses
    ///   them. So is a library that only a rule names, as with `replacedBy`,
    ///   `withModule` or `substitute`.
    #[must_use]
    pub fn findings(&self, files: &[GradleFile]) -> Vec<Finding> {
        let index: Index<'_> = files
            .iter()
            .enumerate()
            .map(|(at, file)| (file.path.as_path(), at))
            .collect();
        let names = Names::of(files, &index);
        let pinned = pinned_versions(files);

        let mut findings = Vec::new();
        for file in files {
            match &file.content {
                Content::Script(script) => {
                    let pinned = pinned.get(directory_of(&file.path));
                    let lookup = Lookup {
                        script,
                        places: names.places(&file.path, &index),
                    };
                    for declaration in &script.declarations {
                        // A lockfile holds what its own project resolves.
                        let pinned = pinned.filter(|_| {
                            declaration.projects == Projects::Own
                                && declaration.scope.as_deref() != Some(CLASSPATH)
                        });
                        findings.extend(self.declared(file, declaration, &lookup, pinned));
                    }
                }
                Content::Catalog(listed) => {
                    let places = names.places(&file.path, &index);
                    for library in listed {
                        findings.extend(self.listed(file, library, &places));
                    }
                }
                Content::Lockfile(locked) => {
                    for library in locked {
                        findings.extend(self.locked(file, library));
                    }
                }
                Content::Properties(_) | Content::Unread => {}
            }
        }
        findings
    }

    fn declared(
        &self,
        file: &GradleFile,
        declaration: &Declaration,
        lookup: &Lookup<'_>,
        pinned: Option<&Pinned>,
    ) -> Option<Finding> {
        let (group, artifact, version) = match &declaration.form {
            Form::Notation(parts) => {
                if is_message(parts) {
                    return None;
                }
                let text = lookup.expand(parts);
                let coordinates = text.split_once('@').map_or(text.as_str(), |(c, _)| c);
                let mut pieces = coordinates.split(':');
                let (Some(group), Some(artifact), version, _classifier, None) = (
                    pieces.next(),
                    pieces.next(),
                    pieces.next(),
                    pieces.next(),
                    pieces.next(),
                ) else {
                    return None;
                };
                (
                    group.to_owned(),
                    artifact.to_owned(),
                    version.map(str::to_owned),
                )
            }
            Form::Map {
                group,
                name,
                version,
            } => (
                lookup.expand(group),
                lookup.expand(name),
                version.as_ref().map(|version| lookup.expand(version)),
            ),
        };
        let entry = self.libraries.find(&group, &artifact)?;
        let written = version
            .as_deref()
            .filter(|_| !declaration.version_changes)
            .and_then(version_of);
        let version = match written {
            Some(version) if !is_dynamic(&version) => Some(version),
            // The lockfile says which version Gradle picked.
            written => pinned
                .and_then(|pinned| pinned.get(&(group.clone(), artifact.clone())))
                .and_then(Clone::clone)
                .or(written),
        };

        let mut library = library(entry, group, artifact, version);
        if let Some(scope) = &declaration.scope {
            library = library.with_scope(scope);
        }
        Some(finding(
            SCRIPT_RULE,
            &file.path,
            declaration.line,
            declaration.symbol.clone(),
            library,
        ))
    }

    fn listed(&self, file: &GradleFile, listed: &Listed, places: &[&Place<'_>]) -> Option<Finding> {
        let entry = self.libraries.find(&listed.group, &listed.artifact)?;
        let version = match &listed.version {
            Given::Value(version) => Some(version.clone()),
            Given::Unknown | Given::Absent => None,
        };
        // A settings script may give the catalog another version of that
        // name. A long one is another for sure, and is not read: many
        // libraries may refer to it.
        let key = listed.version_ref.as_deref().map(catalog_key);
        let short = |given: &&str| given.len() <= MAX_EXPANDED_LEN;
        let version = version.filter(|version| {
            places
                .iter()
                .filter_map(|place| place.values.get(key.as_deref()?))
                .all(|given| given.filter(short).and_then(version_of).as_ref() == Some(version))
        });
        let library = library(
            entry,
            listed.group.clone(),
            listed.artifact.clone(),
            version,
        );
        Some(finding(
            CATALOG_RULE,
            &file.path,
            listed.line,
            listed.symbol.clone(),
            library,
        ))
    }

    fn locked(&self, file: &GradleFile, locked: &Locked) -> Option<Finding> {
        let entry = self.libraries.find(&locked.group, &locked.artifact)?;
        let mut library = library(
            entry,
            locked.group.clone(),
            locked.artifact.clone(),
            Some(locked.version.clone()),
        );
        for configuration in &locked.configurations {
            library = library.with_scope(configuration);
        }
        let symbol = format!("{}:{}:{}", locked.group, locked.artifact, locked.version);
        Some(finding(
            LOCKFILE_RULE,
            &file.path,
            locked.line,
            symbol,
            library,
        ))
    }
}

fn library(
    entry: &LibraryEntry,
    group: String,
    artifact: String,
    version: Option<String>,
) -> Library {
    let mut library = Library::maven(group, artifact).with_description(entry.description());
    if let Some(version) = version {
        library = library.with_version(version);
    }
    library
}

fn finding(
    rule: &str,
    path: &Path,
    line: Option<LineNumber>,
    symbol: String,
    library: Library,
) -> Finding {
    let mut location = Location::new(path);
    if let Some(line) = line {
        location = location.with_line(line);
    }
    Finding::new(
        RuleId::new(rule),
        FindingKind::Dependency,
        location,
        Confidence::Low,
    )
    .with_symbol(symbol)
    .with_library(library)
}

/// Whether a notation is a message naming a library, not a declaration:
/// coordinates are written with no space, but for one in a version range.
fn is_message(notation: &[Part]) -> bool {
    let mut written = String::new();
    for part in notation {
        match part {
            Part::Text(text) => written.push_str(text),
            Part::Var(_) | Part::Expr => written.push(UNKNOWN),
        }
    }
    written.split(':').enumerate().any(|(at, piece)| {
        let (version, rest) = piece.split_once(['!', '@']).unwrap_or((piece, ""));
        let spaced = if at == 2 && is_range(version) {
            rest
        } else {
            piece
        };
        spaced.contains(char::is_whitespace)
    })
}

/// The version that `text` asks for, as a build script or a catalog writes
/// it; `None` when it names none that can be told.
///
/// Gradle's `!!` makes a version strict and is no part of it. After a
/// range, as in `[1.7, 1.8[!!1.7.25`, comes the version preferred, which
/// is the one taken. A space is left out of a range.
///
/// What cannot be a version is none: a reference not worked out, a pattern
/// such as `.*`, or what stands in for a version to come, such as `%s`,
/// `{{version}}` or the `_` of the refreshVersions plugin.
fn version_of(text: &str) -> Option<String> {
    let version = match text.split_once("!!") {
        Some((strict, "")) => strict,
        Some((_, preferred)) => preferred,
        None => text,
    };
    let range = is_range(version);
    let version: String = if range {
        version.split_whitespace().collect()
    } else {
        version.to_owned()
    };
    let is_word = |c: char| c.is_ascii_alphanumeric();
    let usable = |c: char| {
        is_word(c)
            || matches!(c, '.' | '-' | '_' | '+')
            || range && matches!(c, '[' | ']' | '(' | ')' | ',')
    };
    let names_one = version == "+" || version.contains(is_word) && version.chars().all(usable);
    names_one.then_some(version)
}

/// Whether `version` is a range, such as `[1.7, 1.8[` or `(,2.0]`: one or
/// two bounds in brackets.
fn is_range(version: &str) -> bool {
    version
        .strip_prefix(['[', ']', '('])
        .and_then(|rest| rest.strip_suffix(['[', ']', ')']))
        .is_some_and(|bounds| {
            bounds.split(',').count() <= 2
                && !bounds
                    .split(',')
                    .any(|bound| bound.trim().contains(char::is_whitespace))
        })
}

/// Whether Gradle picks the version itself, among those that `version`
/// allows.
fn is_dynamic(version: &str) -> bool {
    version.ends_with('+') || version.starts_with("latest.") || is_range(version)
}

/// The directory `path` is in; the scan root for a file at the top.
fn directory_of(path: &Path) -> &Path {
    path.parent().unwrap_or_else(|| Path::new(""))
}

/// Where each file is, by its path.
type Index<'a> = HashMap<&'a Path, usize>;

fn is_build_src(directory: &Path) -> bool {
    directory.file_name().is_some_and(|name| name == BUILD_SRC)
}

/// Whether `directory` is that of a source set, such as `src/main` or
/// `src/integrationTest`.
fn is_source_set(directory: &Path) -> bool {
    let named =
        |name: &str| matches!(name, "main" | "test" | "testFixtures") || name.ends_with("Test");
    directory
        .parent()
        .is_some_and(|parent| parent.ends_with("src"))
        && directory
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(named)
}

/// Whether `directory` is the top one of a build. That of a source set
/// counts as one: a build file in it is a template or test data, and no part
/// of the build around it.
fn is_top(directory: &Path, index: &Index<'_>) -> bool {
    is_build_src(directory)
        || is_source_set(directory)
        || SETTINGS_FILES
            .iter()
            .any(|name| index.contains_key(directory.join(name).as_path()))
}

/// The directory of the project that the convention plugin at `path` is
/// part of; `None` for any other script.
fn plugin_project(path: &Path) -> Option<&Path> {
    path.ancestors()
        .skip(1)
        .find(|directory| PLUGIN_SOURCES.iter().any(|end| directory.ends_with(end)))
        .and_then(|sources| sources.ancestors().nth(3))
}

/// The directory that the script at `path` runs in: its own. A convention
/// plugin of `buildSrc` runs in the build that holds `buildSrc`. One of
/// another build may run in any, so there is none, unless it is test data.
fn first_directory<'a>(path: &'a Path, index: &Index<'_>) -> Option<&'a Path> {
    let own = Some(directory_of(path));
    let Some(project) = plugin_project(path) else {
        return own;
    };
    let mut around = project.ancestors().take(MAX_DIRECTORIES);
    let top = around.find(|directory| is_top(directory, index));
    if let Some(build_src) = top.filter(|top| is_build_src(top)) {
        return build_src.parent();
    }
    own.filter(|_| project.ancestors().any(is_source_set))
}

/// The top directory of the build that the script or `gradle.properties` at
/// `path` is part of: the nearest that [is one](is_top), or else the last one
/// up that holds a build script or a `gradle.properties`. There is none for a
/// file that may be part of any build, or whose build starts more than
/// [`MAX_DIRECTORIES`] up.
fn build_of<'a>(path: &'a Path, index: &Index<'_>) -> Option<&'a Path> {
    let first = first_directory(path, index)?;
    let mut last = first;
    for (up, directory) in first.ancestors().enumerate() {
        if up >= MAX_DIRECTORIES {
            return None;
        }
        if is_top(directory, index) {
            return Some(directory);
        }
        let mut names = BUILD_FILES.iter().chain([&PROPERTIES_FILE]);
        if names.any(|name| index.contains_key(directory.join(name).as_path())) {
            last = directory;
        }
    }
    Some(last)
}

/// What some of the files give names.
#[derive(Debug, Default)]
struct Place<'a> {
    /// The value of each name, and of each version that a script gives a
    /// catalog; `None` where two differ or one is not known.
    values: HashMap<&'a str, Option<&'a str>>,
    /// One of the files could not be read, and may set any name.
    unread: bool,
}

impl<'a> Place<'a> {
    /// Adds what a script or a `gradle.properties` sets.
    fn add(&mut self, content: &'a Content) {
        match content {
            Content::Script(script) => {
                for (name, given) in script.shared.iter().chain(script.catalog_versions()) {
                    self.set(name, given.value());
                }
            }
            Content::Properties(properties) => {
                for (name, value) in properties {
                    // A backslash starts an escape or continues the line:
                    // the value Gradle reads is another one.
                    let value = Some(value.as_str()).filter(|value| !value.contains('\\'));
                    self.set(name, value);
                }
            }
            Content::Unread => self.unread = true,
            Content::Catalog(_) | Content::Lockfile(_) => {}
        }
    }

    fn set(&mut self, name: &'a str, value: Option<&'a str>) {
        let held = self.values.entry(name).or_insert(value);
        if *held != value {
            *held = None;
        }
    }
}

/// What the files of a scan give names.
#[derive(Debug, Default)]
struct Names<'a> {
    /// The files of each build, by its top directory.
    builds: HashMap<&'a Path, Place<'a>>,
    /// The files that may be part of any build.
    anywhere: Place<'a>,
    /// All files.
    all: Place<'a>,
}

impl<'a> Names<'a> {
    fn of(files: &'a [GradleFile], index: &Index<'_>) -> Self {
        let mut names = Self::default();
        for file in files {
            if !matches!(
                kind_of(&file.path),
                Some(Kind::Script(_) | Kind::Properties)
            ) {
                continue;
            }
            names.all.add(&file.content);
            let place = match build_of(&file.path, index) {
                Some(top) => names.builds.entry(top).or_default(),
                None => &mut names.anywhere,
            };
            place.add(&file.content);
        }
        names
    }

    /// The places that may set what the script at `path` refers to.
    fn places(&self, path: &Path, index: &Index<'_>) -> Vec<&Place<'a>> {
        match build_of(path, index).and_then(|top| self.builds.get(top)) {
            Some(build) => vec![build, &self.anywhere],
            None => vec![&self.all],
        }
    }
}

/// The version a `gradle.lockfile` pins for each library, by group and
/// artifact; `None` where it pins more than one, or one longer than
/// [`MAX_EXPANDED_LEN`].
type Pinned = HashMap<(String, String), Option<String>>;

/// What each directory's `gradle.lockfile` pins.
fn pinned_versions(files: &[GradleFile]) -> HashMap<&Path, Pinned> {
    let mut pinned: HashMap<&Path, Pinned> = HashMap::new();
    for file in files {
        let Content::Lockfile(locked) = &file.content else {
            continue;
        };
        let directory = pinned.entry(directory_of(&file.path)).or_default();
        for library in locked {
            let pin = Some(&library.version).filter(|version| version.len() <= MAX_EXPANDED_LEN);
            directory
                .entry((library.group.clone(), library.artifact.clone()))
                .and_modify(|version| {
                    if version.as_ref() != pin {
                        *version = None;
                    }
                })
                .or_insert_with(|| pin.cloned());
        }
    }
    pinned
}

/// Where the references of a script are looked up.
struct Lookup<'a> {
    script: &'a Script,
    places: Vec<&'a Place<'a>>,
}

impl Lookup<'_> {
    /// The value of the name `name`, if it is known: the one value that all
    /// the places together give it, unless it is the script's alone.
    fn value(&self, name: &str) -> Option<&str> {
        // Only the script's local names and catalog versions hold a `:`.
        if name.contains(':') {
            return self.script.locals.get(name).and_then(Assigned::value);
        }
        if self.places.iter().any(|place| place.unread) {
            return None;
        }
        let mut given = self.places.iter().filter_map(|it| it.values.get(name));
        let value = given.next()?;
        value.filter(|_| given.all(|other| other == value))
    }

    /// `parts` with each reference worked out. [`UNKNOWN`] stands for one
    /// that cannot be, or whose value would make the text longer than
    /// [`MAX_EXPANDED_LEN`]: only references can make it grow past the
    /// literal as written.
    fn expand(&self, parts: &[Part]) -> String {
        let mut text = String::new();
        for part in parts {
            match part {
                Part::Text(piece) => text.push_str(piece),
                Part::Var(name) => match self.value(name) {
                    Some(value) if text.len().saturating_add(value.len()) <= MAX_EXPANDED_LEN => {
                        text.push_str(value);
                    }
                    _ => text.push(UNKNOWN),
                },
                Part::Expr => text.push(UNKNOWN),
            }
        }
        text
    }
}

/// The names and values of a `gradle.properties` file. As in Java
/// properties files, a name ends at `=`, `:` or a space, and the last of
/// two with one name wins. A lone CR ends a line too. Escapes are not
/// worked out: a value is kept as written, backslashes and all. A line that
/// ends in one goes on in the next, which is left out.
fn properties(text: &str) -> HashMap<String, String> {
    /// What Java takes for a space in a line.
    const SPACES: [char; 3] = [' ', '\t', '\x0c'];

    let mut properties = HashMap::new();
    let mut goes_on = false;
    for line in text.replace("\r\n", "\n").split(['\n', '\r']) {
        let continued = std::mem::take(&mut goes_on);
        let line = line.trim_start_matches(SPACES);
        if line.starts_with(['#', '!']) && !continued {
            continue;
        }
        // Of two backslashes, the first escapes the second.
        let backslashes = line.bytes().rev().take_while(|&byte| byte == b'\\');
        goes_on = backslashes.count() % 2 == 1;
        if line.is_empty() || continued {
            continue;
        }
        let end = line
            .find(|c: char| c == '=' || c == ':' || SPACES.contains(&c))
            .unwrap_or(line.len());
        let Some((name, rest)) = line.split_at_checked(end) else {
            continue;
        };
        let rest = rest.trim_start_matches(SPACES);
        let value = rest.strip_prefix(['=', ':']).unwrap_or(rest);
        let value = value.trim_matches(SPACES);
        properties.insert(name.to_owned(), value.to_owned());
    }
    properties
}

/// The libraries a `gradle.lockfile` pins whose group and artifact are
/// `wanted`, one line each: `group:artifact:version=configuration,…`.
/// Other lines are skipped, and so is a configuration a line names again.
fn lockfile(text: &str, wanted: impl Fn(&str, &str) -> bool) -> Vec<Locked> {
    let mut locked = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let Some((coordinates, configurations)) = line.split_once('=') else {
            continue;
        };
        let mut parts = coordinates.split(':');
        let (Some(group), Some(artifact), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if version.is_empty() || !wanted(group, artifact) {
            continue;
        }
        let mut seen = HashSet::new();
        locked.push(Locked {
            group: group.to_owned(),
            artifact: artifact.to_owned(),
            version: version.to_owned(),
            configurations: configurations
                .split(',')
                .map(str::trim)
                .filter(|configuration| !configuration.is_empty() && seen.insert(*configuration))
                .map(str::to_owned)
                .collect(),
            line: u32::try_from(number.saturating_add(1))
                .ok()
                .and_then(LineNumber::new),
        });
    }
    locked
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    fn analyzer() -> GradleAnalyzer {
        GradleAnalyzer::new().unwrap()
    }

    fn read(files: &[(&str, &str)]) -> Vec<GradleFile> {
        let analyzer = analyzer();
        files
            .iter()
            .map(|(path, text)| analyzer.read(Path::new(path), text.as_bytes()).unwrap())
            .collect()
    }

    /// Each finding as `path:line rule purl scopes`.
    fn rendered(files: &[(&str, &str)]) -> Vec<String> {
        analyzer()
            .findings(&read(files))
            .iter()
            .map(|finding| {
                let library = finding.library.as_ref().unwrap();
                let scopes = if library.scopes.is_empty() {
                    "-".to_owned()
                } else {
                    library.scopes.join(",")
                };
                format!(
                    "{}:{} {} {} {scopes}",
                    finding.location.path.to_string_lossy().replace('\\', "/"),
                    finding.location.line.map_or(0, LineNumber::get),
                    finding.rule_id,
                    library.purl(),
                )
            })
            .collect()
    }

    #[test]
    fn files_are_told_apart_by_name() {
        let kinds = [
            ("build.gradle", Some(Kind::Script(Dialect::Groovy))),
            ("a/settings.gradle.kts", Some(Kind::Script(Dialect::Kotlin))),
            ("gradle/deps.gradle", Some(Kind::Script(Dialect::Groovy))),
            ("gradle.properties", Some(Kind::Properties)),
            ("a/gradle.lockfile", Some(Kind::Lockfile)),
            ("gradle/libs.versions.toml", Some(Kind::Catalog)),
            ("a/gradle/libs.versions.toml", Some(Kind::Catalog)),
            ("libs.versions.toml", None),
            ("config/libs.versions.toml", None),
            ("buildscript-gradle.lockfile", None),
            ("gradle/.versions.toml", None),
            (".gradle", None),
            ("build.gradle.bak", None),
            ("pom.xml", None),
        ];
        for (path, kind) in kinds {
            assert_eq!(kind_of(Path::new(path)), kind, "{path}");
        }
    }

    #[test]
    fn a_file_that_cannot_be_read_is_refused() {
        let analyzer = analyzer();
        let too_large = vec![b' '; usize::try_from(MAX_BUILD_FILE_BYTES).unwrap() + 1];
        assert!(matches!(
            analyzer.read(Path::new("build.gradle"), &too_large),
            Err(GradleError::TooLarge { .. })
        ));
        assert!(matches!(
            analyzer.read(Path::new("build.gradle"), b"api 'caf\xe9'"),
            Err(GradleError::NotUtf8)
        ));
        assert!(matches!(
            analyzer.read(Path::new("gradle/libs.versions.toml"), b"[libraries"),
            Err(GradleError::Catalog { .. })
        ));
        assert!(matches!(
            analyzer.read(Path::new("pom.xml"), b""),
            Err(GradleError::NotAGradleFile)
        ));
        let largest = vec![b' '; usize::try_from(MAX_BUILD_FILE_BYTES).unwrap()];
        assert!(analyzer.read(Path::new("build.gradle"), &largest).is_ok());
    }

    #[test]
    fn a_script_version_comes_from_a_name_the_build_sets() {
        let found = rendered(&[
            ("build.gradle", "ext { bc = '1.80'; tink = '1.15.0' }\n"),
            ("gradle.properties", "tink=1.15.0\nconscrypt = 2.5.2\n"),
            (
                "app/build.gradle",
                "ext.pkix = '1.81'\n\
                 dependencies {\n\
                 \x20   api \"org.bouncycastle:bcprov-jdk18on:$bc\"\n\
                 \x20   api \"com.google.crypto.tink:tink:${tink}\"\n\
                 \x20   api \"org.conscrypt:conscrypt-openjdk:$conscrypt\"\n\
                 \x20   api \"org.bouncycastle:bcpkix-jdk18on:$missing\"\n\
                 }\n",
            ),
            (
                "app/sub/build.gradle.kts",
                "dependencies { implementation(\"org.bouncycastle:bcpkix-jdk18on:$pkix\") }\n",
            ),
            ("other/build.gradle", "ext.pkix = '1.79'\n"),
        ]);
        assert_eq!(
            found,
            [
                "app/build.gradle:3 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80 api",
                "app/build.gradle:4 java/gradle/dependency pkg:maven/com.google.crypto.tink/tink@1.15.0 api",
                "app/build.gradle:5 java/gradle/dependency pkg:maven/org.conscrypt/conscrypt-openjdk@2.5.2 api",
                "app/build.gradle:6 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on api",
                // Two projects give the name two values.
                "app/sub/build.gradle.kts:1 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on implementation",
            ]
        );
    }

    #[test]
    fn a_local_name_of_another_script_is_not_seen() {
        let app = "val bc: String by project\n\
                   dependencies { api(\"org.bouncycastle:bcprov-jdk18on:$bc\") }\n";
        for (root, version) in [
            ("val bc = property(\"bc\") as String\n", "@1.80"),
            ("val bc = \"1.60\"\n", "@1.80"),
            ("fun f(bc: String) { }\n", "@1.80"),
            ("extra[\"bc\"] = \"1.78\"\n", ""),
            ("val bc by extra(\"1.78\")\n", ""),
            ("val bc by extra(\"1.80\")\n", "@1.80"),
        ] {
            let found = rendered(&[
                ("settings.gradle.kts", ""),
                ("core/gradle.properties", "bc=1.80\n"),
                ("core/build.gradle.kts", root),
                ("core/app/build.gradle.kts", app),
            ]);
            let expected = format!(
                "core/app/build.gradle.kts:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on{version} api"
            );
            assert_eq!(found, [expected], "{root}");
        }
        // The script's own are.
        let found = rendered(&[
            ("gradle.properties", "bc=1.80\n"),
            (
                "build.gradle",
                "def bc = '1.60'\napi \"org.bouncycastle:bcprov-jdk18on:$bc\"\n",
            ),
        ]);
        assert_eq!(
            found,
            [
                "build.gradle:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on@1.60 api"
            ]
        );
    }

    #[test]
    fn a_catalog_in_a_settings_script_reports_its_libraries() {
        let found = rendered(&[(
            "settings.gradle.kts",
            "dependencyResolutionManagement { versionCatalogs { create(\"libs\") {\n\
             \x20   version(\"bc\", \"1.78\")\n\
             \x20   library(\"prov\", \"org.bouncycastle\", \"bcprov-jdk18on\").versionRef(\"bc\")\n\
             \x20   library(\"pkix\", \"org.bouncycastle\", \"bcpkix-jdk18on\").version(\"1.79\")\n\
             \x20   library(\"util\", \"org.bouncycastle\", \"bcutil-jdk18on\").versionRef(\"other\")\n\
             } } }\n",
        )]);
        assert_eq!(
            found,
            [
                "settings.gradle.kts:3 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78 -",
                "settings.gradle.kts:4 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.79 -",
                "settings.gradle.kts:5 java/gradle/dependency pkg:maven/org.bouncycastle/bcutil-jdk18on -",
            ]
        );
    }

    #[test]
    fn an_assignment_whose_value_is_unknown_hides_one_further_up() {
        let found = rendered(&[
            ("build.gradle", "ext.bc = '1.80'\n"),
            (
                "app/build.gradle",
                "def bc = versions.bc\napi \"org.bouncycastle:bcprov-jdk18on:$bc\"\n",
            ),
        ]);
        assert_eq!(
            found,
            [
                "app/build.gradle:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on api"
            ]
        );
    }

    #[test]
    fn lookups_stop_at_the_directory_with_a_settings_file() {
        let app = "dependencies {\n\
                   \x20   api \"org.bouncycastle:bcprov-jdk18on:$outer\"\n\
                   \x20   api \"org.bouncycastle:bcpkix-jdk18on:$inner\"\n\
                   \x20   api \"org.bouncycastle:bcutil-jdk18on:$top\"\n\
                   }\n";
        for settings in ["settings.gradle", "settings.gradle.kts"] {
            let nested = format!("samples/demo/{settings}");
            let found = rendered(&[
                ("build.gradle", "ext.outer = '1.60'\n"),
                ("gradle.properties", "top=1.60\n"),
                (settings, "rootProject.name = 'outer'\n"),
                (&nested, "rootProject.name = 'demo'\n"),
                ("samples/demo/build.gradle", "ext.inner = '1.78'\n"),
                ("samples/demo/gradle.properties", "top=1.79\n"),
                ("samples/demo/app/build.gradle", app),
            ]);
            assert_eq!(
                found,
                [
                    "samples/demo/app/build.gradle:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on api",
                    "samples/demo/app/build.gradle:3 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.78 api",
                    "samples/demo/app/build.gradle:4 java/gradle/dependency pkg:maven/org.bouncycastle/bcutil-jdk18on@1.79 api",
                ],
                "{settings}"
            );
        }
    }

    #[test]
    fn lookups_stop_at_build_src() {
        let uses = "api \"org.bouncycastle:bcprov-jdk18on:$outer\"\n\
                    api \"org.bouncycastle:bcpkix-jdk18on:$inner\"\n";
        for script in ["buildSrc/build.gradle", "buildSrc/plugins/build.gradle"] {
            let found = rendered(&[
                ("settings.gradle", ""),
                ("build.gradle", "ext.outer = '1.60'\n"),
                ("gradle.properties", "outer=1.60\ninner=1.60\n"),
                ("buildSrc/gradle.properties", "inner=1.78\n"),
                (script, uses),
            ]);
            assert_eq!(
                found,
                [
                    format!(
                        "{script}:1 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on api"
                    ),
                    format!(
                        "{script}:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.78 api"
                    ),
                ]
            );
        }
    }

    /// The version found for the one library of `script`, in a tree with
    /// `files` too.
    fn version_in(script: &str, text: &str, files: &[(&str, &str)]) -> Option<String> {
        let mut all = vec![(script, text)];
        all.extend(files);
        let findings = analyzer().findings(&read(&all));
        let [finding] = findings.as_slice() else {
            panic!("{findings:?}");
        };
        finding.library.clone().unwrap().version
    }

    #[test]
    fn a_convention_plugin_sees_the_build_it_runs_in() {
        let uses = "api \"org.bouncycastle:bcprov-jdk18on:$bc\"\n";
        let kotlin = format!("val bc: String by project\n{uses}");
        let settings = ("settings.gradle", "");
        let root = ("gradle.properties", "bc=1.78\n");
        let inner = ("buildSrc/gradle.properties", "bc=1.60\n");
        for (plugin, uses) in [
            ("buildSrc/src/main/groovy/conv.gradle", uses),
            ("buildSrc/src/main/kotlin/conv.gradle.kts", &kotlin),
            (
                "buildSrc/src/main/kotlin/org/harborline/conv.gradle.kts",
                &kotlin,
            ),
            ("buildSrc/plugins/src/main/groovy/conv.gradle", uses),
        ] {
            let version = |files: &[(&str, &str)]| version_in(plugin, uses, files);
            let found = Some("1.78".to_owned());
            assert_eq!(version(&[settings, root]), found, "{plugin}");
            assert_eq!(version(&[settings, root, inner]), found, "{plugin}");
            assert_eq!(
                version(&[settings, root, inner, ("buildSrc/settings.gradle", "")]),
                found,
                "{plugin}"
            );
            let script = ("build.gradle", "ext.bc = '1.78'\n");
            assert_eq!(version(&[settings, script, inner]), found, "{plugin}");
            let script = ("build.gradle", "ext.bc = '1.70'\n");
            assert_eq!(version(&[settings, root, script]), None, "{plugin}");
            assert_eq!(version(&[settings, inner]), None, "{plugin}");
        }

        // One of another build may run in any build: they have to agree.
        let files = [
            settings,
            root,
            ("logic/settings.gradle", ""),
            ("logic/gradle.properties", "bc=1.60\n"),
        ];
        let plugin = "logic/src/main/groovy/conv.gradle";
        assert_eq!(version_in(plugin, uses, &files), None);
        assert_eq!(
            version_in(plugin, uses, &files[..3]).as_deref(),
            Some("1.78")
        );
        let sets = format!("ext.bc = '1.79'\n{uses}");
        assert_eq!(version_in(plugin, &sets, &files[..3]), None);
        let version = version_in(plugin, &sets, &[("logic/settings.gradle", "")]);
        assert_eq!(version.as_deref(), Some("1.79"));
        let own = format!("def bc = '1.79'\n{uses}");
        assert_eq!(version_in(plugin, &own, &files).as_deref(), Some("1.79"));
        // Other sources are no plugins.
        let script = "app/src/groovy/conv.gradle";
        assert_eq!(version_in(script, uses, &files).as_deref(), Some("1.78"));
    }

    #[test]
    fn a_name_has_the_one_value_that_the_whole_build_gives_it() {
        let uses = "api \"org.bouncycastle:bcprov-jdk18on:$bc\"\n";
        let settings = ("settings.gradle.kts", "");
        let properties = ("gradle.properties", "bc=1.78\n");
        // `V` stands for the value.
        for (path, text) in [
            // Any script or `gradle.properties` counts.
            ("build.gradle", "ext.bc = 'V'"),
            ("app/gradle.properties", "bc=V"),
            ("web/gradle.properties", "bc=V"),
            ("web/app/build.gradle", "ext.bc = 'V'"),
            ("gradle/versions.gradle", "ext.bc = 'V'"),
            ("app/versions.gradle", "ext.bc = 'V'"),
            (
                "settings.gradle",
                "gradle.beforeProject { it.ext.bc = 'V' }",
            ),
            ("buildSrc/src/main/groovy/conv.gradle", "ext.bc = 'V'"),
            ("src/main/groovy/conv.gradle", "ext.bc = 'V'"),
            // However the name is set, and on whatever.
            ("build.gradle", "ext { bc = 'V' }"),
            ("build.gradle", "ext { set('bc', 'V') }"),
            ("build.gradle", "ext['bc'] = 'V'"),
            ("build.gradle", "ext.'bc' = 'V'"),
            ("build.gradle", "ext.set('bc', 'V')"),
            ("build.gradle", "setProperty('bc', 'V')"),
            ("build.gradle", "subprojects { ext.bc = 'V' }"),
            ("build.gradle", "subprojects.each { it.bc = 'V' }"),
            ("build.gradle", "subprojects { p -> p.bc = 'V' }"),
            ("build.gradle", "project(':app') { ext.bc = 'V' }"),
            ("build.gradle", "project(':app').ext.bc = 'V'"),
            (
                "build.gradle",
                "def app = project(':app')\napp.ext.bc = 'V'",
            ),
            ("build.gradle", "tasks.register('x') { ext.bc = 'V' }"),
            ("build.gradle", "def f() { ext.bc = 'V' }"),
            ("build.gradle", "buildscript { ext.bc = 'V' }"),
            ("build.gradle", "if (!hasProperty('bc')) ext.bc = 'V'"),
            ("web/build.gradle", "parent.ext.bc = 'V'"),
            ("web/build.gradle", "rootProject.with { ext.bc = 'V' }"),
            ("build.gradle.kts", "extra[\"bc\"] = \"V\""),
            ("build.gradle.kts", "val bc by extra(\"V\")"),
            ("build.gradle.kts", "extra.apply { set(\"bc\", \"V\") }"),
            (
                "build.gradle.kts",
                "project.extensions.extraProperties[\"bc\"] = \"V\"",
            ),
            (
                "build.gradle.kts",
                "subprojects { if (x) extra[\"bc\"] = \"V\" }",
            ),
        ] {
            for (value, version, alone) in [
                ("1.78", Some("1.78"), Some("1.78")),
                ("1.60", None, Some("1.60")),
            ] {
                let text = text.replace('V', value);
                let files = [(path, text.as_str()), settings, properties];
                let found = version_in("app/build.gradle", uses, &files);
                assert_eq!(found.as_deref(), version, "{path}: {text}");
                let found = version_in("app/build.gradle", uses, &files[..2]);
                assert_eq!(found.as_deref(), alone, "{path}: {text}");
            }
        }

        // The script that uses the name is one of them, and so is one that
        // gives it a value not known.
        for sets in ["ext.bc = '1.60'", "ext.bc = other()", "ext.bc += '.1'"] {
            let files = [settings, properties];
            let text = format!("{sets}\n{uses}");
            assert_eq!(version_in("app/build.gradle", &text, &files), None);
            let files = [settings, properties, ("build.gradle", sets)];
            assert_eq!(version_in("app/build.gradle", uses, &files), None);
        }
        // Three files, the last of which has the first one's value.
        let files = [
            settings,
            properties,
            ("app/gradle.properties", "bc=1.60\n"),
            ("web/gradle.properties", "bc=1.78\n"),
        ];
        assert_eq!(version_in("app/build.gradle", uses, &files), None);
    }

    #[test]
    fn what_is_set_outside_the_build_does_not_count() {
        let uses = "api \"org.bouncycastle:bcprov-jdk18on:$bc\"\n";
        for (path, text) in [
            ("demo/gradle.properties", "bc=1.60\n"),
            ("demo/app/build.gradle", "ext.bc = '1.60'\n"),
            ("buildSrc/gradle.properties", "bc=1.60\n"),
            ("buildSrc/build.gradle", "ext.bc = '1.60'\n"),
            ("src/test/resources/build.gradle", "ext.bc = '1.60'\n"),
            (
                "src/test/resources/src/main/groovy/conv.gradle",
                "ext.bc = '1.60'\n",
            ),
            (
                "src/test/demo/buildSrc/src/main/groovy/conv.gradle",
                "ext.bc = '1.60'\n",
            ),
            // Nor does a local name.
            ("build.gradle", "def bc = '1.60'\n"),
            ("build.gradle.kts", "val bc = \"1.60\"\n"),
            ("build.gradle", "def f(bc) { }\nlist.each { bc -> }\n"),
        ] {
            let files = [
                ("settings.gradle", ""),
                ("demo/settings.gradle", ""),
                ("gradle.properties", "bc=1.78\n"),
                (path, text),
            ];
            let found = version_in("app/build.gradle", uses, &files);
            assert_eq!(found.as_deref(), Some("1.78"), "{path}: {text}");
        }
    }

    #[test]
    fn a_build_with_no_settings_file_starts_at_its_topmost_build_file() {
        let uses = "api \"org.bouncycastle:bcprov-jdk18on:$bc\"\n";
        let one = ("one/gradle.properties", "bc=1.60\n");
        let two = ("two/gradle.properties", "bc=1.78\n");
        let version = |files: &[(&str, &str)]| version_in("two/x/app/build.gradle", uses, files);
        assert_eq!(version(&[one, two]).as_deref(), Some("1.78"));
        assert_eq!(version(&[one]), None);
        for top in ["build.gradle", "build.gradle.kts", "gradle.properties"] {
            assert_eq!(version(&[one, two, (top, "")]), None, "{top}");
            assert_eq!(version(&[one, (top, "")]).as_deref(), Some("1.60"), "{top}");
        }
        // Any other script may be one that some build applies.
        let found = version(&[one, two, ("versions.gradle", "")]);
        assert_eq!(found.as_deref(), Some("1.78"));
    }

    #[test]
    fn a_file_very_far_down_may_be_part_of_any_build() {
        let uses = "api \"org.bouncycastle:bcprov-jdk18on:$bc\"\n";
        let settings = ("settings.gradle", "");
        let properties = ("gradle.properties", "bc=1.78\n");
        let demo = [
            ("demo/settings.gradle", ""),
            ("demo/gradle.properties", "bc=1.60\n"),
        ];
        // The directory of the settings file is one of those looked at.
        for (depth, with_demo) in [(MAX_DIRECTORIES - 1, Some("1.78")), (MAX_DIRECTORIES, None)] {
            let directory = "d/".repeat(depth);
            let script = format!("{directory}build.gradle");
            let mut files = vec![settings, properties];
            let found = version_in(&script, uses, &files);
            assert_eq!(found.as_deref(), Some("1.78"), "{depth}");
            files.extend(demo);
            let found = version_in(&script, uses, &files);
            assert_eq!(found.as_deref(), with_demo, "{depth}");
            // What it sets counts too.
            let files = [settings, properties, (script.as_str(), "ext.bc = '1.60'\n")];
            assert_eq!(version_in("app/build.gradle", uses, &files), None);
        }
    }

    #[test]
    fn a_name_bound_or_set_under_a_condition_hides_one_further_up() {
        let root = (
            "build.gradle",
            "ext { bc = '1.60'; pkix = '1.60'; util = '1.60'; tls = '1.60'; pg = '1.60' }\n",
        );
        let groovy = "def prov(bc) { \"org.bouncycastle:bcprov-jdk18on:$bc\" }\n\
                      if (legacy) pkix = '1.70'\n\
                      else pkix = '1.78'\n\
                      @Field String util = '1.78'\n\
                      ['1.78'].each { tls -> api \"org.bouncycastle:bctls-jdk18on:$tls\" }\n\
                      dependencies {\n\
                      \x20   api \"org.bouncycastle:bcpkix-jdk18on:$pkix\"\n\
                      \x20   api \"org.bouncycastle:bcutil-jdk18on:$util\"\n\
                      \x20   api \"org.bouncycastle:bcpg-jdk18on:$pg\"\n\
                      }\n";
        assert_eq!(
            rendered(&[root, ("app/build.gradle", groovy)]),
            [
                "app/build.gradle:1 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on -",
                "app/build.gradle:5 java/gradle/dependency pkg:maven/org.bouncycastle/bctls-jdk18on api",
                "app/build.gradle:7 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on api",
                "app/build.gradle:8 java/gradle/dependency pkg:maven/org.bouncycastle/bcutil-jdk18on@1.78 api",
                "app/build.gradle:9 java/gradle/dependency pkg:maven/org.bouncycastle/bcpg-jdk18on@1.60 api",
            ]
        );

        let kotlin = "fun prov(bc: String) = \"org.bouncycastle:bcprov-jdk18on:$bc\"\n\
                      when { legacy -> pkix = \"1.70\" }\n\
                      @Suppress(\"unused\") val util = \"1.78\"\n\
                      for (tls in versions) {\n\
                      \x20   dependencies { api(\"org.bouncycastle:bctls-jdk18on:$tls\") }\n\
                      }\n\
                      dependencies {\n\
                      \x20   api(\"org.bouncycastle:bcpkix-jdk18on:$pkix\")\n\
                      \x20   api(\"org.bouncycastle:bcutil-jdk18on:$util\")\n\
                      \x20   val pg: String by project\n\
                      \x20   api(\"org.bouncycastle\", name = \"bcpg-jdk18on\", version = pg)\n\
                      }\n";
        assert_eq!(
            rendered(&[root, ("app/build.gradle.kts", kotlin)]),
            [
                "app/build.gradle.kts:1 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on -",
                "app/build.gradle.kts:5 java/gradle/dependency pkg:maven/org.bouncycastle/bctls-jdk18on api",
                "app/build.gradle.kts:8 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on api",
                "app/build.gradle.kts:9 java/gradle/dependency pkg:maven/org.bouncycastle/bcutil-jdk18on@1.78 api",
                "app/build.gradle.kts:11 java/gradle/dependency pkg:maven/org.bouncycastle/bcpg-jdk18on@1.60 api",
            ]
        );
    }

    #[test]
    fn coordinates_with_no_artifact_name_are_no_library() {
        let found = rendered(&[
            (
                "build.gradle",
                "dependencies {\n\
                 \x20   api 'org.bouncycastle::1.78'\n\
                 \x20   api 'org.bouncycastle:@jar'\n\
                 \x20   api group: 'org.bouncycastle', name: '', version: '1.78'\n\
                 }\n",
            ),
            (
                "app/build.gradle.kts",
                "dependencies { api(\"org.bouncycastle\", \"\", \"1.78\") }\n",
            ),
            (
                "gradle.lockfile",
                "org.bouncycastle::1.78=runtimeClasspath\n",
            ),
            (
                "gradle/libs.versions.toml",
                "[libraries]\n\
                 a = \"org.bouncycastle::1.78\"\n\
                 b = { group = \"org.bouncycastle\", name = \"\", version = \"1.78\" }\n",
            ),
        ]);
        assert_eq!(found, Vec::<String>::new());
    }

    #[test]
    fn a_library_whose_name_is_not_known_is_not_reported() {
        let found = rendered(&[(
            "build.gradle",
            "def known = 'bcprov'\n\
             dependencies {\n\
             \x20   api \"org.bouncycastle:$known-jdk18on:1.78\"\n\
             \x20   api \"org.bouncycastle:$missing-jdk18on:1.78\"\n\
             \x20   api \"org.bouncycastle:${a + b}:1.78\"\n\
             \x20   api group: 'org.bouncycastle', name: \"$missing\", version: '1.78'\n\
             \x20   api group: \"$missing\", name: 'bcprov-jdk18on', version: '1.78'\n\
             \x20   ['bcpkix'].each { module -> api \"org.bouncycastle:$module-jdk18on:1.78\" }\n\
             }\n",
        )]);
        assert_eq!(
            found,
            [
                "build.gradle:3 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78 api"
            ]
        );
    }

    #[test]
    fn a_file_that_could_not_be_read_is_still_there() {
        let analyzer = analyzer();
        let read =
            |path: &str, text: &str| analyzer.read(Path::new(path), text.as_bytes()).unwrap();
        let purls = |files: &[GradleFile]| -> Vec<String> {
            let findings = analyzer.findings(files);
            let libraries = findings
                .iter()
                .filter_map(|finding| finding.library.as_ref());
            libraries.map(Library::purl).collect()
        };
        let app = "dependencies {\n\
                   \x20   api \"org.bouncycastle:bcprov-jdk18on:$outer\"\n\
                   \x20   api \"org.bouncycastle:bcpkix-jdk18on:$inner\"\n\
                   }\n";
        let root = "ext { outer = '1.60'; inner = '1.60' }\n";

        // A settings file not read still marks the top of its build, of
        // which no name is known.
        let files = [
            read("build.gradle", root),
            GradleFile::unread(Path::new("demo/settings.gradle.kts")),
            read("demo/build.gradle", "ext.inner = '1.78'\n"),
            read("demo/app/build.gradle", app),
            read("app/build.gradle", app),
        ];
        assert_eq!(
            purls(&files),
            [
                "pkg:maven/org.bouncycastle/bcprov-jdk18on",
                "pkg:maven/org.bouncycastle/bcpkix-jdk18on",
                "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.60",
                "pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.60",
            ]
        );

        // A script or a `gradle.properties` not read may set any name of its
        // build, but none that is the script's alone.
        let uses = "def own = '1.79'\n\
                    api \"org.bouncycastle:bcprov-jdk18on:$outer\"\n\
                    api \"org.bouncycastle:bcpkix-jdk18on:$own\"\n";
        for (unread, version) in [
            ("build.gradle.kts", ""),
            ("settings.gradle", ""),
            ("gradle.properties", ""),
            ("web/gradle.properties", ""),
            ("gradle/versions.gradle", ""),
            ("buildSrc/src/main/groovy/conv.gradle", ""),
            ("demo/src/main/groovy/conv.gradle", ""),
            // Any other file, or one of another build, changes nothing.
            ("gradle.lockfile", "@1.60"),
            ("gradle/libs.versions.toml", "@1.60"),
            ("buildSrc/build.gradle", "@1.60"),
            ("demo/build.gradle", "@1.60"),
        ] {
            let files = [
                read("build.gradle", root),
                read("demo/settings.gradle", ""),
                GradleFile::unread(Path::new(unread)),
                read("app/build.gradle", uses),
            ];
            assert_eq!(
                purls(&files),
                [
                    format!("pkg:maven/org.bouncycastle/bcprov-jdk18on{version}"),
                    "pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.79".to_owned(),
                ],
                "{unread}"
            );
        }
    }

    #[test]
    fn a_referenced_value_with_a_space_is_unknown() {
        let found = rendered(&[
            (
                "gradle.properties",
                "bc = 1.78 # pinned\nprefix = org.bouncy castle\n",
            ),
            (
                "build.gradle",
                "dependencies {\n\
                 \x20   api \"org.bouncycastle:bcprov-jdk18on:$bc\"\n\
                 \x20   api group: 'org.bouncycastle', name: 'bcpkix-jdk18on', version: bc\n\
                 \x20   api group: 'org.bouncycastle', name: 'bcutil-jdk18on', version: '1.78 '\n\
                 \x20   api \"$prefix:bctls-jdk18on:1.78\"\n\
                 }\n",
            ),
        ]);
        assert_eq!(
            found,
            [
                "build.gradle:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on api",
                "build.gradle:3 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on api",
                "build.gradle:4 java/gradle/dependency pkg:maven/org.bouncycastle/bcutil-jdk18on api",
            ]
        );
    }

    #[test]
    fn a_version_is_told_from_how_it_is_written() {
        let versions = [
            ("1.78", Some("1.78")),
            ("1.78!!", Some("1.78")),
            ("1.+", Some("1.+")),
            ("[1.7, 1.8[!!1.7.25", Some("1.7.25")),
            ("[1.7, 1.8[!!", Some("[1.7,1.8[")),
            ("[1.7, 1.8[", Some("[1.7,1.8[")),
            ("]1.7 , 1.8]", Some("]1.7,1.8]")),
            ("(, 2.0)", Some("(,2.0)")),
            ("[1.7]", Some("[1.7]")),
            ("(see the notes)", None),
            ("(1, 2, 3)", None),
            ("(1, 2", None),
            ("1.78 ", None),
            ("1.\0", None),
            ("[1.7, \0[", None),
            (".*", None),
            ("$1.78", None),
            ("1.$bc", None),
            ("[1.7, $max[", None),
            ("_", None),
            ("%s", None),
            ("1.%d", None),
            ("{{bcVersion}}", None),
            ("-", None),
            ("(,)", None),
            ("[1.%d]", None),
            ("1.78]", None),
            ("1,78", None),
            ("+", Some("+")),
            ("++", None),
            ("1_78", Some("1_78")),
            ("1.78.0-rc.1+build-5", Some("1.78.0-rc.1+build-5")),
            ("latest.release", Some("latest.release")),
            ("!!", None),
            ("1.78!!!", None),
            ("", None),
        ];
        for (written, version) in versions {
            assert_eq!(version_of(written).as_deref(), version, "{written:?}");
        }
    }

    #[test]
    fn a_version_gradle_picks_comes_from_the_lockfile() {
        let script = "dependencies {\n\
                      \x20   api 'org.bouncycastle:bcprov-jdk18on:1.+'\n\
                      \x20   api 'org.bouncycastle:bcpkix-jdk18on:latest.release'\n\
                      \x20   api 'org.bouncycastle:bcutil-jdk18on:[1.7, 1.8['\n\
                      \x20   api 'org.bouncycastle:bctls-jdk18on:1.70'\n\
                      \x20   api 'org.bouncycastle:bcpg-jdk18on:+'\n\
                      }\n";
        let purls = |files: &[(&str, &str)]| -> Vec<String> {
            let findings = analyzer().findings(&read(files));
            let libraries = findings
                .iter()
                .filter(|finding| finding.rule_id == RuleId::new(SCRIPT_RULE))
                .filter_map(|finding| finding.library.as_ref());
            libraries
                .map(|library| library.version.clone().unwrap_or_default())
                .collect()
        };
        assert_eq!(
            purls(&[("build.gradle", script)]),
            ["1.+", "latest.release", "[1.7,1.8[", "1.70", "+"]
        );
        let lockfile = "org.bouncycastle:bcprov-jdk18on:1.78=a\n\
                        org.bouncycastle:bcpkix-jdk18on:1.78=a\n\
                        org.bouncycastle:bcutil-jdk18on:1.78=a\n\
                        org.bouncycastle:bctls-jdk18on:1.78=a\n\
                        org.bouncycastle:bcpg-jdk18on:1.77=a\n\
                        org.bouncycastle:bcpg-jdk18on:1.78=b\n";
        assert_eq!(
            purls(&[("build.gradle", script), ("gradle.lockfile", lockfile)]),
            ["1.78", "1.78", "1.78", "1.70", "+"]
        );
    }

    #[test]
    fn a_version_block_leaves_the_version_to_the_lockfile() {
        let script = "dependencies {\n\
                      \x20   api('org.bouncycastle:bcprov-jdk18on:1.70') { version { strictly '1.78' } }\n\
                      \x20   api 'org.bouncycastle:bcpkix-jdk18on:1.70'\n\
                      }\n";
        let lockfile = "org.bouncycastle:bcprov-jdk18on:1.78=a\n";
        let unlocked = rendered(&[("build.gradle", script)]);
        assert_eq!(
            unlocked,
            [
                "build.gradle:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on api",
                "build.gradle:3 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.70 api",
            ]
        );
        let locked = rendered(&[("build.gradle", script), ("gradle.lockfile", lockfile)]);
        assert_eq!(
            locked.first().map(String::as_str),
            Some(
                "build.gradle:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78 api"
            )
        );
    }

    #[test]
    fn a_placeholder_leaves_the_version_to_the_lockfile() {
        let script = "api 'org.bouncycastle:bcprov-jdk18on:_'\n\
                      api 'org.bouncycastle:bcpkix-jdk18on:V'.replace('V', bc)\n";
        let lockfile = "org.bouncycastle:bcprov-jdk18on:1.78=a\n";
        let found = rendered(&[("build.gradle", script), ("gradle.lockfile", lockfile)]);
        assert_eq!(
            found.get(..2),
            Some(
                [
                    "build.gradle:1 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78 api"
                        .to_owned(),
                    "build.gradle:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on api"
                        .to_owned(),
                ]
                .as_slice()
            )
        );
    }

    #[test]
    fn a_space_is_allowed_in_a_range_alone() {
        let found = rendered(&[(
            "build.gradle",
            "api 'org.bouncycastle:bcprov-jdk18on:[1.7, 1.8[@jar'\n\
             api 'org.bouncycastle:bcpkix-jdk18on:[1.7, 1.8[!!1.78@jar'\n\
             api \"org.bouncycastle:bcutil-jdk18on:[1.7, $max[\"\n\
             api 'org.bouncycastle:bctls-jdk18on:[1.7, 1.8[!!1.78 is old'\n\
             api 'org.bouncycastle:bctls-jdk18on:1.78:[1, 2['\n\
             api 'org.bouncycastle:bctls-jdk18on:[1.7, 1.8[: pinned'\n\
             api 'org.bouncycastle:bctls-jdk18on:(see the notes)'\n",
        )]);
        assert_eq!(
            found,
            [
                "build.gradle:1 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on@%5B1.7%2C1.8%5B api",
                "build.gradle:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.78 api",
                "build.gradle:3 java/gradle/dependency pkg:maven/org.bouncycastle/bcutil-jdk18on api",
            ]
        );
    }

    #[test]
    fn patterns_and_names_cut_off_by_a_join_are_no_library() {
        let found = rendered(&[
            (
                "build.gradle",
                "excludes = ['org.bouncycastle:*', 'org.bouncycastle:.*:.*']\n\
                 api 'org.bouncycastle:bcprov-' + jdk + ':1.78'\n\
                 api 'org.bouncycastle:bcprov-jdk18on:1.' + minor\n\
                 api 'org.bouncycastle:bcpkix-jdk18on' + ':' + '1.78'\n\
                 rule 'org.bouncycastle:bcutil-jdk18on:.*'\n",
            ),
            (
                "app/build.gradle.kts",
                "relocate(\"org.bouncycastle\", \"shaded.org.bouncycastle\")\n",
            ),
        ]);
        assert_eq!(
            found,
            [
                "build.gradle:3 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on api",
                "build.gradle:4 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.78 api",
                "build.gradle:5 java/gradle/dependency pkg:maven/org.bouncycastle/bcutil-jdk18on rule",
            ]
        );
    }

    #[test]
    fn notation_takes_a_classifier_and_an_extension() {
        let found = rendered(&[(
            "build.gradle",
            "api 'org.bouncycastle:bcprov-jdk18on:1.78:sources@jar'\n\
             api 'org.bouncycastle:bcpkix-jdk18on@jar'\n\
             api 'org.bouncycastle:bcutil-jdk18on:1:2:3'\n\
             api 'org.bouncycastle:bctls-jdk18on:'\n\
             logger.warn('org.bouncycastle:bcpg-jdk18on:1.78 is pinned')\n\
             logger.warn(' org.bouncycastle:bcpg-jdk18on')\n",
        )]);
        assert_eq!(
            found,
            [
                "build.gradle:1 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78 api",
                "build.gradle:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on api",
                "build.gradle:4 java/gradle/dependency pkg:maven/org.bouncycastle/bctls-jdk18on api",
            ]
        );
    }

    #[test]
    fn a_lockfile_reports_each_line_and_fills_in_versions() {
        let found = rendered(&[
            (
                "app/build.gradle",
                "dependencies {\n\
                 \x20   implementation 'org.bouncycastle:bcprov-jdk18on'\n\
                 \x20   implementation \"org.bouncycastle:bcpkix-jdk18on:$unknown\"\n\
                 \x20   implementation 'org.bouncycastle:bcutil-jdk18on'\n\
                 }\n",
            ),
            (
                "app/gradle.lockfile",
                "# This is a Gradle generated file for dependency locking.\n\
                 org.bouncycastle:bcprov-jdk18on:1.78=compileClasspath,runtimeClasspath\n\
                 org.bouncycastle:bcpkix-jdk18on:1.78=runtimeClasspath\n\
                 org.bouncycastle:bcutil-jdk18on:1.77=runtimeClasspath\n\
                 org.bouncycastle:bcutil-jdk18on:1.78=testRuntimeClasspath\n\
                 org.example:other:1.0=runtimeClasspath\n\
                 malformed line\n\
                 empty=annotationProcessor\n",
            ),
            (
                "other/build.gradle",
                "api 'org.bouncycastle:bctls-jdk18on'\n",
            ),
        ]);
        assert_eq!(
            found,
            [
                "app/build.gradle:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78 implementation",
                "app/build.gradle:3 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.78 implementation",
                "app/build.gradle:4 java/gradle/dependency pkg:maven/org.bouncycastle/bcutil-jdk18on implementation",
                "app/gradle.lockfile:2 java/gradle/lockfile pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78 compileClasspath,runtimeClasspath",
                "app/gradle.lockfile:3 java/gradle/lockfile pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.78 runtimeClasspath",
                "app/gradle.lockfile:4 java/gradle/lockfile pkg:maven/org.bouncycastle/bcutil-jdk18on@1.77 runtimeClasspath",
                "app/gradle.lockfile:5 java/gradle/lockfile pkg:maven/org.bouncycastle/bcutil-jdk18on@1.78 testRuntimeClasspath",
                "other/build.gradle:1 java/gradle/dependency pkg:maven/org.bouncycastle/bctls-jdk18on api",
            ]
        );
    }

    #[test]
    fn a_lockfile_line_names_each_configuration_once() {
        let found = rendered(&[(
            "gradle.lockfile",
            "org.bouncycastle:bcprov-jdk18on:1.78=runtimeClasspath,compileClasspath, runtimeClasspath,,\n",
        )]);
        assert_eq!(
            found,
            [
                "gradle.lockfile:1 java/gradle/lockfile pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78 runtimeClasspath,compileClasspath"
            ]
        );
    }

    #[test]
    fn a_crafted_lockfile_line_is_read_quickly() {
        let analyzer = analyzer();
        let limit = usize::try_from(MAX_BUILD_FILE_BYTES).unwrap();
        let mut lockfile = String::from("org.bouncycastle:bcprov-jdk18on:1.78=");
        let mut index = 0_usize;
        while lockfile.len() < limit - 200 {
            write!(lockfile, "c{index},").unwrap();
            index += 1;
        }
        let started = std::time::Instant::now();
        let file = analyzer
            .read(Path::new("gradle.lockfile"), lockfile.as_bytes())
            .unwrap();
        let findings = analyzer.findings(&[file]);
        let scopes = findings
            .first()
            .and_then(|finding| finding.library.as_ref())
            .map(|library| library.scopes.len());
        assert_eq!(scopes, Some(index));
        assert!(
            started.elapsed().as_secs() < 10,
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_properties_value_with_a_backslash_is_unknown() {
        let found = rendered(&[
            (
                "gradle.properties",
                "bc=1.7\\u0038\nutil=1.7\\\n    8\ntls=1.78\n",
            ),
            (
                "app/build.gradle",
                "api \"org.bouncycastle:bcprov-jdk18on:$bc\"\n\
                 api \"org.bouncycastle:bcutil-jdk18on:$util\"\n\
                 api \"org.bouncycastle:bctls-jdk18on:$tls\"\n",
            ),
        ]);
        assert_eq!(
            found,
            [
                "app/build.gradle:1 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on api",
                "app/build.gradle:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcutil-jdk18on api",
                "app/build.gradle:3 java/gradle/dependency pkg:maven/org.bouncycastle/bctls-jdk18on@1.78 api",
            ]
        );
    }

    #[test]
    fn a_kotlin_call_with_no_keys_is_reported() {
        let found = rendered(&[(
            "build.gradle.kts",
            "val bc = \"1.78\"\n\
             dependencies {\n\
             \x20   implementation(\"org.bouncycastle\", \"bcprov-jdk18on\", bc)\n\
             \x20   implementation(\"org.bouncycastle\", \"bcpkix-jdk18on\", \"1.79\")\n\
             \x20   implementation(\"org.bouncycastle\", \"bcutil-jdk18on\")\n\
             \x20   implementation(\"org.bouncycastle:bctls-jdk18on:1.78\") {\n\
             \x20       exclude(\"org.bouncycastle\", \"bcprov-jdk18on\")\n\
             \x20   }\n\
             \x20   implementation(\"org.example\", \"bcprov-jdk18on\", \"1.0\")\n\
             }\n",
        )]);
        assert_eq!(
            found,
            [
                "build.gradle.kts:3 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78 implementation",
                "build.gradle.kts:4 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.79 implementation",
                "build.gradle.kts:5 java/gradle/dependency pkg:maven/org.bouncycastle/bcutil-jdk18on implementation",
                "build.gradle.kts:6 java/gradle/dependency pkg:maven/org.bouncycastle/bctls-jdk18on@1.78 implementation",
            ]
        );
    }

    #[test]
    fn a_name_the_script_sets_in_a_way_not_followed_hides_one_further_up() {
        let app = "ext.set('bc', versions.bc)\n\
                   def a = '1', pkix = '1.78'\n\
                   util += '.1'\n\
                   def quoted = (name =~ /\"\"\"/)\n\
                   dependencies {\n\
                   \x20   api \"org.bouncycastle:bcprov-jdk18on:$bc\"\n\
                   \x20   api \"org.bouncycastle:bcpkix-jdk18on:$pkix\"\n\
                   \x20   api \"org.bouncycastle:bcutil-jdk18on:$util\"\n\
                   \x20   api \"org.bouncycastle:bctls-jdk18on:${tls\"\n\
                   \x20   api \"org.bouncycastle:bcpg-jdk18on:$pg\"\n\
                   }\n";
        let found = rendered(&[
            (
                "build.gradle",
                "ext { bc = '1.60'; pkix = '1.60'; util = '1.60'; pg = '1.60' }\n",
            ),
            ("app/build.gradle", app),
        ]);
        assert_eq!(
            found,
            [
                "app/build.gradle:6 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on api",
                "app/build.gradle:7 java/gradle/dependency pkg:maven/org.bouncycastle/bcpkix-jdk18on api",
                "app/build.gradle:8 java/gradle/dependency pkg:maven/org.bouncycastle/bcutil-jdk18on api",
                "app/build.gradle:9 java/gradle/dependency pkg:maven/org.bouncycastle/bctls-jdk18on api",
                "app/build.gradle:10 java/gradle/dependency pkg:maven/org.bouncycastle/bcpg-jdk18on@1.60 api",
            ]
        );
    }

    #[test]
    fn a_catalog_reports_its_libraries() {
        let found = rendered(&[(
            "gradle/libs.versions.toml",
            "[versions]\nbc = \"1.78\"\n\n[libraries]\n\
             bcprov = { module = \"org.bouncycastle:bcprov-jdk18on\", version.ref = \"bc\" }\n\
             junit = \"org.junit.jupiter:junit-jupiter:5.11.0\"\n",
        )]);
        assert_eq!(
            found,
            [
                "gradle/libs.versions.toml:5 java/gradle/catalog pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78 -"
            ]
        );
    }

    #[test]
    fn a_catalog_version_that_a_script_replaces_is_unknown() {
        let catalog = "[versions]\nb-c = \"1.70\"\n[libraries]\n\
                       a = { module = \"org.bouncycastle:bcprov-jdk18on\", version.ref = \"b_c\" }\n\
                       b = { module = \"org.bouncycastle:bcpkix-jdk18on\", version = \"1.70\" }\n";
        let versions = |files: &[(&str, &str)]| -> Vec<String> {
            let mut files = files.to_vec();
            files.push(("app/gradle/libs.versions.toml", catalog));
            let findings = analyzer().findings(&read(&files));
            let of_catalog = findings
                .iter()
                .filter(|finding| finding.rule_id == RuleId::new(CATALOG_RULE));
            of_catalog
                .filter_map(|finding| finding.library.as_ref())
                .map(|library| library.version.clone().unwrap_or_default())
                .collect()
        };
        let known = ["1.70", "1.70"];
        let replaced = ["", "1.70"];
        assert_eq!(versions(&[]), known);
        for (script, expected) in [
            ("version('b.c', '1.78')", replaced),
            ("version('b.c', bc)", replaced),
            ("version('b.c') { strictly '1.78' }", replaced),
            ("version('b.c', '1.70!!')", known),
            ("version('c', '1.78')", known),
            // A name that is no catalog's version.
            ("def version = '1.78'; b.c = '1.78'", known),
        ] {
            let path = "app/settings.gradle";
            assert_eq!(versions(&[(path, script)]), expected, "{script}");
        }
        // The script of another build counts only for a catalog of none.
        let other = ("lib/settings.gradle", "version('b.c', '1.78')");
        assert_eq!(versions(&[("app/settings.gradle", ""), other]), known);
        assert_eq!(versions(&[other]), replaced);
    }

    #[test]
    fn properties_files_are_read_as_iso_8859_1() {
        let read = |text: &[u8]| {
            let file = analyzer().read(Path::new(PROPERTIES_FILE), text).unwrap();
            let Content::Properties(properties) = file.content else {
                panic!("{file:?}");
            };
            properties
        };
        let found = read(b"# Schl\xfcssel\nbc=1.78\nname=\xfc\xa0\n\xa0x=1\n");
        assert_eq!(found.get("bc").map(String::as_str), Some("1.78"));
        assert_eq!(found.get("name").map(String::as_str), Some("\u{fc}\u{a0}"));
        assert_eq!(found.get("\u{a0}x").map(String::as_str), Some("1"));
        // Any of the three line ends will do.
        let found = read(b"a=1\rb=2\r\nc=3\n\rd=4\r");
        for (name, value) in [("a", "1"), ("b", "2"), ("c", "3"), ("d", "4")] {
            assert_eq!(found.get(name).map(String::as_str), Some(value), "{name}");
        }
        assert_eq!(found.len(), 4);
        // Java takes a byte order mark for part of the first name.
        let found = read(b"\xef\xbb\xbfa=1\nb=2\n");
        assert_eq!(found.get("a"), None);
        assert_eq!(found.get("b").map(String::as_str), Some("2"));
    }

    #[test]
    fn properties_files_are_read_as_java_reads_them() {
        let read = properties("# comment\n! comment\n \t\x0ca=1\nb : 2\nc\t3\nd=\ne\nf=5\nf=6\n");
        let get = |name: &str| read.get(name).map(String::as_str);
        assert_eq!(get("a"), Some("1"));
        assert_eq!(get("b"), Some("2"));
        assert_eq!(get("c"), Some("3"));
        assert_eq!(get("d"), Some(""));
        assert_eq!(get("e"), Some(""));
        assert_eq!(get("f"), Some("6"));
    }

    #[test]
    fn a_continued_properties_line_sets_no_name() {
        for end in ["\n", "\r\n", "\r"] {
            let value = |lines: &[&str]| properties(&lines.join(end)).remove("a");
            let one = Some("1".to_owned());
            // What follows a line that goes on is part of it.
            assert_eq!(value(&["a=1", "b=x \\", "  a=2"]), one, "{end:?}");
            assert_eq!(value(&["a=1", "b=x \\", "c \\", "a=2"]), one, "{end:?}");
            assert_eq!(value(&["a=1", "b=x \\\\\\", "a=2"]), one, "{end:?}");
            // So is one that looks like a comment, and an empty one.
            assert_eq!(value(&["b=x \\", "# c", "a=1"]), one, "{end:?}");
            assert_eq!(value(&["a=1", "b=x \\", "# c \\", "a=2"]), one, "{end:?}");
            assert_eq!(value(&["b=x \\", "", "a=1"]), one, "{end:?}");
            // A comment does not go on, nor does a line whose last
            // backslash is escaped or has a space after it.
            assert_eq!(value(&["# b \\", "a=1"]), one, "{end:?}");
            assert_eq!(value(&["b=x \\\\", "a=1"]), one, "{end:?}");
            assert_eq!(value(&["b=x \\ ", "a=1"]), one, "{end:?}");
            // The value that goes on is not known.
            let found = value(&["a=1\\", ".78"]);
            assert_eq!(found.as_deref(), Some("1\\"), "{end:?}");
        }
    }

    #[test]
    fn a_locked_version_is_for_the_libraries_of_its_own_project() {
        let lockfile = (
            "gradle.lockfile",
            "org.bouncycastle:bcprov-jdk18on:1.78=x\n",
        );
        for (version, written) in [("", None), (":1.+", Some("1.+"))] {
            let library = format!("'org.bouncycastle:bcprov-jdk18on{version}'");
            for (text, expected) in [
                (format!("api {library}"), Some("1.78")),
                (
                    format!("allprojects {{ group = 'x' }}\ndependencies {{ api {library} }}"),
                    Some("1.78"),
                ),
                (
                    format!("dependencies {{ api {library} }}\nallprojects {{ group = 'x' }}"),
                    Some("1.78"),
                ),
                (format!("subprojects {{ api {library} }}"), written),
                (
                    format!("project(':app').dependencies.add('api', {library})"),
                    written,
                ),
                // The build script's own classpath is pinned elsewhere.
                (
                    format!("buildscript {{ dependencies {{ classpath {library} }} }}"),
                    written,
                ),
            ] {
                let findings = analyzer().findings(&read(&[("build.gradle", &text), lockfile]));
                let library = findings[0].library.as_ref().unwrap();
                assert_eq!(library.version.as_deref(), expected, "{text}");
            }
        }
    }

    #[test]
    fn a_build_file_in_a_source_set_sees_nothing_outside_it() {
        let uses = "api \"org.bouncycastle:bcprov-jdk18on:$bc\"\n";
        let root = ("gradle.properties", "bc=1.60\n");
        let main = [
            ("settings.gradle", ""),
            root,
            ("app/gradle.properties", "bc=1.60\n"),
        ];
        for script in [
            "app/src/test/resources/demo/build.gradle",
            "app/src/test/build.gradle",
            "app/src/main/resources/x.gradle",
            "buildSrc/src/test/resources/demo/src/main/groovy/conv.gradle",
        ] {
            assert_eq!(version_in(script, uses, &main), None, "{script}");
        }
        assert_eq!(
            version_in("app/src/demo/build.gradle", uses, &main).as_deref(),
            Some("1.60")
        );

        // Test data may be a build of several projects.
        let demo = [root, ("src/test/demo/gradle.properties", "bc=1.78\n")];
        for script in [
            "src/test/demo/build.gradle",
            "src/test/demo/app/build.gradle",
            "src/test/demo/buildSrc/src/main/groovy/conv.gradle",
        ] {
            let version = version_in(script, uses, &demo);
            assert_eq!(version.as_deref(), Some("1.78"), "{script}");
        }
    }

    #[test]
    fn a_build_file_in_a_source_set_is_no_project() {
        let uses = "api \"org.bouncycastle:bcprov-jdk18on:$bc\"\n";
        let block = format!("subprojects {{ {uses} }}\n");
        for (directory, version) in [
            ("src/main/resources/template", Some("1.60")),
            ("app/src/test/resources/demo", Some("1.60")),
            ("app/src/test", Some("1.60")),
            ("app/src/testFixtures/demo", Some("1.60")),
            ("app/src/integrationTest/demo", Some("1.60")),
            // These are projects kept in a directory named `src`, or ones
            // with the name of a source set.
            ("src/app", None),
            ("src", None),
            ("src/test-tools", None),
            ("main", None),
            ("app/test", None),
        ] {
            let path = format!("{directory}/gradle.properties");
            let files = [
                ("settings.gradle", ""),
                ("gradle.properties", "bc=1.60\n"),
                (path.as_str(), "bc=1.78\n"),
            ];
            let found = version_in("build.gradle", &block, &files);
            assert_eq!(found.as_deref(), version, "{directory}");
        }

        // A build may sit in one whole.
        let files = [
            ("src/main/settings.gradle", ""),
            ("src/main/gradle.properties", "bc=1.60\n"),
            ("src/main/app/gradle.properties", "bc=1.78\n"),
        ];
        assert_eq!(version_in("src/main/build.gradle", &block, &files), None);
    }

    #[test]
    fn a_very_long_version_is_not_taken_from_another_place() {
        for (len, version) in [(MAX_EXPANDED_LEN, "@V"), (MAX_EXPANDED_LEN + 1, "")] {
            let long = "1".repeat(len);
            let version = version.replace('V', &long);
            let lockfile = format!("org.bouncycastle:bcprov-jdk18on:{long}=x\n");
            let found = rendered(&[
                ("build.gradle", "api 'org.bouncycastle:bcprov-jdk18on'\n"),
                ("gradle.lockfile", &lockfile),
            ]);
            // The lockfile's own finding keeps it.
            assert_eq!(
                found,
                [
                    format!(
                        "build.gradle:1 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on{version} api"
                    ),
                    format!(
                        "gradle.lockfile:1 java/gradle/lockfile pkg:maven/org.bouncycastle/bcprov-jdk18on@{long} x"
                    ),
                ]
            );
            let catalog = format!(
                "[versions]\nv = \"{long}\"\n[libraries]\n\
                 a = {{ module = \"org.bouncycastle:bcprov-jdk18on\", version.ref = \"v\" }}\n"
            );
            assert_eq!(
                rendered(&[("gradle/libs.versions.toml", &catalog)]),
                [format!(
                    "gradle/libs.versions.toml:4 java/gradle/catalog pkg:maven/org.bouncycastle/bcprov-jdk18on{version} -"
                )]
            );
        }
    }

    #[test]
    fn a_very_long_pin_counts_as_a_second_version() {
        let bcprov = "org.bouncycastle:bcprov-jdk18on";
        let long = "1".repeat(MAX_EXPANDED_LEN + 1);
        for (first, second) in [("1.78", long.as_str()), (&long, "1.78")] {
            let lockfile = format!("{bcprov}:{first}=x\n{bcprov}:{second}=y\n");
            let found = rendered(&[
                ("build.gradle", "api 'org.bouncycastle:bcprov-jdk18on'\n"),
                ("gradle.lockfile", &lockfile),
            ]);
            assert_eq!(
                found.first().unwrap(),
                "build.gradle:1 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on api"
            );
        }
    }

    #[test]
    fn a_reference_that_grows_too_long_is_unknown() {
        let long = "1".repeat(200);
        let mut script = format!("def v = '{long}'\napi \"org.bouncycastle:bcprov-jdk18on:");
        for _ in 0..5 {
            script.push_str("$v");
        }
        script.push_str("\"\n");
        let found = rendered(&[("build.gradle", &script)]);
        assert_eq!(
            found,
            ["build.gradle:2 java/gradle/dependency pkg:maven/org.bouncycastle/bcprov-jdk18on api"]
        );
    }

    #[test]
    fn many_references_to_one_long_replaced_version_are_read_quickly() {
        let mut catalog = String::from("[versions]\nb = '1.70'\n[libraries]\n");
        for index in 0..20_000 {
            writeln!(
                catalog,
                "a{index} = {{ module = 'org.bouncycastle:bcprov-jdk18on', version.ref = 'b' }}"
            )
            .unwrap();
        }
        let script = format!("version('b', '{}')", "1".repeat(4_000_000));
        let started = std::time::Instant::now();
        let findings = analyzer().findings(&read(&[
            ("settings.gradle", &script),
            ("gradle/libs.versions.toml", &catalog),
        ]));
        assert_eq!(findings.len(), 20_000);
        let libraries = findings.iter().filter_map(|it| it.library.as_ref());
        assert_eq!(libraries.filter(|it| it.version.is_some()).count(), 0);
        assert!(
            started.elapsed().as_secs() < 10,
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_crafted_script_is_read_quickly() {
        let analyzer = analyzer();
        let limit = usize::try_from(MAX_BUILD_FILE_BYTES).unwrap();
        let mut script = String::from("dependencies {\n");
        let mut index = 0_usize;
        while script.len() < limit - 200 {
            writeln!(script, "api \"org.bouncycastle:bcprov-jdk18on:$v{index}\"").unwrap();
            index += 1;
        }
        script.push_str("}\n");
        let started = std::time::Instant::now();
        let file = analyzer
            .read(Path::new("build.gradle"), script.as_bytes())
            .unwrap();
        let findings = analyzer.findings(&[file]);
        assert_eq!(findings.len(), index);
        assert!(
            started.elapsed().as_secs() < 10,
            "took {:?}",
            started.elapsed()
        );
    }
}
