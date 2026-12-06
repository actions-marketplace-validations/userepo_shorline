//! Maven build files: the crypto libraries a `pom.xml` declares, with the
//! versions its parent POMs in the scanned tree set.
//!
//! Reading happens in two steps. [`Pom::parse`] reads one file on its own,
//! so files can be read in parallel. [`MavenAnalyzer::findings`] then
//! looks across all of them: a version may come from a property or a
//! `dependencyManagement` entry of a parent POM.

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use roxmltree::{Document, Node, ParsingOptions};
use shorline_core::{Confidence, Finding, FindingKind, Library, LineNumber, Location, RuleId};

use crate::libraries::LibraryTable;
use crate::rules::RuleError;

/// The largest build file Shorline reads, in bytes. A larger file is
/// skipped: real POMs are well under 1 MB.
pub const MAX_BUILD_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The most XML nodes one POM may hold, a bound on the memory one file can
/// take.
const MAX_NODES: u32 = 1_000_000;

/// The most POMs a parent chain follows, counting the POM itself. Real
/// builds nest a handful deep; the bound keeps a crafted tree from making
/// every lookup walk thousands of files.
const MAX_CHAIN: usize = 64;

/// How deep `${…}` references may nest: a property may refer to one that
/// refers to another, this many levels down.
const MAX_EXPANSION_DEPTH: usize = 16;

/// The longest a value may grow while its properties are substituted.
/// Properties that refer to each other several times over could otherwise
/// grow it without end.
const MAX_EXPANDED_LEN: usize = 4096;

/// The rule every Maven dependency finding carries.
const RULE_ID: &str = "java/maven/dependency";

/// The scope Maven gives a dependency that names none.
const DEFAULT_SCOPE: &str = "compile";

/// The type Maven gives a dependency that names none.
const DEFAULT_TYPE: &str = "jar";

/// Why a `pom.xml` could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PomError {
    /// The file is larger than [`MAX_BUILD_FILE_BYTES`].
    #[error("larger than the {limit}-byte limit for a build file")]
    TooLarge {
        /// The limit, in bytes.
        limit: u64,
    },
    /// The file is not UTF-8 text.
    #[error("not UTF-8 text")]
    NotUtf8,
    /// The file is not well-formed XML, holds a DTD, or holds more nodes
    /// than Shorline reads.
    #[error("not readable as XML: {reason}")]
    Xml {
        /// What the XML parser said, with the position.
        reason: String,
    },
    /// The file is XML, but its root element is not `project`.
    #[error("not a Maven POM: the root element is `{root}`")]
    NotAPom {
        /// The root element's name.
        root: String,
    },
}

/// Whether `path` names a Maven build file, `pom.xml`.
#[must_use]
pub fn is_pom(path: &Path) -> bool {
    path.file_name() == Some(OsStr::new("pom.xml"))
}

/// One `pom.xml`, read but not yet resolved against its parents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pom {
    /// The file, relative to the scan root.
    path: PathBuf,
    /// `project/groupId`, `artifactId` and `version` as written.
    group: Option<String>,
    artifact: Option<String>,
    version: Option<String>,
    parent: Option<ParentRef>,
    /// `project/properties`; as in Maven, the last of two with one name wins.
    properties: BTreeMap<String, String>,
    /// `dependencyManagement` entries: the project's, then each profile's.
    managed: Vec<Coordinates>,
    /// Declared dependencies: the project's, then each profile's.
    declared: Vec<Declared>,
}

/// The `parent` element, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParentRef {
    group: Option<String>,
    artifact: Option<String>,
    version: Option<String>,
    /// `relativePath`: `None` when absent, which means `../pom.xml`;
    /// an empty path means the parent is not in the tree.
    relative_path: Option<String>,
}

/// A dependency's coordinates and scope, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Coordinates {
    group: Option<String>,
    artifact: Option<String>,
    version: Option<String>,
    /// `type`, which names the packaging, such as `jar` or `pom`.
    kind: Option<String>,
    classifier: Option<String>,
    scope: Option<String>,
}

/// A declared dependency and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Declared {
    coordinates: Coordinates,
    line: Option<LineNumber>,
}

impl Pom {
    /// Reads one `pom.xml`; `path` is where it sits, relative to the scan root.
    ///
    /// Only what dependency findings need is kept: the project's own
    /// coordinates, its parent, its properties, and its declared and
    /// managed dependencies, including those under profiles. Plugin
    /// dependencies are not read: they are the build tool's, not the
    /// application's.
    ///
    /// # Errors
    ///
    /// Returns [`PomError`] when the file is too large, not UTF-8, not
    /// well-formed XML, holds a DTD, or is not a Maven POM.
    pub fn parse(path: &Path, source: &[u8]) -> Result<Self, PomError> {
        if u64::try_from(source.len()).map_or(true, |len| len > MAX_BUILD_FILE_BYTES) {
            return Err(PomError::TooLarge {
                limit: MAX_BUILD_FILE_BYTES,
            });
        }
        let xml = std::str::from_utf8(source).map_err(|_| PomError::NotUtf8)?;
        let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
        let options = ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            ..ParsingOptions::default()
        };
        let document =
            Document::parse_with_options(xml, options).map_err(|error| PomError::Xml {
                reason: error.to_string(),
            })?;
        let project = document.root_element();
        if project.tag_name().name() != "project" {
            return Err(PomError::NotAPom {
                root: project.tag_name().name().to_owned(),
            });
        }

        let lines = LineStarts::new(xml);
        let mut managed = Vec::new();
        let mut declared = Vec::new();
        read_dependencies(&lines, project, &mut managed, &mut declared);
        let profiles = child(project, "profiles");
        for profile in profiles
            .iter()
            .flat_map(|profiles| children(*profiles, "profile"))
        {
            read_dependencies(&lines, profile, &mut managed, &mut declared);
        }

        let mut properties = BTreeMap::new();
        if let Some(block) = child(project, "properties") {
            for property in block.children().filter(Node::is_element) {
                properties.insert(property.tag_name().name().to_owned(), text(property));
            }
        }

        Ok(Self {
            path: path.to_path_buf(),
            group: child_text(project, "groupId"),
            artifact: child_text(project, "artifactId"),
            version: child_text(project, "version"),
            parent: child(project, "parent").map(|parent| ParentRef {
                group: child_text(parent, "groupId"),
                artifact: child_text(parent, "artifactId"),
                version: child_text(parent, "version"),
                relative_path: child(parent, "relativePath").map(text),
            }),
            properties,
            managed,
            declared,
        })
    }

    /// The file, relative to the scan root.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Reads the `dependencies` and `dependencyManagement` blocks of `owner`,
/// a project or a profile.
fn read_dependencies(
    lines: &LineStarts,
    owner: Node<'_, '_>,
    managed: &mut Vec<Coordinates>,
    declared: &mut Vec<Declared>,
) {
    if let Some(block) = child(owner, "dependencyManagement").and_then(|m| child(m, "dependencies"))
    {
        managed.extend(children(block, "dependency").map(coordinates));
    }
    if let Some(block) = child(owner, "dependencies") {
        for dependency in children(block, "dependency") {
            declared.push(Declared {
                coordinates: coordinates(dependency),
                line: lines.line_of(dependency.range().start),
            });
        }
    }
}

/// Where each line of a text starts, to find the line of an offset
/// without counting from the top each time.
struct LineStarts(Vec<usize>);

impl LineStarts {
    fn new(text: &str) -> Self {
        let after_newlines = text.match_indices('\n').map(|(at, _)| at.saturating_add(1));
        Self(std::iter::once(0).chain(after_newlines).collect())
    }

    /// The line, counted from 1, that the byte at `offset` is on.
    fn line_of(&self, offset: usize) -> Option<LineNumber> {
        let line = self.0.partition_point(|&start| start <= offset);
        LineNumber::new(u32::try_from(line).ok()?)
    }
}

fn coordinates(dependency: Node<'_, '_>) -> Coordinates {
    Coordinates {
        group: child_text(dependency, "groupId"),
        artifact: child_text(dependency, "artifactId"),
        version: child_text(dependency, "version"),
        kind: child_text(dependency, "type"),
        classifier: child_text(dependency, "classifier"),
        scope: child_text(dependency, "scope"),
    }
}

/// The first child element of `node` called `name`, whatever its namespace.
fn child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    children(node, name).next()
}

/// The child elements of `node` called `name`, whatever their namespace.
fn children<'a, 'input>(
    node: Node<'a, 'input>,
    name: &str,
) -> impl Iterator<Item = Node<'a, 'input>> {
    node.children()
        .filter(move |child| child.is_element() && child.tag_name().name() == name)
}

/// The text of `node`'s first child element called `name`; `None` when it
/// is absent or blank.
fn child_text(node: Node<'_, '_>, name: &str) -> Option<String> {
    child(node, name).map(text).filter(|text| !text.is_empty())
}

/// The text directly inside `node`, comments left out, trimmed.
fn text(node: Node<'_, '_>) -> String {
    let mut text = String::new();
    for part in node.children().filter(Node::is_text) {
        text.push_str(part.text().unwrap_or_default());
    }
    text.trim().to_owned()
}

/// Finds the crypto libraries that Maven build files declare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavenAnalyzer {
    libraries: LibraryTable,
}

impl MavenAnalyzer {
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

    /// The dependency findings of `poms`, every `pom.xml` of one scan.
    ///
    /// Each declared dependency on a library in the table is a finding, at
    /// low confidence, in the order of `poms` and then of the file. A
    /// dependency on one of the build's own modules, a project some POM in
    /// `poms` defines, is not reported.
    ///
    /// A version, group or artifact written as `${property}` is read from
    /// the POM's properties, then from each parent's, nearest first. A
    /// missing version or scope comes from the nearest
    /// `dependencyManagement` entry with the same group, artifact, type and
    /// classifier, as in Maven; a scope set nowhere is `compile`. Parents are
    /// followed only within `poms`, by `relativePath` as Maven does, and
    /// only when the POM found there has the group, artifact and version
    /// the `parent` element names.
    ///
    /// # Limits
    ///
    /// - A version set by an imported BOM, by a parent outside the tree,
    ///   or by a property neither defines is unknown; the finding's symbol
    ///   keeps the coordinates as written. So is a scope that such a
    ///   property sets: the library then carries none.
    /// - Properties set in profiles are not used: which profile is active
    ///   is not known.
    /// - Dependencies that other dependencies bring in are not seen.
    /// - Every POM in `poms` counts as one of the build's own modules,
    ///   including test resources and examples. One whose own coordinates
    ///   are a library's hides every declaration of that library.
    #[must_use]
    pub fn findings(&self, poms: &[Pom]) -> Vec<Finding> {
        let index: HashMap<PathBuf, usize> = poms
            .iter()
            .enumerate()
            .filter_map(|(at, pom)| normalize(&pom.path).map(|path| (path, at)))
            .collect();
        let parents: Vec<Option<usize>> = poms
            .iter()
            .enumerate()
            .map(|(at, pom)| parent_of(at, pom, poms, &index))
            .collect();
        let contexts: Vec<Context<'_>> = (0..poms.len())
            .map(|at| Context::new(poms, &parents, at))
            .collect();

        let own: HashSet<(String, String)> = contexts
            .iter()
            .filter_map(|context| {
                let pom = context.pom();
                let group = pom
                    .group
                    .as_ref()
                    .or_else(|| pom.parent.as_ref().and_then(|parent| parent.group.as_ref()))?;
                Some((
                    context.expand(group)?,
                    context.expand(pom.artifact.as_ref()?)?,
                ))
            })
            .collect();

        let mut findings = Vec::new();
        for context in &contexts {
            for declared in &context.pom().declared {
                if let Some(finding) = self.finding(context, declared, &own) {
                    findings.push(finding);
                }
            }
        }
        findings
    }

    fn finding(
        &self,
        context: &Context<'_>,
        declared: &Declared,
        own: &HashSet<(String, String)>,
    ) -> Option<Finding> {
        let written = &declared.coordinates;
        let group = context.expand(written.group.as_ref()?)?;
        let artifact = context.expand(written.artifact.as_ref()?)?;
        let entry = self.libraries.find(&group, &artifact)?;
        if own.contains(&(group.clone(), artifact.clone())) {
            return None;
        }

        let managed = context
            .management_key(written)
            .and_then(|key| context.managed(&key));
        let version = context.written_or_managed(
            written.version.as_ref(),
            managed.and_then(|managed| managed.version.as_ref()),
        );
        let scope = context.written_or_managed(
            written.scope.as_ref(),
            managed.and_then(|managed| managed.scope.as_ref()),
        );

        let mut library = Library::maven(group, artifact).with_description(entry.description());
        if let Given::Value(version) = version {
            library = library.with_version(version);
        }
        match scope {
            Given::Value(scope) => library = library.with_scope(scope),
            Given::Absent => library = library.with_scope(DEFAULT_SCOPE),
            Given::Unknown => {}
        }
        let mut location = Location::new(&context.pom().path);
        if let Some(line) = declared.line {
            location = location.with_line(line);
        }
        let mut symbol = format!(
            "{}:{}",
            written.group.as_deref().unwrap_or_default(),
            written.artifact.as_deref().unwrap_or_default()
        );
        if let Some(version) = &written.version {
            symbol.push(':');
            symbol.push_str(version);
        }
        Some(
            Finding::new(
                RuleId::new(RULE_ID),
                FindingKind::Dependency,
                location,
                Confidence::Low,
            )
            .with_symbol(symbol)
            .with_library(library),
        )
    }
}

/// Where `pom`'s parent sits in `poms`, if it is there.
fn parent_of(at: usize, pom: &Pom, poms: &[Pom], index: &HashMap<PathBuf, usize>) -> Option<usize> {
    let parent = pom.parent.as_ref()?;
    let relative = parent.relative_path.as_deref().unwrap_or("../pom.xml");
    if relative.is_empty() {
        return None;
    }
    let directory = pom.path.parent().unwrap_or_else(|| Path::new(""));
    let target = normalize(&directory.join(relative))?;
    let found = index
        .get(&target)
        .or_else(|| index.get(&target.join("pom.xml")))
        .copied()?;
    let candidate = poms.get(found)?;
    // Maven uses the file there only when it is the parent named: the same
    // group, artifact and version, each as written. Otherwise it looks in
    // a repository, which a scan never does. A POM with no group or
    // version of its own has its parent's.
    let above = candidate.parent.as_ref();
    let group = candidate
        .group
        .as_ref()
        .or_else(|| above.and_then(|above| above.group.as_ref()));
    let version = candidate
        .version
        .as_ref()
        .or_else(|| above.and_then(|above| above.version.as_ref()));
    let named = parent.group.is_some()
        && group == parent.group.as_ref()
        && parent.artifact.is_some()
        && candidate.artifact == parent.artifact
        && accepts_version(parent.version.as_deref(), version.map(String::as_str));
    (found != at && named).then_some(found)
}

/// Whether a parent element asking for the version `wanted` accepts a POM
/// at the version `found`.
///
/// Where either names no version there is nothing to compare. A range,
/// such as `[2.0,3.0)`, is not worked out: it accepts any version.
fn accepts_version(wanted: Option<&str>, found: Option<&str>) -> bool {
    match (wanted, found) {
        (Some(wanted), Some(found)) => {
            wanted == found || wanted.starts_with(['[', '(']) || wanted.contains(',')
        }
        _ => true,
    }
}

/// `path` with `.` and `..` worked out, still relative; `None` when it is
/// absolute or climbs above the scan root.
fn normalize(path: &Path) -> Option<PathBuf> {
    let mut parts: Vec<&OsStr> = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => parts.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(parts.iter().collect())
}

/// One POM and its parents in the tree, nearest first: where its
/// properties and managed versions come from.
///
/// Each property is worked out at most once, and the managed entries are
/// gathered at most once, so the work stays in step with the size of the
/// files however often a crafted POM repeats a costly reference.
struct Context<'a> {
    poms: &'a [Pom],
    /// Indexes into `poms`: the POM itself, then each parent.
    chain: Vec<usize>,
    /// The properties worked out so far, by name.
    resolved: RefCell<HashMap<String, Resolved>>,
    /// The nearest managed entry for each management key.
    managed: OnceCell<HashMap<ManagementKey, &'a Coordinates>>,
}

/// What Maven matches a managed entry by: group, artifact, type and
/// classifier.
type ManagementKey = (String, String, String, String);

/// A version or scope, from the dependency or its managed entry.
enum Given {
    /// The value, with its properties substituted.
    Value(String),
    /// A value is set, but a property in it cannot be worked out.
    Unknown,
    /// Neither the dependency nor a managed entry sets one.
    Absent,
}

/// A property, as far as it has been worked out.
enum Resolved {
    /// Being worked out: meeting it again means it refers to itself.
    Pending,
    /// Its value, and how deep the references under it nest.
    Value(String, usize),
    /// It cannot be worked out, from wherever it is referred to.
    Failed,
}

/// What substituting the properties in one text gave.
enum Expansion {
    /// The text, and how deep its references nest.
    Value(String, usize),
    /// A property is not known, refers to itself, or makes the text too
    /// long, or a reference is not closed.
    Failed,
    /// The references nest past [`MAX_EXPANSION_DEPTH`] from where this
    /// text was met. Not remembered: from nearer the top the same property
    /// may resolve.
    TooDeep,
}

impl<'a> Context<'a> {
    fn new(poms: &'a [Pom], parents: &[Option<usize>], at: usize) -> Self {
        let mut chain = vec![at];
        let mut current = at;
        while let Some(Some(parent)) = parents.get(current) {
            if chain.len() >= MAX_CHAIN || chain.contains(parent) {
                break;
            }
            chain.push(*parent);
            current = *parent;
        }
        Self {
            poms,
            chain,
            resolved: RefCell::new(HashMap::new()),
            managed: OnceCell::new(),
        }
    }

    fn pom(&self) -> &'a Pom {
        self.chain
            .first()
            .and_then(|at| self.poms.get(*at))
            .expect("a context holds its own POM")
    }

    fn chain(&self) -> impl Iterator<Item = &'a Pom> + '_ {
        self.chain.iter().filter_map(|at| self.poms.get(*at))
    }

    /// The nearest `dependencyManagement` entry with the same management key.
    fn managed(&self, key: &ManagementKey) -> Option<&'a Coordinates> {
        self.managed
            .get_or_init(|| {
                let mut nearest = HashMap::new();
                for managed in self.chain().flat_map(|pom| &pom.managed) {
                    if managed.scope.as_deref() == Some("import") {
                        continue;
                    }
                    if let Some(key) = self.management_key(managed) {
                        nearest.entry(key).or_insert(managed);
                    }
                }
                nearest
            })
            .get(key)
            .copied()
    }

    /// What Maven matches a managed entry by, with properties substituted:
    /// group, artifact, type (`jar` when not given) and classifier (empty
    /// when not given). `None` when a part cannot be worked out.
    fn management_key(&self, coordinates: &Coordinates) -> Option<ManagementKey> {
        let or_default = |text: Option<&String>, default: &str| match text {
            Some(text) => self.expand(text).map(|value| {
                if value.is_empty() {
                    default.to_owned()
                } else {
                    value
                }
            }),
            None => Some(default.to_owned()),
        };
        Some((
            self.expand(coordinates.group.as_ref()?)?,
            self.expand(coordinates.artifact.as_ref()?)?,
            or_default(coordinates.kind.as_ref(), DEFAULT_TYPE)?,
            or_default(coordinates.classifier.as_ref(), "")?,
        ))
    }

    /// The value a dependency writes, else the managed one, with its
    /// properties substituted.
    ///
    /// As in Maven, a value that is empty once substituted counts as not
    /// written.
    fn written_or_managed(&self, here: Option<&String>, managed: Option<&String>) -> Given {
        for text in [here, managed].into_iter().flatten() {
            match self.expand(text) {
                Some(value) if value.is_empty() => {}
                Some(value) => return Given::Value(value),
                None => return Given::Unknown,
            }
        }
        Given::Absent
    }

    /// `text` with every `${property}` substituted; `None` when a property
    /// is not known or refers to itself, a reference is not closed, or the
    /// substitution runs past its bounds.
    fn expand(&self, text: &str) -> Option<String> {
        match self.expand_at(text, 0) {
            Expansion::Value(text, _) => Some(text),
            Expansion::Failed | Expansion::TooDeep => None,
        }
    }

    /// Substitutes the properties in `text`, met `depth` references below
    /// the text being expanded.
    fn expand_at(&self, text: &str, depth: usize) -> Expansion {
        let mut expanded = String::new();
        let mut height = 0;
        let mut rest = text;
        while let Some(start) = rest.find("${") {
            let (before, reference) = rest.split_at(start);
            expanded.push_str(before);
            let reference = reference.get(2..).unwrap_or_default();
            let Some(end) = reference.find('}') else {
                return Expansion::Failed;
            };
            let (name, after) = reference.split_at(end);
            match self.resolve(name, depth.saturating_add(1)) {
                Expansion::Value(value, below) => {
                    expanded.push_str(&value);
                    height = height.max(below.saturating_add(1));
                }
                other => return other,
            }
            if expanded.len() > MAX_EXPANDED_LEN {
                return Expansion::Failed;
            }
            rest = after.get(1..).unwrap_or_default();
        }
        expanded.push_str(rest);
        if expanded.len() > MAX_EXPANDED_LEN {
            return Expansion::Failed;
        }
        Expansion::Value(expanded, height)
    }

    /// The value of the property `name`, met `depth` references below the
    /// text being expanded, worked out once and remembered.
    fn resolve(&self, name: &str, depth: usize) -> Expansion {
        if depth > MAX_EXPANSION_DEPTH {
            return Expansion::TooDeep;
        }
        match self.resolved.borrow().get(name) {
            Some(Resolved::Pending | Resolved::Failed) => return Expansion::Failed,
            Some(Resolved::Value(value, height)) => {
                return if depth.saturating_add(*height) > MAX_EXPANSION_DEPTH {
                    Expansion::TooDeep
                } else {
                    Expansion::Value(value.clone(), *height)
                };
            }
            None => {}
        }
        let Some(written) = self.property(name) else {
            self.remember(name, Resolved::Failed);
            return Expansion::Failed;
        };
        self.remember(name, Resolved::Pending);
        let expansion = self.expand_at(&written, depth);
        match &expansion {
            Expansion::Value(value, height) => {
                self.remember(name, Resolved::Value(value.clone(), *height));
            }
            Expansion::Failed => self.remember(name, Resolved::Failed),
            Expansion::TooDeep => {
                self.resolved.borrow_mut().remove(name);
            }
        }
        expansion
    }

    fn remember(&self, name: &str, resolved: Resolved) {
        self.resolved.borrow_mut().insert(name.to_owned(), resolved);
    }

    /// The value of one property, as written.
    fn property(&self, name: &str) -> Option<String> {
        let pom = self.pom();
        let parent = pom.parent.as_ref();
        let model = match name {
            "project.version" | "pom.version" => pom
                .version
                .as_ref()
                .or_else(|| parent.and_then(|p| p.version.as_ref())),
            "project.groupId" | "pom.groupId" => pom
                .group
                .as_ref()
                .or_else(|| parent.and_then(|p| p.group.as_ref())),
            "project.artifactId" | "pom.artifactId" => pom.artifact.as_ref(),
            "project.parent.version" => parent.and_then(|p| p.version.as_ref()),
            "project.parent.groupId" => parent.and_then(|p| p.group.as_ref()),
            "project.parent.artifactId" => parent.and_then(|p| p.artifact.as_ref()),
            _ => None,
        };
        // Like Maven, a `project.` name that is no model field, such as
        // `project.build.sourceEncoding`, is looked up as a property.
        model
            .or_else(|| self.chain().find_map(|pom| pom.properties.get(name)))
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    fn pom(path: &str, text: &str) -> Pom {
        Pom::parse(Path::new(path), text.as_bytes()).unwrap()
    }

    fn findings(poms: &[Pom]) -> Vec<Finding> {
        MavenAnalyzer::new().unwrap().findings(poms)
    }

    /// One project that declares BouncyCastle with `version`, and sets `properties`.
    fn project(properties: &str, version: &str) -> Pom {
        pom(
            "pom.xml",
            &format!(
                "<project><groupId>org.harborline</groupId><artifactId>app</artifactId>\
                 <version>3.1</version><properties>{properties}</properties>\
                 <dependencies><dependency><groupId>org.bouncycastle</groupId>\
                 <artifactId>bcprov-jdk18on</artifactId><version>{version}</version>\
                 </dependency></dependencies></project>"
            ),
        )
    }

    fn version_of(pom: Pom) -> Option<String> {
        let found = findings(&[pom]);
        assert_eq!(found.len(), 1, "{found:?}");
        found
            .into_iter()
            .next()
            .and_then(|finding| finding.library)
            .and_then(|library| library.version)
    }

    #[test]
    fn a_pom_file_is_named_pom_xml() {
        assert!(is_pom(Path::new("a/b/pom.xml")));
        assert!(!is_pom(Path::new("a/b/pom.xml.bak")));
        assert!(!is_pom(Path::new("a/b/my-pom.xml")));
    }

    #[test]
    fn a_file_that_is_not_a_pom_is_refused() {
        let parse = |text: &str| Pom::parse(Path::new("pom.xml"), text.as_bytes());

        assert!(matches!(parse("<project>"), Err(PomError::Xml { .. })));
        assert!(matches!(
            parse("<settings/>"),
            Err(PomError::NotAPom { root }) if root == "settings"
        ));
        assert!(matches!(
            Pom::parse(Path::new("pom.xml"), b"<project>\xff</project>"),
            Err(PomError::NotUtf8)
        ));
        let dtd = "<!DOCTYPE project [<!ENTITY a \"x\">]><project>&a;</project>";
        assert!(matches!(parse(dtd), Err(PomError::Xml { .. })));
        assert!(parse("\u{feff}<project/>").is_ok());
    }

    #[test]
    fn a_file_over_the_size_limit_is_refused_unread() {
        let limit = usize::try_from(MAX_BUILD_FILE_BYTES).unwrap();
        let mut text = b"<project>".to_vec();
        text.resize(limit.saturating_add(1), b' ');

        let error = Pom::parse(Path::new("pom.xml"), &text).unwrap_err();

        assert!(matches!(error, PomError::TooLarge { .. }), "{error}");
    }

    #[test]
    fn a_file_with_too_many_nodes_is_refused() {
        let count = usize::try_from(MAX_NODES).unwrap();
        let text = format!("<project>{}</project>", "<a/>".repeat(count));

        let error = Pom::parse(Path::new("pom.xml"), text.as_bytes()).unwrap_err();

        assert!(matches!(error, PomError::Xml { .. }), "{error}");
    }

    #[test]
    fn deep_nesting_parses_without_exhausting_the_stack() {
        let depth = 500_000;
        let text = format!(
            "<project>{}{}</project>",
            "<a>".repeat(depth),
            "</a>".repeat(depth)
        );

        let parsed = Pom::parse(Path::new("pom.xml"), text.as_bytes());

        assert!(parsed.is_ok() || matches!(parsed, Err(PomError::Xml { .. })));
    }

    #[test]
    fn properties_resolve_through_other_properties() {
        let chained = project("<a>${b}</a><b>1.86</b>", "${a}");
        assert_eq!(version_of(chained), Some("1.86".to_owned()));

        let model = project("", "${project.version}");
        assert_eq!(version_of(model), Some("3.1".to_owned()));

        let mixed = project("<major>1</major>", "${major}.86-${project.artifactId}");
        assert_eq!(version_of(mixed), Some("1.86-app".to_owned()));
    }

    #[test]
    fn a_property_that_cannot_resolve_leaves_the_version_unknown() {
        assert_eq!(version_of(project("", "${missing}")), None);
        assert_eq!(version_of(project("", "${unclosed")), None);
        assert_eq!(version_of(project("<a>${b}</a><b>${a}</b>", "${a}")), None);
        assert_eq!(version_of(project("", "${env.HOME}")), None);
    }

    #[test]
    fn references_nest_only_so_deep_wherever_they_start() {
        // `d{n}` refers to `d{n+1}`, down to `d40`, which is plain text.
        let mut properties = String::from("<d40>1.86</d40>");
        for n in 0..40 {
            let next = n + 1;
            let _ = write!(properties, "<d{n}>${{d{next}}}</d{n}>");
        }
        let at = |n: usize| format!("${{d{n}}}");
        // `${d25}` nests 16 deep: `d25` to `d40`.
        let deepest_allowed = 41 - MAX_EXPANSION_DEPTH;
        let poms = [project(&properties, "1.86")];

        // One context, so each lookup meets what earlier ones remembered.
        let context = Context::new(&poms, &[None], 0);
        assert_eq!(context.expand(&at(deepest_allowed - 1)), None);
        assert_eq!(
            context.expand(&at(deepest_allowed)),
            Some("1.86".to_owned())
        );
        assert_eq!(context.expand(&at(deepest_allowed - 1)), None);
        assert_eq!(context.expand(&at(30)), Some("1.86".to_owned()));
    }

    #[test]
    fn a_project_name_that_is_no_model_field_is_a_property() {
        let set = project(
            "<project.bc.version>1.86</project.bc.version>",
            "${project.bc.version}",
        );
        assert_eq!(version_of(set), Some("1.86".to_owned()));
    }

    #[test]
    fn properties_that_multiply_stop_at_the_length_bound() {
        let mut properties = String::from("<p0>1.86</p0>");
        for level in 1..40 {
            let below = level - 1;
            let _ = write!(
                properties,
                "<p{level}>${{p{below}}}${{p{below}}}</p{level}>"
            );
        }

        assert_eq!(version_of(project(&properties, "${p39}")), None);
        assert_eq!(
            version_of(project(&properties, "${p2}")),
            Some("1.861.861.861.86".to_owned())
        );
    }

    #[test]
    fn a_parent_chain_that_loops_ends() {
        let a = pom(
            "a/pom.xml",
            "<project><parent><groupId>g</groupId><artifactId>b</artifactId>\
             <relativePath>../b/pom.xml</relativePath></parent><artifactId>a</artifactId>\
             <dependencies><dependency><groupId>org.bouncycastle</groupId>\
             <artifactId>bcprov-jdk18on</artifactId><version>${v}</version></dependency>\
             </dependencies></project>",
        );
        let b = pom(
            "b/pom.xml",
            "<project><parent><groupId>g</groupId><artifactId>a</artifactId>\
             <relativePath>../a/pom.xml</relativePath></parent><artifactId>b</artifactId>\
             <properties><v>1.86</v></properties></project>",
        );

        let found = findings(&[a, b]);

        assert_eq!(found.len(), 1);
        let version = found
            .first()
            .and_then(|f| f.library.as_ref())
            .and_then(|l| l.version.clone());
        assert_eq!(version, Some("1.86".to_owned()));
    }

    #[test]
    fn a_parent_is_followed_only_when_it_is_the_one_named() {
        // The POM at `../pom.xml`, and a module that names `parent` as its own.
        let version_with = |at_parent_path: &str, parent: &str| {
            let above = pom("pom.xml", at_parent_path);
            let module = pom(
                "app/pom.xml",
                &format!(
                    "<project><parent>{parent}</parent><artifactId>app</artifactId>\
                     <dependencies><dependency><groupId>org.bouncycastle</groupId>\
                     <artifactId>bcprov-jdk18on</artifactId><version>${{v}}</version>\
                     </dependency></dependencies></project>"
                ),
            );
            let found = findings(&[module, above]);
            assert_eq!(found.len(), 1, "{found:?}");
            found
                .into_iter()
                .next()
                .and_then(|f| f.library)
                .unwrap()
                .version
        };
        let resolved = Some("1.86".to_owned());
        let root = "<project><groupId>g</groupId><artifactId>root</artifactId>\
                    <version>2.0</version><properties><v>1.86</v></properties></project>";
        let named =
            |version: &str| format!("<groupId>g</groupId><artifactId>root</artifactId>{version}");

        assert_eq!(
            version_with(root, &named("<version>2.0</version>")),
            resolved
        );
        assert_eq!(version_with(root, &named("<version>1.0</version>")), None);
        assert_eq!(
            version_with(root, &named("<version>[1.0,3.0)</version>")),
            resolved
        );
        assert_eq!(version_with(root, &named("")), resolved);
        assert_eq!(
            version_with(root, "<artifactId>root</artifactId><version>2.0</version>"),
            None
        );
        assert_eq!(
            version_with(
                root,
                "<groupId>other</groupId><artifactId>root</artifactId>"
            ),
            None
        );

        // A POM with no group or version of its own has its parent's.
        let inherits = "<project><parent><groupId>g</groupId><artifactId>top</artifactId>\
                        <version>2.0</version><relativePath/></parent>\
                        <artifactId>root</artifactId><properties><v>1.86</v></properties>\
                        </project>";
        assert_eq!(
            version_with(inherits, &named("<version>2.0</version>")),
            resolved
        );
        assert_eq!(
            version_with(inherits, &named("<version>1.0</version>")),
            None
        );
    }

    #[test]
    fn a_parent_chain_is_followed_only_so_far() {
        // Each `m{n}` has `m{n-1}` as its parent.
        let module = |n: usize| {
            let parent = n.checked_sub(1).map_or_else(String::new, |up| {
                format!(
                    "<parent><groupId>g</groupId><artifactId>m{up}</artifactId>\
                     <relativePath>../m{up}/pom.xml</relativePath></parent>"
                )
            });
            pom(
                &format!("m{n}/pom.xml"),
                &format!(
                    "<project>{parent}<groupId>g</groupId><artifactId>m{n}</artifactId>\
                     <properties><v>1.86</v></properties>\
                     <dependencies><dependency><groupId>org.bouncycastle</groupId>\
                     <artifactId>bcprov-jdk18on</artifactId><version>${{v}}</version>\
                     </dependency></dependencies></project>"
                ),
            )
        };
        let mut chain: Vec<Pom> = (0..100).map(module).collect();
        // Only the top of the chain sets `v`.
        for pom in chain.iter_mut().skip(1) {
            pom.properties.remove("v");
        }

        let found = findings(&chain);

        let version = |at: usize| {
            found
                .get(at)
                .and_then(|finding| finding.library.as_ref())
                .and_then(|library| library.version.clone())
        };
        assert_eq!(found.len(), 100);
        assert_eq!(version(MAX_CHAIN - 1), Some("1.86".to_owned()));
        assert_eq!(version(MAX_CHAIN), None);
    }

    #[test]
    fn a_value_left_empty_by_its_property_counts_as_not_written() {
        // Version and scope from properties that are empty, over a managed entry.
        let dependency = |managed: &str| {
            pom(
                "pom.xml",
                &format!(
                    "<project><groupId>org.harborline</groupId><artifactId>app</artifactId>\
                     <properties><none></none><blank>  </blank></properties>\
                     <dependencyManagement><dependencies><dependency>\
                     <groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId>\
                     {managed}</dependency></dependencies></dependencyManagement>\
                     <dependencies><dependency><groupId>org.bouncycastle</groupId>\
                     <artifactId>bcprov-jdk18on</artifactId><version>${{none}}</version>\
                     <scope>${{blank}}</scope></dependency></dependencies></project>"
                ),
            )
        };
        let library = |pom: Pom| {
            let found = findings(&[pom]);
            assert_eq!(found.len(), 1, "{found:?}");
            found.into_iter().next().and_then(|f| f.library).unwrap()
        };

        let unmanaged = library(dependency(""));
        assert_eq!(unmanaged.version, None);
        assert_eq!(unmanaged.scope.as_deref(), Some("compile"));
        assert_eq!(
            unmanaged.purl(),
            "pkg:maven/org.bouncycastle/bcprov-jdk18on"
        );

        let managed = library(dependency("<version>1.86</version><scope>test</scope>"));
        assert_eq!(managed.version.as_deref(), Some("1.86"));
        assert_eq!(managed.scope.as_deref(), Some("test"));

        let managed_empty = library(dependency(
            "<version>${none}</version><scope>${none}</scope>",
        ));
        assert_eq!(managed_empty.version, None);
        assert_eq!(managed_empty.scope.as_deref(), Some("compile"));
    }

    #[test]
    fn a_value_that_cannot_be_worked_out_does_not_fall_back_to_the_managed_one() {
        let unresolved = pom(
            "pom.xml",
            "<project><groupId>org.harborline</groupId><artifactId>app</artifactId>\
             <dependencyManagement><dependencies><dependency>\
             <groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId>\
             <version>1.86</version></dependency></dependencies></dependencyManagement>\
             <dependencies><dependency><groupId>org.bouncycastle</groupId>\
             <artifactId>bcprov-jdk18on</artifactId><version>${elsewhere}</version>\
             </dependency></dependencies></project>",
        );

        assert_eq!(version_of(unresolved), None);
    }

    #[test]
    fn a_scope_that_cannot_be_worked_out_is_left_unknown() {
        let scope_of = |scope: &str, managed_scope: &str| {
            let found = findings(&[pom(
                "pom.xml",
                &format!(
                    "<project><groupId>org.harborline</groupId><artifactId>app</artifactId>\
                     <dependencyManagement><dependencies><dependency>\
                     <groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId>\
                     {managed_scope}</dependency></dependencies></dependencyManagement>\
                     <dependencies><dependency><groupId>org.bouncycastle</groupId>\
                     <artifactId>bcprov-jdk18on</artifactId>{scope}</dependency>\
                     </dependencies></project>"
                ),
            )]);
            found
                .into_iter()
                .next()
                .and_then(|f| f.library)
                .unwrap()
                .scope
        };

        assert_eq!(
            scope_of("<scope>${elsewhere}</scope>", "<scope>test</scope>"),
            None
        );
        assert_eq!(scope_of("", "<scope>${elsewhere}</scope>"), None);
        assert_eq!(scope_of("", ""), Some("compile".to_owned()));
        assert_eq!(
            scope_of("<scope>runtime</scope>", ""),
            Some("runtime".to_owned())
        );
    }

    #[test]
    fn the_last_of_two_properties_with_one_name_wins() {
        let twice = project(
            "<bc.version>1.78</bc.version><bc.version>1.86</bc.version>",
            "${bc.version}",
        );

        assert_eq!(version_of(twice), Some("1.86".to_owned()));
    }

    #[test]
    fn a_managed_entry_matches_on_type_and_classifier_too() {
        let version_of_declared = |declared: &str| {
            let found = findings(&[pom(
                "pom.xml",
                &format!(
                    "<project><groupId>org.harborline</groupId><artifactId>app</artifactId>\
                     <properties><kind>jar</kind></properties>\
                     <dependencyManagement><dependencies>\
                     <dependency><groupId>org.bouncycastle</groupId>\
                     <artifactId>bcprov-jdk18on</artifactId><classifier>sources</classifier>\
                     <version>1.78</version></dependency>\
                     <dependency><groupId>org.bouncycastle</groupId>\
                     <artifactId>bcprov-jdk18on</artifactId><type>test-jar</type>\
                     <version>1.80</version></dependency>\
                     <dependency><groupId>org.bouncycastle</groupId>\
                     <artifactId>bcprov-jdk18on</artifactId><version>1.86</version></dependency>\
                     </dependencies></dependencyManagement>\
                     <dependencies><dependency><groupId>org.bouncycastle</groupId>\
                     <artifactId>bcprov-jdk18on</artifactId>{declared}</dependency>\
                     </dependencies></project>"
                ),
            )]);
            found
                .into_iter()
                .next()
                .and_then(|f| f.library)
                .unwrap()
                .version
        };

        assert_eq!(version_of_declared(""), Some("1.86".to_owned()));
        assert_eq!(
            version_of_declared("<type>${kind}</type>"),
            Some("1.86".to_owned())
        );
        assert_eq!(
            version_of_declared("<classifier>sources</classifier>"),
            Some("1.78".to_owned())
        );
        assert_eq!(
            version_of_declared("<type>test-jar</type>"),
            Some("1.80".to_owned())
        );
        assert_eq!(
            version_of_declared("<classifier>javadoc</classifier>"),
            None
        );
        assert_eq!(version_of_declared("<type>${missing}</type>"), None);
    }

    #[test]
    fn an_imported_bom_never_gives_a_version() {
        let imported = pom(
            "pom.xml",
            "<project><groupId>org.harborline</groupId><artifactId>app</artifactId>\
             <dependencyManagement><dependencies><dependency>\
             <groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId>\
             <version>1.86</version><type>pom</type><scope>import</scope>\
             </dependency></dependencies></dependencyManagement>\
             <dependencies><dependency><groupId>org.bouncycastle</groupId>\
             <artifactId>bcprov-jdk18on</artifactId></dependency></dependencies></project>",
        );

        let found = findings(&[imported]);

        let library = found.first().and_then(|f| f.library.clone()).unwrap();
        assert_eq!(library.version, None);
        assert_eq!(library.scope.as_deref(), Some("compile"));
    }

    #[test]
    fn a_dependency_is_found_on_the_line_it_starts() {
        let line_of =
            |text: &str, offset| LineStarts::new(text).line_of(offset).map(LineNumber::get);
        assert_eq!(line_of("ab\ncd", 0), Some(1));
        assert_eq!(line_of("ab\ncd", 2), Some(1));
        assert_eq!(line_of("ab\ncd", 3), Some(2));
        assert_eq!(line_of("ab\r\ncd\r\n", 4), Some(2));

        let crlf = "<project>\r\n<dependencies>\r\n<dependency><groupId>org.bouncycastle</groupId>\
                    <artifactId>bcprov-jdk18on</artifactId></dependency>\r\n</dependencies>\r\n\
                    </project>\r\n";
        let found = findings(&[pom("pom.xml", crlf)]);
        let line = found
            .first()
            .and_then(|f| f.location.line)
            .map(LineNumber::get);
        assert_eq!(line, Some(3));
    }

    #[test]
    fn a_relative_path_never_leaves_the_tree() {
        assert_eq!(
            normalize(Path::new("a/../b/pom.xml")),
            Some(PathBuf::from("b/pom.xml"))
        );
        assert_eq!(
            normalize(Path::new("./pom.xml")),
            Some(PathBuf::from("pom.xml"))
        );
        assert_eq!(normalize(Path::new("../pom.xml")), None);
        assert_eq!(normalize(Path::new("a/../../pom.xml")), None);
        assert_eq!(normalize(Path::new("/etc/pom.xml")), None);
    }
}
