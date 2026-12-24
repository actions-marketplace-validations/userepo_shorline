//! What one Java file declares that a name in another file can mean, and an
//! index of it over a tree of files.
//!
//! [`Declarations`] holds a file's types, with what they extend and the
//! methods others can inherit from them, and its fields, with the text of
//! each `static final String`. It holds no syntax tree, so those of a whole
//! tree can be kept. [`DeclarationIndex`] finds a type by its package and
//! name. [`Sought`] is what a scan looked for in other files: it tells which
//! files to scan again once more is known, and which of the files left out of
//! a scan are worth reading.

use std::collections::{BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::scope::VariableIndex;

/// The most imports a file may have before none of them is looked at. Each
/// is looked at for every name read; real files have a few dozen, and some
/// a few hundred.
const MAX_IMPORTS: usize = 2048;

/// The same for imports with `.*`, each of which costs a lookup for every
/// name read, and a place in [`Sought`]. Real files have fewer than ten.
const MAX_ON_DEMAND_IMPORTS: usize = 64;

/// The most dots in what an import names. Where its package ends is not
/// written, so each dot is tried; real names have fewer than ten.
const MAX_IMPORT_DOTS: usize = 64;

/// The most bytes in a name that is looked up, with the names before its last
/// dot, and in a package. A lookup goes through all of them, and the text of a
/// file could be one long name; real ones have fewer than 200.
pub(crate) const MAX_PATH_BYTES: usize = 512;

/// The body of a type, by its place among those of its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct BodyIndex(pub(crate) usize);

/// A file of an index, by its place there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct FileIndex(usize);

/// What one Java file declares: its types, their fields and their methods.
///
/// [`Scan::declarations`] holds those of a scanned file, and
/// [`Analyzer::declarations`] reads those of one that is not scanned. A
/// [`DeclarationIndex`] takes them.
///
/// [`Scan::declarations`]: crate::Scan::declarations
/// [`Analyzer::declarations`]: crate::Analyzer::declarations
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Declarations {
    pub(crate) path: PathBuf,
    /// The package the file says it is in; empty when it says none.
    pub(crate) package: String,
    imports: Vec<Import>,
    /// Whether it has more imports than are looked at, or a longer one, or a
    /// longer package.
    is_past_limits: bool,
    /// Every type body, an anonymous class's too, in the order they start.
    bodies: Vec<TypeBody>,
    /// The bodies of the top-level types, by name. Code that does not
    /// compile can declare two of one name.
    tops: HashMap<Box<str>, Vec<BodyIndex>>,
    /// The bodies of the types declared inside a method, by name.
    locals: HashMap<Box<str>, Vec<BodyIndex>>,
    /// Whether the file is one that is not scanned.
    is_left_out: bool,
}

/// An import other than one of a module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Import {
    /// What it names, without the `.*`: `java.util.Map`.
    pub(crate) path: Box<str>,
    pub(crate) kind: ImportKind,
}

/// What an import brings in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImportKind {
    /// `import a.B;`: that type.
    Type,
    /// `import a.*;`: the types of a package, or the member types of a type.
    OnDemand,
    /// `import static a.B.C;`: the fields, methods and types of that name.
    Static,
    /// `import static a.B.*;`: every `static` member of that type.
    StaticOnDemand,
}

/// The body of a type, and what its declaration says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TypeBody {
    /// Where the body is in the file.
    pub(crate) range: Range<usize>,
    /// The innermost type body around the declaration.
    pub(crate) around: Option<BodyIndex>,
    /// For a type declared inside a method, where its name means it.
    pub(crate) scope: Range<usize>,
    pub(crate) is_private: bool,
    /// Whether code of other files can name it: it is a top-level type or a
    /// member of such a type, at any depth.
    pub(crate) is_reachable: bool,
    /// The types it extends or implements, each as written, name by name.
    pub(crate) supertypes: Vec<Vec<Box<str>>>,
    /// Whether it extends a type whose name means nothing where it is
    /// written, as `Inner` in `outer.new Inner() { … }`.
    pub(crate) has_unseen_supertype: bool,
    /// Its member types, by name.
    pub(crate) members: HashMap<Box<str>, Vec<BodyIndex>>,
    /// The fields it declares, by name, with its enum constants. The
    /// components of a record are not here: only the record itself can name
    /// one alone, and there it is found by its scope.
    pub(crate) fields: HashMap<Box<str>, Field>,
    /// The methods it declares that a subtype can inherit, those of one name
    /// together. [`Declarations::place`] puts them in that order.
    pub(crate) methods: Vec<Inheritable>,
}

impl TypeBody {
    /// The methods it declares with the name of `like` that a subtype can
    /// inherit.
    pub(crate) fn methods_like(&self, like: Inheritable) -> &[Inheritable] {
        let from = self.methods.partition_point(|one| one.name < like.name);
        let to = self.methods.partition_point(|one| one.name <= like.name);
        self.methods.get(from..to).unwrap_or_default()
    }
}

/// How many arguments a method takes for the parameters it is declared with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Arity {
    /// One for each.
    Fixed,
    /// Any number for the last one, as with `String... names`.
    Variable,
}

/// A method that is not `private`, as far as it tells which calls it could
/// take. A tree has many, so the texts are kept as hashes: two with one hash
/// only leave a call unread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Inheritable {
    /// First, so that the methods of one name stand together in their order.
    name: u64,
    /// The hash of its parameter types, as they are written.
    types: u64,
    parameters: usize,
    arity: Arity,
}

impl Inheritable {
    /// The method `name` with these types of parameters, each as written.
    pub(crate) fn new(name: &str, types: &[String], arity: Arity) -> Self {
        Self {
            name: hash_of(name),
            types: hash_of(&types.join(",")),
            parameters: types.len(),
            arity,
        }
    }

    /// Whether a call that `own` takes could mean this method instead, when
    /// the type of `own` inherits it: it has the same name and can take as
    /// many arguments. One with the same types cannot, as `own` replaces it.
    ///
    /// `own` takes a fixed number of arguments.
    pub(crate) fn could_take_calls_of(self, own: Self) -> bool {
        let takes_as_many = match self.arity {
            Arity::Fixed => own.parameters == self.parameters && own.types != self.types,
            // None may be passed for the last parameter, or any number.
            Arity::Variable => own.parameters.saturating_add(1) >= self.parameters,
        };
        self.name == own.name && takes_as_many
    }
}

/// A field or an enum constant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Field {
    pub(crate) is_private: bool,
    pub(crate) value: FieldValue,
    /// The variable it is in the scan of its own file.
    pub(crate) variable: VariableIndex,
}

/// What a field holds, as far as code of another file can rely on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FieldValue {
    /// The text a `static final String` is declared with.
    Text(Box<str>),
    /// The name a `static final String` is declared with, as `SHA1` or
    /// `Names.SHA1`, name by name.
    Name(Vec<Box<str>>),
    /// Anything else.
    Other,
}

/// Where the declaration of a type stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Home {
    /// At the top level of the file.
    Top,
    /// Among the members of a type.
    Member,
    /// Inside a method or another block, or it has no name.
    Local,
}

impl Declarations {
    /// Sets where the file is, its package and what it imports.
    pub(crate) fn place(&mut self, path: &Path, package: Option<&str>, imports: Vec<Import>) {
        path.clone_into(&mut self.path);
        package.unwrap_or_default().clone_into(&mut self.package);
        let on_demand = imports.iter().filter(|import| {
            matches!(
                import.kind,
                ImportKind::OnDemand | ImportKind::StaticOnDemand
            )
        });
        self.is_past_limits =
            on_demand.count() > MAX_ON_DEMAND_IMPORTS || imports.len() > MAX_IMPORTS;
        self.is_past_limits |= self.package.len() > MAX_PATH_BYTES;
        self.is_past_limits |= imports.iter().any(|import| {
            import.path.len() > MAX_PATH_BYTES || import.path.matches('.').count() > MAX_IMPORT_DOTS
        });
        self.imports = imports;
        for body in &mut self.bodies {
            body.methods.sort_unstable();
        }
    }

    /// Marks the file as one that is not scanned.
    pub(crate) fn leave_out(&mut self) {
        self.is_left_out = true;
    }

    pub(crate) fn imports(&self) -> &[Import] {
        &self.imports
    }

    /// Whether neither its imports nor its package are looked at.
    pub(crate) fn is_past_limits(&self) -> bool {
        self.is_past_limits
    }

    /// Adds the body of the type `name`, whose declaration stands at `home`;
    /// `name` is empty for a type that has none. Bodies are added in the
    /// order they start.
    pub(crate) fn add_body(&mut self, name: &str, home: Home, mut body: TypeBody) -> BodyIndex {
        let index = BodyIndex(self.bodies.len());
        let around = body.around.and_then(|around| self.bodies.get_mut(around.0));
        body.is_reachable = match home {
            Home::Top => true,
            Home::Member => around.as_ref().is_some_and(|around| around.is_reachable),
            Home::Local => false,
        };
        if !name.is_empty() {
            let named = match (home, around) {
                (Home::Top, _) => &mut self.tops,
                (Home::Member, Some(around)) => &mut around.members,
                _ => &mut self.locals,
            };
            named.entry(name.into()).or_default().push(index);
        }
        self.bodies.push(body);
        index
    }

    /// Adds a field to the type with the body `owner`. The first of two with
    /// one name stays.
    pub(crate) fn add_field(&mut self, owner: BodyIndex, name: &str, field: Field) {
        if let Some(body) = self.bodies.get_mut(owner.0) {
            body.fields.entry(name.into()).or_insert(field);
        }
    }

    /// Adds a method that a subtype of the type with the body `owner` can
    /// inherit.
    pub(crate) fn add_method(&mut self, owner: BodyIndex, method: Inheritable) {
        if let Some(body) = self.bodies.get_mut(owner.0) {
            body.methods.push(method);
        }
    }

    pub(crate) fn body(&self, index: BodyIndex) -> Option<&TypeBody> {
        self.bodies.get(index.0)
    }

    /// The last type body to start before `place`. Bodies nest, so the
    /// innermost one around `place` is this one, or one around it.
    pub(crate) fn last_body_before(&self, place: usize) -> Option<BodyIndex> {
        self.bodies
            .partition_point(|body| body.range.start <= place)
            .checked_sub(1)
            .map(BodyIndex)
    }

    /// The top-level types called `name`.
    pub(crate) fn tops(&self, name: &str) -> &[BodyIndex] {
        self.tops.get(name).map_or(&[], Vec::as_slice)
    }

    /// How many types called `name` are declared inside methods.
    pub(crate) fn locals_called(&self, name: &str) -> usize {
        self.locals.get(name).map_or(0, Vec::len)
    }

    /// The type `name` means at `place` when it is declared in a block that
    /// sits directly in the type body `around`.
    pub(crate) fn local(
        &self,
        name: &str,
        around: Option<BodyIndex>,
        place: usize,
    ) -> Option<BodyIndex> {
        // The one declared last is the innermost.
        self.locals.get(name)?.iter().rev().copied().find(|index| {
            self.body(*index)
                .is_some_and(|body| body.around == around && body.scope.contains(&place))
        })
    }
}

/// The top-level types of a package, by name.
type TopTypes = HashMap<Box<str>, Vec<(FileIndex, BodyIndex)>>;

/// The [`Declarations`] of the files of a tree.
///
/// [`Analyzer::rescan`] reads a constant of another file from it. The
/// default holds none.
///
/// [`Analyzer::rescan`]: crate::Analyzer::rescan
#[derive(Debug, Clone, Default)]
pub struct DeclarationIndex {
    files: Vec<Declarations>,
    by_path: HashMap<PathBuf, FileIndex>,
    /// The top-level types, by package and then by name.
    tops: HashMap<Box<str>, TopTypes>,
    /// The top-level types of the files [`Self::add`] was given last, each
    /// with its file, or `None` when several of them declare it.
    newest: HashMap<SoughtType, Option<FileIndex>>,
}

impl DeclarationIndex {
    /// Adds `files` to the index. A file already there, by its path, is
    /// passed over.
    ///
    /// Where a scanned file and one that is not scanned both declare a type
    /// with one package and name, the scanned one is meant. The other may be
    /// an old copy, left out for that reason.
    pub fn add(&mut self, files: impl IntoIterator<Item = Declarations>) {
        self.newest.clear();
        for file in files {
            let index = FileIndex(self.files.len());
            if self.by_path.contains_key(&file.path) {
                continue;
            }
            self.by_path.insert(file.path.clone(), index);
            // No name that is looked up can hold such a package.
            if file.package.len() > MAX_PATH_BYTES {
                self.files.push(file);
                continue;
            }
            let types = self.tops.entry(file.package.as_str().into()).or_default();
            for (name, bodies) in &file.tops {
                let known = types.entry(name.clone()).or_default();
                // Those known are all of scanned files or all of others, so
                // the first tells which.
                let is_known_left_out = known
                    .first()
                    .and_then(|(of, _)| self.files.get(of.0))
                    .map(|of| of.is_left_out);
                match (is_known_left_out, file.is_left_out) {
                    (Some(false), true) => continue,
                    (Some(true), false) => known.clear(),
                    _ => {}
                }
                known.extend(bodies.iter().map(|body| (index, *body)));
                self.newest
                    .entry(SoughtType::new(&file.package, name))
                    .and_modify(|of| *of = None)
                    .or_insert(Some(index));
            }
            self.files.push(file);
        }
    }

    /// Whether the files added last declare a type that the scan of the file
    /// at `path` sought in other files. Another scan of it, with this index,
    /// can then name more.
    #[must_use]
    pub fn answers(&self, path: &Path, sought: &Sought) -> bool {
        let own = self.file_at(path);
        sought.types.iter().any(|ty| {
            self.newest
                .get(ty)
                .is_some_and(|file| file.is_none() || *file != own)
        })
    }

    pub(crate) fn file_at(&self, path: &Path) -> Option<FileIndex> {
        self.by_path.get(path).copied()
    }

    pub(crate) fn file(&self, index: FileIndex) -> Option<&Declarations> {
        self.files.get(index.0)
    }

    /// The top-level types called `name` in `package`, in the order their
    /// files were added. There can be several, as in two modules that hold a
    /// copy of one class. Those of files that are not scanned are here only
    /// when no scanned file has one.
    pub(crate) fn tops(&self, package: &str, name: &str) -> &[(FileIndex, BodyIndex)] {
        self.tops
            .get(package)
            .and_then(|types| types.get(name))
            .map_or(&[], Vec::as_slice)
    }
}

/// A top-level type that was sought, by the hashes of its name and package.
/// [`Sought`] tells why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct SoughtType {
    /// First, so that the types of one name stand together in their order.
    name: u64,
    package: u64,
}

impl SoughtType {
    fn new(package: &str, name: &str) -> Self {
        Self {
            name: hash_of(name),
            package: hash_of(package),
        }
    }
}

/// The hash of `text`, the same each time.
fn hash_of(text: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish()
}

/// What a scan looked for in other files.
///
/// Every file of a tree keeps this until all are scanned, and small files that
/// share a supertype or a constant can each seek all that it leads to. So it
/// holds the hash of each name, not its text. Two names with one hash only
/// cost a scan or a parse that finds nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sought {
    types: BTreeSet<SoughtType>,
    /// The names of the fields that no declaration known then gave a value.
    fields: BTreeSet<u64>,
}

impl Sought {
    /// Adds what `other` holds.
    pub fn merge(&mut self, other: &Self) {
        self.types.extend(&other.types);
        self.fields.extend(&other.fields);
    }

    /// What this holds and `earlier` does not. A type counts only when
    /// `earlier` holds none of its name.
    #[must_use]
    pub fn since(&self, earlier: &Self) -> Self {
        Self {
            types: self
                .types
                .iter()
                .filter(|ty| !earlier.has_type(ty.name))
                .copied()
                .collect(),
            fields: self.fields.difference(&earlier.fields).copied().collect(),
        }
    }

    /// Whether nothing was sought.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.types.is_empty() && self.fields.is_empty()
    }

    pub(crate) fn add_type(&mut self, package: &str, name: &str) {
        self.types.insert(SoughtType::new(package, name));
    }

    /// Whether a type whose name has the hash `name` was sought.
    fn has_type(&self, name: u64) -> bool {
        let of = |package| SoughtType { name, package };
        self.types.range(of(0)..=of(u64::MAX)).next().is_some()
    }

    /// Adds a field, unless its name is too long to be looked up.
    pub(crate) fn add_field(&mut self, name: &str) {
        if name.len() <= MAX_PATH_BYTES {
            self.fields.insert(hash_of(name));
        }
    }

    /// Whether a file called `stem` is named like a type sought.
    pub(crate) fn names_file(&self, stem: &str) -> bool {
        self.has_type(hash_of(stem))
    }

    /// Whether the text of a file holds the name of a field sought, as a
    /// word of its own.
    pub(crate) fn is_in(&self, source: &[u8]) -> bool {
        // Letters outside ASCII take bytes from 0x80 up, and are part of a
        // word. Whatever else sits there only makes a word longer.
        let is_letter =
            |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || *byte > 0x7f;
        !self.fields.is_empty()
            && source
                .split(|byte| !is_letter(byte))
                .filter_map(|word| str::from_utf8(word).ok())
                .any(|word| !word.is_empty() && self.fields.contains(&hash_of(word)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_is_found_in_text_only_as_a_word_of_its_own() {
        let mut sought = Sought::default();
        assert!(!sought.is_in(b"SEAL"), "nothing is sought");
        sought.add_field("SEAL");

        for held in ["SEAL", "a.SEAL;", "String SEAL=\"x\"", "(SEAL)"] {
            assert!(sought.is_in(held.as_bytes()), "{held}");
        }
        for other in ["", "SEALED", "MY_SEAL", "SEAL2", "$SEAL", "SEALé", "seal"] {
            assert!(!sought.is_in(other.as_bytes()), "{other}");
        }
    }

    #[test]
    fn a_name_past_the_limit_is_neither_sought_nor_held() {
        for (length, is_held) in [(MAX_PATH_BYTES, true), (MAX_PATH_BYTES + 1, false)] {
            let long = "x".repeat(length);
            let mut sought = Sought::default();
            sought.add_field(&long);
            assert_eq!(sought.is_in(long.as_bytes()), is_held, "{length}");

            let declared = |path: &str, package: &str| {
                let mut file = Declarations::default();
                file.add_body("Seals", Home::Top, TypeBody::default());
                file.place(Path::new(path), Some(package), Vec::new());
                file
            };
            let files = [
                declared("long/Seals.java", &long),
                declared("docks/Seals.java", "docks"),
            ];
            assert_eq!(files[0].is_past_limits(), !is_held, "{length}");
            let mut index = DeclarationIndex::default();
            index.add(files);
            assert_eq!(index.tops(&long, "Seals").len(), usize::from(is_held));
            // The one after it is held, and found by its own place.
            let after = index.file_at(Path::new("docks/Seals.java")).unwrap();
            assert_eq!(index.tops("docks", "Seals"), [(after, BodyIndex(0))]);
            assert_eq!(index.file(after).unwrap().package, "docks");
        }
    }

    #[test]
    fn a_type_is_sought_by_its_name_and_its_package() {
        let mut sought = Sought::default();
        for package in ["org.harborline", "org.harborline.docks", "org.harborline"] {
            sought.add_type(package, "Seals");
        }
        assert_eq!(sought.types.len(), 2);
        assert!(sought.names_file("Seals"));
        assert!(!sought.names_file("Marks") && !sought.names_file("org.harborline"));
        for (package, name) in [
            ("org", "Seals"),
            ("org.harborline", "Marks"),
            ("Seals", "docks"),
        ] {
            assert!(!sought.types.contains(&SoughtType::new(package, name)));
        }
    }

    #[test]
    fn what_was_sought_before_is_not_new() {
        let mut earlier = Sought::default();
        earlier.add_type("org.harborline", "Seals");
        earlier.add_field("SEAL");
        let mut all = earlier.clone();
        assert!(all.since(&earlier).is_empty());

        all.add_type("org.harborline", "Marks");
        all.add_field("MARK");
        let new = all.since(&earlier);

        assert!(new.names_file("Marks") && !new.names_file("Seals"));
        assert!(new.is_in(b"MARK") && !new.is_in(b"SEAL"));
        earlier.merge(&new);
        assert_eq!(earlier, all);
    }
}
