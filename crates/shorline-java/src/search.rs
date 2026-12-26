//! What a name means when other files can declare it: the search for a field
//! and for a type.
//!
//! Java's rules for which of two declarations a name means are long: scope,
//! what is inherited, the order of imports, who can see a field. A slip in a
//! copy of them gives a wrong name. So the search does not choose. It
//! gathers every declaration a name could mean, and a name is read only
//! when all of them give one value.
//!
//! Candidates come from three places, in this order:
//!
//! 1. The nearest declaration in the file around the name. The search does
//!    not go on past it to the third place.
//! 2. What is inherited on the way to it: each declaration of the name in a
//!    supertype of a type whose body lies between the two.
//! 3. When the file declares none: what the imports bring in and, for a
//!    type, the types of the file's own package.
//!
//! A declaration that is known to be there but cannot be seen leaves the
//! name unread. Two cases are passed over, since a name would hardly ever be
//! read otherwise: a supertype outside the index, and a type of the file's
//! package outside it.

use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;

use crate::declarations::{
    BodyIndex, DeclarationIndex, Declarations, FieldValue, FileIndex, ImportKind, Inheritable,
    MAX_PATH_BYTES, Sought, TypeBody,
};
use crate::scope::VariableIndex;

/// The most steps up from a type to a supertype. Real code stays well below.
///
/// A search that passes this limit, or another one here, is [`Answer::Cut`]:
/// the name is then read as its own file alone shows it.
const MAX_SUPERTYPE_STEPS: usize = 64;

/// The most supertypes of one type that are looked at, at all steps.
const MAX_SUPERTYPES: usize = 256;

/// The most searches under way at once: to find a type can take the
/// supertypes of the types around it, and each of those is a search. It
/// bounds the stack.
const MAX_NESTED_SEARCHES: usize = 64;

/// The most declarations one name could mean that are looked at. A tree can
/// hold a copy of one class in each of its modules.
const MAX_CANDIDATES: usize = 256;

/// The steps the searches for a file of any size may take: each type body,
/// supertype, candidate and package they go through is one. Few real files
/// need more than a hundred.
///
/// Without a limit, thousands of classes of one name, or nested in one
/// another, would take the square of their number. And since many small files
/// can share one supertype that is slow to go through, what a file may take
/// goes by its size: a scan then stays in proportion to the size of the tree.
const BASE_STEPS: usize = 1_000;

/// The bytes of a file that allow its searches one step more.
///
/// A short call, `Mac.getInstance(S);`, takes 19 bytes. That is enough where
/// many use one name: what it means is remembered, and each use after the
/// first takes a step or two.
const BYTES_PER_STEP: usize = 2;

/// Where the values of a name may come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sources {
    /// All the search finds in the tree, and what the calls in the file pass
    /// to a parameter.
    All,
    /// Only what the file itself declares around the name.
    Near,
}

/// What a search says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer<T> {
    /// The one thing the name means.
    Sure(T),
    /// The name means nothing known, or could mean several things.
    Unsure,
    /// A limit cut the search short.
    Cut,
}

impl<T> From<Option<T>> for Answer<T> {
    fn from(found: Option<T>) -> Self {
        found.map_or(Self::Unsure, Self::Sure)
    }
}

/// What a name is read as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Meant {
    /// The one variable of this file it means.
    Variable(VariableIndex),
    /// The text of the one constant of another file it means, or the one
    /// text that several constants share.
    Text {
        text: Rc<str>,
        /// The most names between such a constant and its text: 0 for a
        /// constant declared with the text itself.
        hops: usize,
        /// Those of the constants that this file declares.
        own: Vec<VariableIndex>,
        /// A local or a parameter that the name could mean too. The text
        /// stands only where that can hold nothing else.
        local: Option<VariableIndex>,
    },
}

/// A variable of this file and the place of its declaration.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Nearest {
    pub(crate) variable: VariableIndex,
    pub(crate) place: usize,
}

/// The file a type is declared in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FileRef {
    /// The file being scanned.
    Own,
    Other(FileIndex),
}

/// Whether the `private` members of a type count where a name is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Private {
    Seen,
    Hidden,
}

/// A type of the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TypeRef {
    file: FileRef,
    body: BodyIndex,
}

/// Where a name is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Place {
    file: FileRef,
    /// The innermost type body around it.
    body: Option<BodyIndex>,
    /// Its place in the file, or 0 where that makes no difference: only a type
    /// declared inside a method depends on it.
    at: usize,
}

/// A field as it is written, and all that what it means depends on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct WrittenField {
    /// Its name, with the names before it.
    path: Box<str>,
    place: Place,
    /// The variable of this file that a plain name means by scope alone.
    nearest: Option<VariableIndex>,
}

/// A field a name could mean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldRef {
    /// A local, a parameter or the like, of this file.
    Local(VariableIndex),
    /// The field of the name searched for that this type declares.
    Of(TypeRef),
}

/// Every declaration a name could mean.
#[derive(Debug, Clone)]
struct Candidates<T> {
    found: Vec<T>,
    /// Whether the name could also mean a declaration that is not in the
    /// tree.
    is_unseen: bool,
    /// Of a field or a supertype: whether a type outside the tree was passed
    /// over that could declare one too. That is a supertype, or a type whose
    /// `static` members are all imported.
    has_outside: bool,
    /// Whether the search was cut short by a limit.
    is_cut: bool,
}

impl<T> Default for Candidates<T> {
    fn default() -> Self {
        Self {
            found: Vec::new(),
            is_unseen: false,
            has_outside: false,
            is_cut: false,
        }
    }
}

impl<T> Candidates<T> {
    /// What a search gives that a limit stops before it starts.
    fn cut() -> Self {
        Self {
            is_cut: true,
            ..Self::default()
        }
    }
}

impl<T: Copy + PartialEq> Candidates<T> {
    /// Adds `candidate`, or cuts the search short when there are
    /// [`MAX_CANDIDATES`] already.
    fn add(&mut self, candidate: T) {
        if self.found.contains(&candidate) {
            return;
        }
        if self.found.len() >= MAX_CANDIDATES {
            self.is_cut = true;
            return;
        }
        self.found.push(candidate);
    }

    fn merge(&mut self, other: &Self) {
        for candidate in &other.found {
            self.add(*candidate);
        }
        self.is_unseen |= other.is_unseen;
        self.has_outside |= other.has_outside;
        self.is_cut |= other.is_cut;
    }
}

/// `names` with dots between them; `None` past [`MAX_PATH_BYTES`].
fn joined<'name>(names: impl Iterator<Item = &'name str>) -> Option<String> {
    let mut path = String::new();
    for name in names {
        if !path.is_empty() {
            path.push('.');
        }
        path.push_str(name);
        if path.len() > MAX_PATH_BYTES {
            return None;
        }
    }
    Some(path)
}

/// The search over one file and the index of the files around it.
pub(crate) struct Search<'files> {
    own: &'files Declarations,
    index: &'files DeclarationIndex,
    /// The file being scanned, when it is in the index too.
    own_index: Option<FileIndex>,
    /// The steps that all searches may take together.
    most_steps: usize,
    /// What was found so far. Each use borrows it for one step, never
    /// across another search.
    state: RefCell<State>,
}

/// The text of a constant.
#[derive(Debug, Clone)]
struct Constant {
    text: Rc<str>,
    /// The names between the constant and the text: 0 for one declared with
    /// the text itself.
    hops: usize,
}

/// What the search for a [`WrittenField`] found.
#[derive(Debug)]
struct FoundFields {
    all: Candidates<FieldRef>,
    /// What the name is read as, once that was asked for.
    meant: OnceCell<Answer<Meant>>,
}

impl FoundFields {
    fn new(all: Candidates<FieldRef>) -> Rc<Self> {
        Rc::new(Self {
            all,
            meant: OnceCell::new(),
        })
    }
}

#[derive(Debug, Default)]
struct State {
    /// No search for a type asks for these, so what one finds is whole.
    fields: HashMap<WrittenField, Rc<FoundFields>>,
    types: HashMap<(Box<str>, Place), Rc<Candidates<TypeRef>>>,
    /// The searches for a type under way. One that comes back to itself, as
    /// where two types extend each other, finds nothing there.
    searching: HashSet<(Box<str>, Place)>,
    supertypes: HashMap<TypeRef, Rc<Candidates<TypeRef>>>,
    texts: HashMap<(TypeRef, Box<str>), Option<Constant>>,
    /// The constants whose text is being read.
    reading: HashSet<(TypeRef, Box<str>)>,
    /// How often a search for a type ended early, since it came back to
    /// itself or too many were under way. What is found around such an end
    /// holds only there.
    early_ends: usize,
    /// The steps taken, of [`Search::most_steps`].
    steps: usize,
    sought: Sought,
}

impl State {
    /// Whether what a search found holds everywhere, so that it can be kept.
    /// `before` is `early_ends` as the search began. One that a search under
    /// way asked for, and that ended early on its account, may lack what
    /// that search finds.
    fn is_whole(&self, before: usize) -> bool {
        self.early_ends == before || self.searching.is_empty()
    }
}

impl<'files> Search<'files> {
    /// The search for a file of `size` bytes that declares `own`.
    pub(crate) fn new(
        own: &'files Declarations,
        index: &'files DeclarationIndex,
        size: usize,
    ) -> Self {
        Self {
            own,
            index,
            own_index: index.file_at(&own.path),
            most_steps: BASE_STEPS.saturating_add(size / BYTES_PER_STEP),
            state: RefCell::default(),
        }
    }

    /// Counts one more step. Whether there are too many: what is under way
    /// then stops where it is, and [`Self::unless_spent`] drops its answer.
    fn is_spent(&self) -> bool {
        self.is_spent_by(1)
    }

    /// Counts `steps` more. Whether there are too many.
    fn is_spent_by(&self, steps: usize) -> bool {
        let mut state = self.state.borrow_mut();
        state.steps = state.steps.saturating_add(steps);
        state.steps > self.most_steps
    }

    /// `answer`, unless the steps ran out before it was whole.
    fn unless_spent<T>(&self, answer: Answer<T>) -> Answer<T> {
        if self.is_spent_by(0) {
            Answer::Cut
        } else {
            answer
        }
    }

    /// What the search looked for in other files.
    pub(crate) fn into_sought(self) -> Sought {
        self.state.into_inner().sought
    }

    /// What the plain name `name`, written at `place`, is read as, where
    /// `nearest` is the variable of this file it means by scope alone.
    pub(crate) fn field(
        &self,
        name: &str,
        place: usize,
        nearest: Option<Nearest>,
    ) -> Answer<Meant> {
        let found = self.fields_named(name, self.place(place), nearest);
        self.unless_spent(self.read(name, &found))
    }

    /// What `types.name`, written at `place`, is read as, with `types` the
    /// names before the last dot. `nearest` is the variable of this file
    /// that the first of those means by scope alone.
    pub(crate) fn field_of(
        &self,
        types: &[String],
        name: &str,
        place: usize,
        nearest: Option<Nearest>,
    ) -> Answer<Meant> {
        let answer = match self.fields_at(types, name, self.place(place), nearest) {
            Some(found) => self.read(name, &found),
            None => Answer::Unsure,
        };
        self.unless_spent(answer)
    }

    /// What `super.name`, written at `place`, is read as: a field that the
    /// class around it inherits, also where that declares one of the name.
    pub(crate) fn inherited_field(&self, name: &str, place: usize) -> Answer<Meant> {
        let place = self.place(place);
        let mut all = Candidates::default();
        if let Some(body) = place.body {
            let file = place.file;
            self.inherited_fields(TypeRef { file, body }, name, &mut all);
        }
        self.unless_spent(self.read(name, &FoundFields::new(all)))
    }

    /// Notes that no declaration known gives the field `name` a value.
    pub(crate) fn seek_field(&self, name: &str) {
        self.state.borrow_mut().sought.add_field(name);
    }

    /// The body of the type of this file that `name`, written at `place`
    /// before a dot, is sure to mean. `nearest` is as in [`Self::field_of`].
    pub(crate) fn own_type(
        &self,
        name: &str,
        place: usize,
        nearest: Option<Nearest>,
    ) -> Answer<Range<usize>> {
        let place = self.place(place);
        let variables = &self.fields_named(name, place, nearest).all;
        if !variables.found.is_empty() {
            return self.unless_spent(Answer::Unsure);
        }
        if variables.is_cut {
            return Answer::Cut;
        }
        let types = self.types_named(name, place);
        if types.is_cut {
            return Answer::Cut;
        }
        self.unless_spent(match types.found.as_slice() {
            [only] if !types.is_unseen && only.file == FileRef::Own => {
                let body = self.own.body(only.body);
                body.map(|body| body.range.clone()).into()
            }
            _ => Answer::Unsure,
        })
    }

    /// The body of the type of this file that `path`, a type written at
    /// `place`, is sure to mean.
    pub(crate) fn own_class(&self, path: &[Box<str>], place: usize) -> Option<BodyIndex> {
        let types = self.types_at(path, self.place(place));
        let is_whole = !types.is_cut && !types.is_unseen && !self.is_spent_by(0);
        match types.found.as_slice() {
            [only] if is_whole && only.file == FileRef::Own => Some(only.body),
            _ => None,
        }
    }

    /// Whether `name`, written at `place` before a dot, means a type that no
    /// file of the tree declares. `nearest` is as in [`Self::field_of`].
    pub(crate) fn is_library_type(
        &self,
        name: &str,
        place: usize,
        nearest: Option<Nearest>,
    ) -> bool {
        let place = self.place(place);
        let variables = &self.fields_named(name, place, nearest).all;
        let types = self.types_named(name, place);
        variables.found.is_empty()
            && types.found.is_empty()
            && !variables.is_cut
            && !types.is_cut
            && !self.is_spent_by(0)
    }

    /// Whether `path`, written at `place` before a dot, is the name of a type
    /// that a file of the tree declares, unless a variable has its first name.
    pub(crate) fn is_type(&self, path: &[String], place: usize) -> bool {
        !self.types_at(path, self.place(place)).found.is_empty()
    }

    /// Whether the plain name `name`, written at `place`, could be a field
    /// that no scope of this file shows, such as one inherited from a type of
    /// the tree or from outside it. `nearest`, what it means by scope, does not
    /// count.
    pub(crate) fn may_be_field(&self, name: &str, place: usize, nearest: Option<Nearest>) -> bool {
        let fields = &self.fields_named(name, self.place(place), nearest).all;
        // `nearest` is among those found.
        fields.found.len() > usize::from(nearest.is_some())
            || fields.is_unseen
            || fields.has_outside
            || fields.is_cut
            || self.is_spent_by(0)
    }

    /// Whether the type of this file with the body `body` may inherit a
    /// method that could take a call of `own`, one it declares itself.
    pub(crate) fn may_inherit_like(&self, body: BodyIndex, own: Inheritable) -> bool {
        let file = FileRef::Own;
        let supertypes = self.supertypes(TypeRef { file, body });
        supertypes.is_cut
            || supertypes.is_unseen
            || supertypes.found.iter().any(|ty| {
                let methods = self
                    .body(*ty)
                    .map_or(&[][..], |body| body.methods_like(own));
                self.is_spent_by(methods.len().saturating_add(1))
                    || methods.iter().any(|method| method.could_take_calls_of(own))
            })
            || self.is_spent_by(0)
    }

    /// A place of the file being scanned.
    fn place(&self, at: usize) -> Place {
        let mut around = self.own.last_body_before(at);
        while let Some(body) = around.and_then(|index| self.own.body(index)) {
            if self.is_spent() || body.range.contains(&at) {
                break;
            }
            around = body.around;
        }
        Place {
            file: FileRef::Own,
            body: around,
            at,
        }
    }

    /// `place`, as far as what the type `name` means there depends on it.
    fn place_of_type(&self, name: &str, place: Place) -> Place {
        let file = self.file(place.file);
        let has_locals = file.is_some_and(|file| file.locals_called(name) > 0);
        Place {
            at: if has_locals { place.at } else { 0 },
            ..place
        }
    }

    /// The fields found for `written` before, or those that `find` gives.
    fn remembered(
        &self,
        written: WrittenField,
        find: impl FnOnce() -> Candidates<FieldRef>,
    ) -> Rc<FoundFields> {
        if let Some(known) = self.state.borrow().fields.get(&written) {
            return Rc::clone(known);
        }
        let fields = FoundFields::new(find());
        let mut state = self.state.borrow_mut();
        state.fields.insert(written, Rc::clone(&fields));
        fields
    }

    fn file(&self, file: FileRef) -> Option<&'files Declarations> {
        match file {
            FileRef::Own => Some(self.own),
            FileRef::Other(index) => self.index.file(index),
        }
    }

    fn body(&self, ty: TypeRef) -> Option<&'files TypeBody> {
        self.file(ty.file)?.body(ty.body)
    }

    /// The one value every candidate gives: a variable of this file when it
    /// is the only one, or else a text.
    fn read(&self, name: &str, fields: &FoundFields) -> Answer<Meant> {
        let read = || {
            if fields.all.is_cut {
                return Answer::Cut;
            }
            self.read_whole(name, &fields.all).into()
        };
        fields.meant.get_or_init(read).clone()
    }

    /// The same for a search that no limit cut short.
    fn read_whole(&self, name: &str, fields: &Candidates<FieldRef>) -> Option<Meant> {
        if fields.is_unseen {
            return None;
        }
        if let [only] = fields.found.as_slice()
            && let Some(variable) = self.own_variable(*only, name)
        {
            return Some(Meant::Variable(variable));
        }
        let mut constants = fields.clone();
        let mut local = None;
        constants.found.retain(|field| match field {
            FieldRef::Local(variable) => {
                local = Some(*variable);
                false
            }
            FieldRef::Of(_) => true,
        });
        let Constant { text, hops } = self.one_text(name, &constants)?;
        Some(Meant::Text {
            text,
            hops,
            own: constants
                .found
                .iter()
                .filter_map(|field| self.own_variable(*field, name))
                .collect(),
            local,
        })
    }

    /// The variable `field` is, when this file declares it.
    fn own_variable(&self, field: FieldRef, name: &str) -> Option<VariableIndex> {
        match field {
            FieldRef::Local(variable) => Some(variable),
            FieldRef::Of(ty) if ty.file == FileRef::Own => {
                Some(self.body(ty)?.fields.get(name)?.variable)
            }
            FieldRef::Of(_) => None,
        }
    }

    /// The one text that every candidate is a constant for, with the most
    /// names it takes to get to it.
    fn one_text(&self, name: &str, fields: &Candidates<FieldRef>) -> Option<Constant> {
        if fields.is_unseen || fields.is_cut {
            return None;
        }
        let mut one: Option<Constant> = None;
        for field in &fields.found {
            let FieldRef::Of(ty) = field else {
                return None;
            };
            let constant = self.text(*ty, name)?;
            one = match one {
                None => Some(constant),
                Some(first) if first.text == constant.text => Some(Constant {
                    text: first.text,
                    hops: first.hops.max(constant.hops),
                }),
                Some(_) => return None,
            };
        }
        one
    }

    /// The text of the constant `name` that `ty` declares, with the names it
    /// takes to get to it. A constant can be declared with the name of
    /// another.
    fn text(&self, ty: TypeRef, name: &str) -> Option<Constant> {
        let body = self.body(ty)?;
        let path = match &body.fields.get(name)?.value {
            FieldValue::Text(text) => {
                return Some(Constant {
                    text: Rc::from(&**text),
                    hops: 0,
                });
            }
            FieldValue::Name(path) => path,
            FieldValue::Other => return None,
        };
        let key = (ty, Box::from(name));
        {
            let mut state = self.state.borrow_mut();
            if let Some(known) = state.texts.get(&key) {
                return known.clone();
            }
            if state.reading.len() >= MAX_NESTED_SEARCHES || !state.reading.insert(key.clone()) {
                return None;
            }
        }
        let text = self
            .text_at(
                path,
                Place {
                    file: ty.file,
                    body: Some(ty.body),
                    at: body.range.start,
                },
            )
            .map(|constant| Constant {
                hops: constant.hops.saturating_add(1),
                ..constant
            });
        let mut state = self.state.borrow_mut();
        state.reading.remove(&key);
        state.texts.insert(key, text.clone());
        text
    }

    /// The text of the constant that `path` names where it is written.
    fn text_at(&self, path: &[Box<str>], place: Place) -> Option<Constant> {
        let (name, types) = path.split_last()?;
        let fields = if types.is_empty() {
            self.fields_named(name, place, None)
        } else {
            self.fields_at(types, name, place, None)?
        };
        let text = self.one_text(name, &fields.all);
        if text.is_none() {
            self.seek_field(name);
        }
        text
    }

    /// Every field `types.name` could mean; `None` when the first of `types`
    /// could mean a variable.
    fn fields_at<S: AsRef<str>>(
        &self,
        types: &[S],
        name: &str,
        place: Place,
        nearest: Option<Nearest>,
    ) -> Option<Rc<FoundFields>> {
        let path = joined(types.iter().map(AsRef::as_ref).chain([name]));
        let Some(path) = path else {
            return Some(FoundFields::new(Candidates::cut()));
        };
        // Java takes a variable before a dot, whatever types have its name.
        let variables = &self
            .fields_named(types.first()?.as_ref(), place, nearest)
            .all;
        if !variables.found.is_empty() {
            return None;
        }
        let written = WrittenField {
            path: path.into(),
            place: self.place_of_type(types.first()?.as_ref(), place),
            // Its first name means no variable, as just seen.
            nearest: None,
        };
        Some(self.remembered(written, || {
            let types = self.types_at(types, place);
            let mut all = Candidates {
                found: Vec::new(),
                is_unseen: types.is_unseen,
                has_outside: types.has_outside,
                is_cut: types.is_cut || variables.is_cut,
            };
            for ty in &types.found {
                if !self.member_fields(*ty, name, place.file, &mut all) {
                    all.is_unseen = true;
                }
            }
            all
        }))
    }

    /// Every field the plain name `name` could mean.
    fn fields_named(&self, name: &str, place: Place, nearest: Option<Nearest>) -> Rc<FoundFields> {
        if name.len() > MAX_PATH_BYTES {
            return FoundFields::new(Candidates::cut());
        }
        let written = WrittenField {
            path: name.into(),
            place: Place { at: 0, ..place },
            nearest: nearest.map(|nearest| nearest.variable),
        };
        self.remembered(written, || self.find_fields(name, place, nearest))
    }

    /// The search behind [`Self::fields_named`].
    fn find_fields(
        &self,
        name: &str,
        place: Place,
        nearest: Option<Nearest>,
    ) -> Candidates<FieldRef> {
        let mut all = Candidates::default();
        let Some(file) = self.file(place.file) else {
            return all;
        };
        let mut around = place.body;
        while let Some(index) = around {
            let Some(body) = file.body(index) else {
                break;
            };
            if self.is_spent() {
                return all;
            }
            let ty = TypeRef {
                file: place.file,
                body: index,
            };
            let field = body.fields.get(name);
            if let Some(nearest) = nearest
                && body.range.contains(&nearest.place)
                && field.is_none_or(|field| field.variable != nearest.variable)
            {
                all.add(FieldRef::Local(nearest.variable));
                return all;
            }
            if field.is_some() {
                all.add(FieldRef::Of(ty));
                return all;
            }
            self.inherited_fields(ty, name, &mut all);
            around = body.around;
        }
        // Outside every type, as in a file whose methods sit in no class.
        if let Some(nearest) = nearest {
            all.add(FieldRef::Local(nearest.variable));
            return all;
        }
        if file.is_past_limits() {
            all.is_cut = true;
            return all;
        }
        if self.is_spent() {
            return all;
        }
        for import in file.imports() {
            match import.kind {
                ImportKind::Static => {
                    let Some((of, _)) = import
                        .path
                        .rsplit_once('.')
                        .filter(|(_, last)| *last == name)
                    else {
                        continue;
                    };
                    let types = self.types_in_full(of, place.file);
                    all.is_cut |= types.is_cut;
                    let mut is_seen = false;
                    for ty in &types.found {
                        is_seen |= self.member_fields(*ty, name, place.file, &mut all);
                    }
                    // It may bring in a type or a method alone.
                    if !is_seen && !self.have_member_type(&types.found, name, place.file) {
                        all.is_unseen = true;
                    }
                }
                ImportKind::StaticOnDemand => {
                    let types = self.types_in_full(&import.path, place.file);
                    all.is_cut |= types.is_cut;
                    all.has_outside |= types.found.is_empty();
                    for ty in &types.found {
                        self.member_fields(*ty, name, place.file, &mut all);
                    }
                }
                ImportKind::Type | ImportKind::OnDemand => {}
            }
        }
        all
    }

    /// Adds what `name` can be as a field of `ty`: the one it declares or,
    /// when it declares none, those of its supertypes. Whether there is any.
    ///
    /// A `private` field counts only for code of its own file, `from`.
    fn member_fields(
        &self,
        ty: TypeRef,
        name: &str,
        from: FileRef,
        all: &mut Candidates<FieldRef>,
    ) -> bool {
        if self.is_spent() {
            return false;
        }
        match self.body(ty).and_then(|body| body.fields.get(name)) {
            Some(field) if field.is_private && ty.file != from => false,
            Some(_) => {
                all.add(FieldRef::Of(ty));
                true
            }
            None => self.inherited_fields(ty, name, all),
        }
    }

    /// Adds every field `name` of a supertype of `ty`, also one that a nearer
    /// supertype hides. Whether there is any.
    fn inherited_fields(&self, ty: TypeRef, name: &str, all: &mut Candidates<FieldRef>) -> bool {
        let supertypes = self.supertypes(ty);
        all.is_cut |= supertypes.is_cut;
        all.is_unseen |= supertypes.is_unseen;
        all.has_outside |= supertypes.has_outside;
        if self.is_spent_by(supertypes.found.len()) {
            return false;
        }
        let mut is_found = false;
        for from in &supertypes.found {
            let field = self.body(*from).and_then(|body| body.fields.get(name));
            if field.is_some_and(|field| !field.is_private) {
                all.add(FieldRef::Of(*from));
                is_found = true;
            }
        }
        is_found
    }

    /// Every type a path such as `Outer.Inner` or `org.harborline.Outer` could
    /// mean where it is written.
    fn types_at<S: AsRef<str>>(&self, path: &[S], place: Place) -> Candidates<TypeRef> {
        let Some((first, rest)) = path.split_first() else {
            return Candidates::default();
        };
        let Some(full) = joined(path.iter().map(AsRef::as_ref)) else {
            return Candidates::cut();
        };
        let types = self.types_named(first.as_ref(), place);
        if types.found.is_empty() && !types.is_unseen && !rest.is_empty() {
            // The first name is that of a package.
            let mut all = self.types_in_full(&full, place.file);
            all.is_cut |= types.is_cut;
            return all;
        }
        self.nested((*types).clone(), rest.iter().map(AsRef::as_ref), place.file)
    }

    /// Follows `names` from `types` to member types, one after the other.
    fn nested<'name>(
        &self,
        types: Candidates<TypeRef>,
        names: impl Iterator<Item = &'name str>,
        from: FileRef,
    ) -> Candidates<TypeRef> {
        let mut types = types;
        for name in names {
            if types.found.is_empty() {
                break;
            }
            let mut inner = Candidates {
                found: Vec::new(),
                is_unseen: types.is_unseen,
                has_outside: types.has_outside,
                is_cut: types.is_cut,
            };
            for ty in &types.found {
                if !self.member_types(*ty, name, from, &mut inner) {
                    inner.is_unseen = true;
                }
            }
            types = inner;
        }
        types
    }

    /// Every type whose name, with its package, is `path`. Where the package
    /// ends is not written, so each place is tried.
    fn types_in_full(&self, path: &str, from: FileRef) -> Candidates<TypeRef> {
        let mut all = Candidates::default();
        for (dot, _) in path.match_indices('.') {
            let (Some(package), Some(rest)) = (path.get(..dot), path.get(dot.saturating_add(1)..))
            else {
                continue;
            };
            let mut names = rest.split('.');
            let Some(top) = names.next() else {
                continue;
            };
            let mut types = Candidates::default();
            self.top_types(package, top, &mut types);
            all.merge(&self.nested(types, names, from));
            if all.is_cut {
                break;
            }
        }
        all
    }

    /// Adds the top-level types called `name` in `package`.
    fn top_types(&self, package: &str, name: &str, all: &mut Candidates<TypeRef>) {
        if self.is_spent() {
            return;
        }
        self.state.borrow_mut().sought.add_type(package, name);
        let own = (self.own.package == package).then(|| self.own.tops(name));
        let own = own.into_iter().flatten().map(|body| TypeRef {
            file: FileRef::Own,
            body: *body,
        });
        let others = self.index.tops(package, name).iter();
        let others = others
            .filter(|(file, _)| Some(*file) != self.own_index)
            .map(|(file, body)| TypeRef {
                file: FileRef::Other(*file),
                body: *body,
            });
        self.add_types(own.chain(others), all);
    }

    /// Adds each of `types`, up to a limit.
    fn add_types(&self, types: impl Iterator<Item = TypeRef>, all: &mut Candidates<TypeRef>) {
        for ty in types {
            if all.is_cut || self.is_spent() {
                return;
            }
            all.add(ty);
        }
    }

    /// Every type the plain name `name` could mean.
    fn types_named(&self, name: &str, place: Place) -> Rc<Candidates<TypeRef>> {
        let key = (Box::from(name), self.place_of_type(name, place));
        let before = {
            let mut state = self.state.borrow_mut();
            if let Some(known) = state.types.get(&key) {
                return Rc::clone(known);
            }
            if state.searching.len() >= MAX_NESTED_SEARCHES {
                state.early_ends = state.early_ends.saturating_add(1);
                return Rc::new(Candidates::cut());
            }
            if !state.searching.insert(key.clone()) {
                state.early_ends = state.early_ends.saturating_add(1);
                return Rc::default();
            }
            state.early_ends
        };
        let types = Rc::new(self.find_types(name, place));
        let mut state = self.state.borrow_mut();
        state.searching.remove(&key);
        if state.is_whole(before) {
            state.types.insert(key, Rc::clone(&types));
        }
        types
    }

    /// The search behind [`Self::types_named`].
    fn find_types(&self, name: &str, place: Place) -> Candidates<TypeRef> {
        let mut all = Candidates::default();
        let Some(file) = self.file(place.file) else {
            return all;
        };
        let here = |body: BodyIndex| TypeRef {
            file: place.file,
            body,
        };
        let locals = file.locals_called(name);
        let mut around = place.body;
        loop {
            if self.is_spent_by(locals.saturating_add(1)) {
                return all;
            }
            if let Some(local) = file.local(name, around, place.at) {
                all.add(here(local));
                return all;
            }
            let Some((index, body)) = around.and_then(|index| Some((index, file.body(index)?)))
            else {
                break;
            };
            if let Some(members) = body.members.get(name) {
                self.add_types(members.iter().copied().map(here), &mut all);
                return all;
            }
            self.inherited_types(here(index), name, &mut all);
            around = body.around;
        }
        let tops = file.tops(name);
        if !tops.is_empty() {
            self.add_types(tops.iter().copied().map(here), &mut all);
            return all;
        }
        if file.is_past_limits() {
            all.is_cut = true;
            return all;
        }
        for import in file.imports() {
            match import.kind {
                ImportKind::Type | ImportKind::Static => {
                    let last = import.path.rsplit_once('.');
                    let Some((of, _)) = last.filter(|(_, last)| *last == name) else {
                        continue;
                    };
                    let mut types = self.types_in_full(&import.path, place.file);
                    // What stands for a missing part of the path is that no
                    // type is found.
                    types.is_unseen = false;
                    if types.found.is_empty() {
                        // A `static` import can bring in a field alone.
                        all.is_unseen |=
                            import.kind == ImportKind::Type || !self.is_field(of, name, place.file);
                    }
                    all.merge(&types);
                }
                ImportKind::OnDemand | ImportKind::StaticOnDemand => {
                    if import.kind == ImportKind::OnDemand {
                        self.top_types(&import.path, name, &mut all);
                    }
                    let types = self.types_in_full(&import.path, place.file);
                    all.is_cut |= types.is_cut;
                    for ty in &types.found {
                        self.member_types(*ty, name, place.file, &mut all);
                    }
                }
            }
        }
        self.top_types(&file.package, name, &mut all);
        all
    }

    /// Whether the type `of`, written with its package, has a field `name`.
    fn is_field(&self, of: &str, name: &str, from: FileRef) -> bool {
        let types = self.types_in_full(of, from);
        let mut fields = Candidates::default();
        types
            .found
            .iter()
            .any(|ty| self.member_fields(*ty, name, from, &mut fields))
    }

    fn have_member_type(&self, types: &[TypeRef], name: &str, from: FileRef) -> bool {
        let mut members = Candidates::default();
        types
            .iter()
            .any(|ty| self.member_types(*ty, name, from, &mut members))
    }

    /// Adds what `name` can be as a member type of `ty`, as
    /// [`Self::member_fields`] does for a field. Whether there is any.
    fn member_types(
        &self,
        ty: TypeRef,
        name: &str,
        from: FileRef,
        all: &mut Candidates<TypeRef>,
    ) -> bool {
        if self.is_spent() {
            return false;
        }
        match self.body(ty).and_then(|body| body.members.get(name)) {
            Some(members) if ty.file == from => self.add_members(ty, members, Private::Seen, all),
            Some(members) => self.add_members(ty, members, Private::Hidden, all),
            None => self.inherited_types(ty, name, all),
        }
    }

    /// Adds every member type `name` of a supertype of `ty`. Whether there
    /// is any.
    fn inherited_types(&self, ty: TypeRef, name: &str, all: &mut Candidates<TypeRef>) -> bool {
        let supertypes = self.supertypes(ty);
        all.is_cut |= supertypes.is_cut;
        all.is_unseen |= supertypes.is_unseen;
        if self.is_spent_by(supertypes.found.len()) {
            return false;
        }
        let mut is_found = false;
        for from in &supertypes.found {
            if let Some(members) = self.body(*from).and_then(|body| body.members.get(name)) {
                is_found |= self.add_members(*from, members, Private::Hidden, all);
            }
        }
        is_found
    }

    /// Adds `members`, the member types of one name that `of` declares, with
    /// the `private` ones only when they are seen. Whether there is any.
    fn add_members(
        &self,
        of: TypeRef,
        members: &[BodyIndex],
        private: Private,
        all: &mut Candidates<TypeRef>,
    ) -> bool {
        let mut is_found = false;
        for member in members {
            if all.is_cut || self.is_spent() {
                break;
            }
            let ty = TypeRef {
                file: of.file,
                body: *member,
            };
            if private == Private::Seen || self.body(ty).is_some_and(|body| !body.is_private) {
                all.add(ty);
                is_found = true;
            }
        }
        is_found
    }

    /// The supertypes of `ty` that the tree shows, at most
    /// [`MAX_SUPERTYPE_STEPS`] up. One outside the tree is passed over, and
    /// only one whose name cannot be looked up counts as not seen.
    fn supertypes(&self, ty: TypeRef) -> Rc<Candidates<TypeRef>> {
        let before = {
            let state = self.state.borrow();
            if let Some(known) = state.supertypes.get(&ty) {
                return Rc::clone(known);
            }
            state.early_ends
        };
        let supertypes = Rc::new(self.find_supertypes(ty));
        let mut state = self.state.borrow_mut();
        if state.is_whole(before) {
            state.supertypes.insert(ty, Rc::clone(&supertypes));
        }
        supertypes
    }

    /// The search behind [`Self::supertypes`].
    fn find_supertypes(&self, ty: TypeRef) -> Candidates<TypeRef> {
        let mut all: Candidates<TypeRef> = Candidates::default();
        let mut level = vec![ty];
        for step in 0..=MAX_SUPERTYPE_STEPS {
            let mut next: Vec<TypeRef> = Vec::new();
            for below in level {
                let Some(body) = self.body(below) else {
                    continue;
                };
                all.is_unseen |= body.has_unseen_supertype;
                let place = Place {
                    file: below.file,
                    body: body.around,
                    at: body.range.start,
                };
                for path in &body.supertypes {
                    if self.is_spent() {
                        return all;
                    }
                    let types = self.types_at(path, place);
                    all.is_cut |= types.is_cut;
                    // One that cannot be seen is outside the tree.
                    all.has_outside |= types.is_unseen || types.found.is_empty();
                    if types.is_unseen {
                        continue;
                    }
                    if self.is_spent_by(types.found.len()) {
                        return all;
                    }
                    for found in &types.found {
                        if all.found.contains(found) {
                            continue;
                        }
                        // One step more than is followed tells whether
                        // there is more.
                        if step == MAX_SUPERTYPE_STEPS || all.found.len() >= MAX_SUPERTYPES {
                            all.is_cut = true;
                            return all;
                        }
                        all.found.push(*found);
                        next.push(*found);
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            level = next;
        }
        all
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use shorline_core::{Confidence, FindingKind};

    use super::{Answer, Meant, Search};
    use crate::{Analyzer, ClassFiles, DeclarationIndex, Declarations, Scan, Sought};

    /// The files of a tree, each with its path and its source.
    pub(crate) type Files<'a> = &'a [(&'a str, &'a str)];

    /// The scan of the first of `files` with the declarations of them all.
    pub(crate) fn scan_first(files: Files<'_>) -> Scan {
        let analyzer = Analyzer::new().unwrap();
        let class_files = ClassFiles::default();
        let first = |(path, source): &(&str, &str)| {
            analyzer
                .scan(Path::new(path), source.as_bytes(), &class_files)
                .unwrap()
        };
        let mut index = DeclarationIndex::default();
        index.add(files.iter().map(|file| first(file).declarations));
        let (path, source) = files[0];
        analyzer
            .rescan(Path::new(path), source.as_bytes(), &class_files, &index)
            .unwrap()
    }

    /// The name of each call in the first of `files`, and whether it is a
    /// default.
    fn calls(files: Files<'_>) -> Vec<(String, bool)> {
        scan_first(files)
            .findings
            .iter()
            .filter(|finding| finding.kind != FindingKind::NameConstant)
            .map(|finding| {
                (
                    finding.variant_name(),
                    finding.confidence == Confidence::Default,
                )
            })
            .collect()
    }

    /// The names of the calls in the first of `files`, joined, with a `?`
    /// after a default.
    pub(crate) fn read(files: Files<'_>) -> String {
        calls(files)
            .into_iter()
            .map(|(name, is_default)| name + if is_default { "?" } else { "" })
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// A file of the package `org.harborline.docks` with a class `Dock` that
    /// hashes with `name`, after `imports`; `header` follows the class's
    /// name, and `members` come before the call.
    fn dock(imports: &str, header: &str, members: &str, name: &str) -> String {
        format!(
            "package org.harborline.docks;\nimport java.security.MessageDigest;\n{imports}\n\
             class Dock {header} {{\n{members}\n\
             Object seal() throws Exception {{ return MessageDigest.getInstance({name}); }}\n}}\n"
        )
    }

    /// What a `Dock` made from the first three reads for `name`, in a tree
    /// with `others`.
    fn dock_reads(
        imports: &str,
        header: &str,
        members: &str,
        name: &str,
        others: Files<'_>,
    ) -> String {
        let dock = dock(imports, header, members, name);
        let mut files = vec![("docks/Dock.java", dock.as_str())];
        files.extend_from_slice(others);
        read(&files)
    }

    const MARKS: (&str, &str) = (
        "marks/Marks.java",
        "package org.harborline.marks;\n\
         public class Marks {\n\
         \x20   public static final String SEAL = \"SHA-384\";\n\
         \x20   public static class Old { public static final String SEAL = \"SHA-1\"; }\n\
         }\n",
    );

    #[test]
    fn a_constant_of_another_file_is_read_however_it_is_named() {
        for (imports, header, name, expected) in [
            ("import ~.Marks;", "", "Marks.SEAL", "SHA-384"),
            ("import ~.*;", "", "Marks.SEAL", "SHA-384"),
            ("import ~.*;", "", "Marks.Old.SEAL", "SHA-1"),
            ("import ~.Marks.Old;", "", "Old.SEAL", "SHA-1"),
            ("import ~.Marks.*;", "", "Old.SEAL", "SHA-1"),
            ("import static ~.Marks.Old;", "", "Old.SEAL", "SHA-1"),
            ("import static ~.Marks.*;", "", "Old.SEAL", "SHA-1"),
            ("import static ~.Marks.SEAL;", "", "SEAL", "SHA-384"),
            ("import static ~.Marks.*;", "", "SEAL", "SHA-384"),
            ("", "", "~.Marks.SEAL", "SHA-384"),
            ("", "", "~.Marks.Old.SEAL", "SHA-1"),
            ("import ~.Marks;", "extends Marks", "SEAL", "SHA-384"),
            ("import ~.Marks;", "extends Marks", "Old.SEAL", "SHA-1"),
            ("import ~.Marks;", "extends Marks", "Dock.SEAL", "SHA-384"),
            ("", "extends ~.Marks", "SEAL", "SHA-384"),
            ("import ~.Marks;", "extends Marks.Old", "SEAL", "SHA-1"),
            (
                "import ~.Marks;",
                "implements Marks<String>",
                "SEAL",
                "SHA-384",
            ),
            (
                "import ~.Marks;",
                "extends Marks<String>.Old",
                "SEAL",
                "SHA-1",
            ),
            ("import ~.Marks;", "", "(String) (Marks.SEAL)", "SHA-384"),
        ] {
            // `~` stands for the package of `Marks`.
            let full = |text: &str| text.replace('~', "org.harborline.marks");
            assert_eq!(
                dock_reads(&full(imports), &full(header), "", &full(name), &[MARKS]),
                expected,
                "{imports} class Dock {header}: {name}"
            );
        }
    }

    #[test]
    fn a_constant_that_is_not_in_reach_stays_unknown() {
        for (imports, header, name, expected) in [
            ("", "", "Marks.SEAL", "unknown"),
            ("import ~.Marks;", "", "SEAL", "unknown"),
            ("import ~.Marks;", "", "Marks.LOST", "unknown"),
            (
                "import org.harborline.lost.Marks;",
                "",
                "Marks.SEAL",
                "unknown",
            ),
            ("import static ~.Marks.LOST;", "", "LOST", "unknown"),
        ] {
            // `~` stands for the package of `Marks`.
            let full = |text: &str| text.replace('~', "org.harborline.marks");
            assert_eq!(
                dock_reads(&full(imports), &full(header), "", &full(name), &[MARKS]),
                expected,
                "{imports} class Dock {header}: {name}"
            );
        }
    }

    #[test]
    fn a_class_of_the_same_package_is_found_in_any_folder_and_file() {
        for path in ["docks/Tides.java", "test/docks/Other.java"] {
            let tides = (
                path,
                "package org.harborline.docks;\n\
                 interface Tides { String SEAL = \"SHA-512\"; }\n",
            );
            assert_eq!(dock_reads("", "", "", "Tides.SEAL", &[tides]), "SHA-512");
            assert_eq!(
                dock_reads("", "implements Tides", "", "SEAL", &[tides]),
                "SHA-512"
            );
        }
        let nowhere = [
            (
                "Dock.java",
                "class Dock { Object seal() throws Exception {\n\
                 return java.security.MessageDigest.getInstance(Tides.SEAL); } }",
            ),
            (
                "Tides.java",
                "class Tides { static final String SEAL = \"MD5\"; }",
            ),
        ];
        assert_eq!(read(&nowhere), "MD5");
    }

    #[test]
    fn a_constant_can_be_declared_with_the_name_of_another() {
        let chain = |last: &str| {
            [
                (
                    "docks/Tides.java".to_owned(),
                    "package org.harborline.docks;\nimport org.harborline.marks.Buoys;\n\
                     class Tides { static final String SEAL = Buoys.DEEP; }"
                        .to_owned(),
                ),
                (
                    "marks/Buoys.java".to_owned(),
                    format!(
                        "package org.harborline.marks;\nimport static org.harborline.marks.Marks.*;\n\
                         public class Buoys {{ public static final String DEEP = {last}; }}"
                    ),
                ),
            ]
        };
        for (last, expected) in [
            ("SEAL", "SHA-384"),
            ("(Marks.SEAL)", "SHA-384"),
            ("Buoys.DEEP", "unknown"),
            ("LOST", "unknown"),
            ("\"SHA-\" + \"256\"", "unknown"),
        ] {
            let files = chain(last);
            let mut others: Vec<(&str, &str)> = files
                .iter()
                .map(|(path, source)| (path.as_str(), source.as_str()))
                .collect();
            others.push(MARKS);
            assert_eq!(
                dock_reads("", "", "", "Tides.SEAL", &others),
                expected,
                "{last}"
            );
        }
    }

    #[test]
    fn only_a_static_final_string_with_a_literal_is_a_text() {
        for (declaration, expected) in [
            ("static final String SEAL = \"MD5\";", "MD5"),
            ("final static java.lang.String SEAL = (\"MD5\");", "MD5"),
            ("static String SEAL = \"MD5\";", "unknown"),
            ("final String SEAL = \"MD5\";", "unknown"),
            ("static final Object SEAL = \"MD5\";", "unknown"),
            (
                "static final String SEAL;\nstatic { SEAL = \"MD5\"; }",
                "unknown",
            ),
            ("static final String SEAL = \"MD5\".trim();", "unknown"),
            ("private static final String SEAL = \"MD5\";", "unknown"),
        ] {
            let tides = format!("package org.harborline.docks;\nclass Tides {{ {declaration} }}");
            assert_eq!(
                dock_reads("", "", "", "Tides.SEAL", &[("docks/Tides.java", &tides)]),
                expected,
                "{declaration}"
            );
        }
        let suite = (
            "docks/Suite.java",
            "package org.harborline.docks;\nenum Suite { SEAL, MD5 }",
        );
        assert_eq!(dock_reads("", "", "", "Suite.MD5", &[suite]), "unknown");
    }

    #[test]
    fn two_declarations_a_name_could_mean_are_read_only_when_they_agree() {
        let marks = |path, seal: &str| {
            (
                path,
                format!(
                    "package org.harborline.marks;\n\
                     public class Marks {{ public static final String SEAL = {seal}; }}"
                ),
            )
        };
        let tides = |seal: &str| {
            (
                "docks/Marks.java",
                format!(
                    "package org.harborline.docks;\n\
                     class Marks {{ static final String SEAL = {seal}; }}"
                ),
            )
        };
        let imported = "import org.harborline.marks.*;";
        for (one, other, expected) in [
            ("\"SHA-1\"", "\"SHA-1\"", "SHA-1"),
            ("\"SHA-1\"", "\"SHA-256\"", "unknown"),
            ("\"SHA-1\"", "\"SHA-1\".trim()", "unknown"),
        ] {
            // In two modules, or in the package and through an import.
            for (first, second) in [
                (marks("a/Marks.java", one), marks("b/Marks.java", other)),
                (tides(one), marks("b/Marks.java", other)),
            ] {
                let files = [(first.0, first.1.as_str()), (second.0, second.1.as_str())];
                assert_eq!(
                    dock_reads(imported, "", "", "Marks.SEAL", &files),
                    expected,
                    "{one} in {}, {other}",
                    first.0
                );
            }
        }
    }

    #[test]
    fn a_name_is_not_read_past_a_declaration_that_cannot_be_seen() {
        let tides = (
            "docks/Marks.java",
            "package org.harborline.docks;\n\
             class Marks { static final String SEAL = \"SHA-1\"; }",
        );
        // Java takes the class the import names, which is a library's.
        assert_eq!(
            dock_reads("import org.lib.Marks;", "", "", "Marks.SEAL", &[tides]),
            "unknown"
        );
        assert_eq!(
            dock_reads(
                "import static org.lib.Seals.SEAL;\nimport static org.harborline.docks.Marks.*;",
                "",
                "",
                "SEAL",
                &[tides]
            ),
            "unknown"
        );
        // A static import can bring in a type alone.
        let with_type = (
            "marks/Seals.java",
            "package org.harborline.marks;\npublic class Seals {\n\
             public static class SEAL { } }",
        );
        let imports = "import static org.harborline.marks.Seals.SEAL;\n\
                       import static org.harborline.docks.Marks.*;";
        assert_eq!(
            dock_reads(imports, "", "", "SEAL", &[tides, with_type]),
            "SHA-1"
        );
        // The class found declares no such field, though another does.
        let empty = (
            "docks/Empty.java",
            "package org.harborline.docks;\nclass Empty extends org.lib.Seals { }",
        );
        assert_eq!(
            dock_reads("", "", "", "Empty.SEAL", &[tides, empty]),
            "unknown"
        );
    }

    #[test]
    fn a_supertype_outside_the_tree_is_passed_over() {
        let marks = "import org.harborline.marks.Marks;\nimport org.lib.Tides;";
        for header in ["implements java.io.Serializable", "extends Tides"] {
            assert_eq!(
                dock_reads(marks, header, "", "Marks.SEAL", &[MARKS]),
                "SHA-384",
                "{header}"
            );
        }
        // The import says that `Tides` is not the class of the package.
        let tides = (
            "docks/Tides.java",
            "package org.harborline.docks;\nclass Tides { static final String SEAL = \"MD5\"; }",
        );
        assert_eq!(
            dock_reads(marks, "extends Tides", "", "SEAL", &[tides]),
            "unknown"
        );
    }

    #[test]
    fn supertypes_are_followed_sixty_four_steps_up() {
        for (steps, expected) in [(64, "SHA-1"), (65, "unknown")] {
            let files: Vec<(String, String)> = (1..=steps)
                .map(|step| {
                    let body = if step == steps {
                        "{ static final String SEAL = \"SHA-1\"; }".to_owned()
                    } else {
                        format!("extends Quay{} {{ }}", step + 1)
                    };
                    (
                        format!("docks/Quay{step}.java"),
                        format!("package org.harborline.docks;\nclass Quay{step} {body}"),
                    )
                })
                .collect();
            let files: Vec<(&str, &str)> = files
                .iter()
                .map(|(path, source)| (path.as_str(), source.as_str()))
                .collect();
            assert_eq!(
                dock_reads("", "extends Quay1", "", "SEAL", &files),
                expected,
                "{steps} steps"
            );
        }
    }

    /// `Dock` with a class inside that extends `Base`, where the code around
    /// it and `Base` declare one name each way.
    fn inner(outer: &str, name: &str) -> String {
        format!(
            "package org.harborline.docks;\nimport java.security.MessageDigest;\n\
             class Dock {{\n{outer}\n\
             static class Inner extends Base {{\n\
             Object seal() throws Exception {{ return MessageDigest.getInstance({name}); }}\n}}\n}}\n"
        )
    }

    #[test]
    fn what_a_nested_class_inherits_is_not_taken_for_what_is_around_it() {
        let field = "static final String SEAL = \"SHA-224\";";
        let kind = "static class Kind { static final String SEAL = \"SHA-224\";\n\
                    static String mark() { return \"SHA-224\"; } }";
        for (outer, name, inherited, expected) in [
            // Java means the inherited one, and the two differ.
            (
                field,
                "SEAL",
                "static final String SEAL = \"SHA-384\";",
                "unknown",
            ),
            (field, "SEAL", "String SEAL;", "unknown"),
            (
                kind,
                "Kind.SEAL",
                "static class Kind { static final String SEAL = \"SHA-384\"; }",
                "unknown",
            ),
            (
                kind,
                "Kind.mark()",
                "static class Kind { static String mark() { return \"SHA-384\"; } }",
                "unknown",
            ),
            // One value, either way.
            (
                field,
                "SEAL",
                "static final String SEAL = \"SHA-224\";",
                "SHA-224",
            ),
            // Nothing is inherited.
            (
                field,
                "SEAL",
                "private static final String SEAL = \"SHA-384\";",
                "SHA-224",
            ),
            (
                field,
                "SEAL",
                "static final String OTHER = \"SHA-384\";",
                "SHA-224",
            ),
            (
                kind,
                "Kind.SEAL",
                "private static class Kind { }",
                "SHA-224",
            ),
            (
                kind,
                "Kind.mark()",
                "private static class Kind { }",
                "SHA-224",
            ),
        ] {
            let base = format!("class Base {{ {inherited} }}");
            let source = inner(outer, name);
            let apart = [
                ("docks/Dock.java", source.as_str()),
                (
                    "docks/Base.java",
                    &format!("package org.harborline.docks;\n{base}"),
                ),
            ];
            assert_eq!(
                read(&apart),
                expected,
                "{name}, from another file: {inherited}"
            );
            let together = [("docks/Dock.java", format!("{source}{base}\n"))];
            let together = [(together[0].0, together[0].1.as_str())];
            assert_eq!(
                read(&together),
                expected,
                "{name}, from this file: {inherited}"
            );
        }
    }

    #[test]
    fn an_anonymous_class_a_local_class_and_an_enum_constant_inherit_too() {
        let tides = (
            "docks/Tides.java",
            "package org.harborline.docks;\n\
             interface Tides { String SEAL = \"SHA-384\"; }",
        );
        let call = "Object seal() throws Exception { return MessageDigest.getInstance(SEAL); }";
        let around = "static final String SEAL = \"SHA-224\";";
        for (members, expected) in [
            (format!("Object one = new Tides() {{ {call} }};"), "SHA-384"),
            (
                format!("{around} Object one = new Tides() {{ {call} }};"),
                "unknown",
            ),
            (
                format!("{around} Object one = new Runnable() {{ {call} }};"),
                "SHA-224",
            ),
            (
                format!("void one() {{ class Near implements Tides {{ {call} }} }}"),
                "SHA-384",
            ),
            (
                format!(
                    "void one() {{ String SEAL = \"MD5\"; class Near implements Tides {{ {call} }} }}"
                ),
                "unknown",
            ),
            (
                format!(
                    "void one() {{ String SEAL = \"SHA-384\"; class Near implements Tides {{ {call} }} }}"
                ),
                "SHA-384",
            ),
            (
                format!(
                    "void one() {{ interface Tides {{ String SEAL = \"MD5\"; }} class Near implements Tides {{ {call} }} }}"
                ),
                "MD5",
            ),
            (
                format!("enum Quay implements Tides {{ ONE {{ {call} }}; }}"),
                "SHA-384",
            ),
            (
                format!("enum Quay {{ ONE {{ {call} }}; {around} }}"),
                "SHA-224",
            ),
            (
                format!("void one(String SEAL) {{ class Near implements Tides {{ {call} }} }}"),
                "unknown",
            ),
            // The component of a record is a field of it.
            (
                format!("record Quay(String SEAL) implements Tides {{ {call} }}"),
                "unknown",
            ),
        ] {
            let source = format!(
                "package org.harborline.docks;\nimport java.security.MessageDigest;\n\
                 class Dock {{ {members} }}"
            );
            assert_eq!(
                read(&[("docks/Dock.java", &source), tides]),
                expected,
                "{members}"
            );
        }
    }

    #[test]
    fn a_variable_with_the_name_of_a_class_hides_it() {
        let marks = "import org.harborline.marks.Marks;";
        for (header, member, expected) in [
            ("", "", "SHA-384"),
            ("", "Dock Marks;", "unknown"),
            ("implements Tides", "", "unknown"),
        ] {
            let tides = (
                "docks/Tides.java",
                "package org.harborline.docks;\ninterface Tides { Object Marks = null; }",
            );
            assert_eq!(
                dock_reads(marks, header, member, "Marks.SEAL", &[MARKS, tides]),
                expected,
                "{header} {member}"
            );
        }
    }

    #[test]
    fn a_constant_beside_a_value_not_shown_is_a_default() {
        let marks = "import org.harborline.marks.Marks;";
        for (name, expected) in [
            ("old ? \"MD5\" : Marks.SEAL", "MD5 SHA-384"),
            ("old ? Marks.LOST : Marks.SEAL", "SHA-384?"),
            ("old ? Marks.SEAL : Marks.Old.SEAL", "SHA-384 SHA-1"),
            ("held", "SHA-384"),
            ("pick()", "SHA-384 SHA-1"),
        ] {
            let members = "boolean old; private final String held = Marks.SEAL;\n\
                           private String pick() { return old ? Marks.SEAL : Marks.Old.SEAL; }";
            assert_eq!(
                dock_reads(marks, "", members, name, &[MARKS]),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn a_limit_passed_with_other_files_gives_what_this_file_gives() {
        let marks = "import org.harborline.marks.Marks;";
        let members = "int size;";
        let choice = |count: usize, last: &str| {
            let names = [
                "MD2", "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-256",
            ];
            let own = names.iter().take(count).enumerate();
            own.map(|(index, name)| format!("size == {index} ? \"{name}\" : "))
                .chain([last.to_owned()])
                .collect::<String>()
        };
        // Seven names of its own and one of another file make eight.
        let eight = dock_reads(
            marks,
            "",
            members,
            &choice(7, "Marks.LONG"),
            &[(
                MARKS.0,
                "package org.harborline.marks;\n\
             public class Marks { public static final String LONG = \"SHA3-512\"; }",
            )],
        );
        assert_eq!(eight.split(' ').count(), 8);
        assert!(!eight.contains('?'), "{eight}");
        // One more is left out, and the eight stay as defaults.
        let nine = dock_reads(
            marks,
            "",
            members,
            &choice(8, "Marks.LONG"),
            &[(
                MARKS.0,
                "package org.harborline.marks;\n\
             public class Marks { public static final String LONG = \"SHA3-512\"; }",
            )],
        );
        assert_eq!(nine.matches('?').count(), 8, "{nine}");
        assert!(!nine.contains("SHA3-512"), "{nine}");
    }

    #[test]
    fn a_chain_of_names_counts_across_files() {
        // `own` names in the file, then `more` constants of others.
        for (own, more, expected) in [
            (4, 4, "MD5"),
            (4, 5, "unknown"),
            (0, 8, "MD5"),
            (0, 9, "unknown"),
        ] {
            // Each constant is declared with the next, and the last with `end`.
            let chain = |letter: char, count: usize, end: &str| {
                (0..count)
                    .map(|index| {
                        let next = if index + 1 == count {
                            end.to_owned()
                        } else {
                            format!("{letter}{}", index + 1)
                        };
                        format!("static final String {letter}{index} = {next};")
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            let members = chain('A', own, "Buoy.B0");
            let fields = chain('B', more, "\"MD5\"");
            let buoy = format!("package org.harborline.docks;\nclass Buoy {{ {fields} }}");
            let name = if own == 0 { "Buoy.B0" } else { "A0" };
            assert_eq!(
                dock_reads("", "", &members, name, &[("docks/Buoy.java", &buoy)]),
                expected,
                "{own} and {more}"
            );
        }
    }

    #[test]
    fn protocols_keys_and_curves_are_read_from_other_files() {
        let names = (
            "docks/Names.java",
            "package org.harborline.docks;\nclass Names {\n\
             static final String TLS = \"TLSv1.1\", KEY = \"AES\", CURVE = \"secp256r1\", EC = \"EC\"; }",
        );
        for (call, expected) in [
            ("javax.net.ssl.SSLContext.getInstance(Names.TLS)", "TLS 1.1"),
            (
                "new javax.crypto.spec.SecretKeySpec(bytes, Names.KEY)",
                "AES",
            ),
            (
                "new java.security.spec.ECGenParameterSpec(Names.CURVE)",
                "EC-secp256r1",
            ),
            // The curve has two values, so it is not read.
            (
                "new java.security.spec.ECGenParameterSpec(old ? Names.CURVE : \"secp384r1\")",
                "EC",
            ),
        ] {
            let source = format!(
                "package org.harborline.docks;\nclass Dock {{ byte[] bytes; boolean old;\n\
                 Object make() throws Exception {{ return {call}; }} }}"
            );
            assert_eq!(
                read(&[("docks/Dock.java", &source), names]),
                expected,
                "{call}"
            );
        }
        // The spec joins the generator that takes it.
        let generator = "package org.harborline.docks;\nimport java.security.*;\n\
             import java.security.spec.*;\nclass Dock { Object make() throws Exception {\n\
             KeyPairGenerator pairs = KeyPairGenerator.getInstance(Names.EC);\n\
             pairs.initialize(new ECGenParameterSpec(Names.CURVE)); return pairs; } }";
        assert_eq!(
            read(&[("docks/Dock.java", generator), names]),
            "EC-secp256r1"
        );
    }

    #[test]
    fn a_size_is_not_read_when_a_nested_class_inherits_its_name() {
        for (inherited, expected) in [
            ("int OTHER = 4096;", "RSA-2048"),
            ("int SIZE = 4096;", "RSA"),
        ] {
            let source = "package org.harborline.docks;\nimport java.security.*;\n\
                 class Dock { static final int SIZE = 2048;\n\
                 static class Inner implements Base { Object make() throws Exception {\n\
                 KeyPairGenerator pairs = KeyPairGenerator.getInstance(\"RSA\");\n\
                 pairs.initialize(SIZE); return pairs; } } }";
            let base = format!("package org.harborline.docks;\ninterface Base {{ {inherited} }}");
            assert_eq!(
                read(&[("docks/Dock.java", source), ("docks/Base.java", &base)]),
                expected
            );
        }
    }

    /// A file with the classes `Quay1` to `Quay65`, each of which extends the
    /// next, and the last with `members`. From a class that extends `Quay1`,
    /// that is one step more than is followed.
    fn quays(members: &str) -> String {
        let quays = (1..65)
            .map(|step| format!("class Quay{step} extends Quay{} {{ }}", step + 1))
            .collect::<Vec<_>>()
            .join("\n");
        format!("package org.harborline.docks;\n{quays}\nclass Quay65 {{ {members} }}")
    }

    #[test]
    fn past_the_most_supertypes_a_name_is_read_as_its_file_shows_it() {
        let kind = "static final String SEAL = \"MD5\";\n\
                    static class Kind { static String mark() { return \"MD5\"; } }";
        let hidden = quays("static final String SEAL = \"SHA-1\"; static class Kind { }");
        let bare = quays("");
        for name in ["SEAL", "Kind.mark()", "Dock.SEAL"] {
            let source = inner(kind, name);
            let source = |base: &str| source.replace("extends Base", &format!("extends {base}"));
            for (base, quays, expected) in [
                ("Quay2", &bare, "MD5"),
                ("Quay1", &bare, "MD5"),
                ("Quay1", &hidden, "MD5"),
                // One step less, and the inherited one is seen.
                (
                    "Quay2",
                    &hidden,
                    if name == "Dock.SEAL" {
                        "MD5"
                    } else {
                        "unknown"
                    },
                ),
            ] {
                assert_eq!(
                    read(&[
                        ("docks/Dock.java", &source(base)),
                        ("docks/Quays.java", quays)
                    ]),
                    expected,
                    "{name} in a class that extends {base}"
                );
            }
        }
        // A constant of another file is not read then.
        let dock = dock(
            "import org.harborline.marks.Marks;",
            "extends Quay1",
            "",
            "Marks.SEAL",
        );
        assert_eq!(
            read(&[
                ("docks/Dock.java", &dock),
                MARKS,
                ("docks/Quays.java", &bare)
            ]),
            "unknown"
        );
    }

    #[test]
    fn an_inherited_field_is_read_only_when_it_is_final() {
        let set = "Heir() { SEAL = \"MD5\"; }";
        for (field, members, name, expected) in [
            ("protected String SEAL = \"SHA-1\";", set, "SEAL", "unknown"),
            ("String SEAL = \"SHA-1\";", "", "SEAL", "unknown"),
            (
                "static String SEAL = \"SHA-1\";",
                "static { SEAL = \"MD5\"; }",
                "SEAL",
                "unknown",
            ),
            (
                "static String SEAL = \"SHA-1\";",
                "static { Heir.SEAL = \"MD5\"; }",
                "Heir.SEAL",
                "unknown",
            ),
            ("static final String SEAL = \"SHA-1\";", "", "SEAL", "SHA-1"),
            (
                "static final String SEAL = \"SHA-1\";",
                "",
                "Heir.SEAL",
                "SHA-1",
            ),
            ("final String SEAL = \"SHA-1\";", "", "SEAL", "SHA-1"),
            ("final String SEAL = \"SHA-1\";", "", "Heir.SEAL", "unknown"),
            // One of its own is read with what its own class gives it.
            (
                "",
                "private String SEAL = \"SHA-1\"; void set() { SEAL = \"MD5\"; }",
                "SEAL",
                "SHA-1 MD5",
            ),
        ] {
            let source = format!(
                "package org.harborline.docks;\nclass Dock {{ {field} }}\n\
                 class Heir extends Dock {{ {members}\n\
                 Object seal() throws Exception {{\n\
                 return java.security.MessageDigest.getInstance({name}); }} }}"
            );
            assert_eq!(
                read(&[("docks/Dock.java", &source)]),
                expected,
                "{field} {members} {name}"
            );
        }
    }

    #[test]
    fn a_class_made_on_an_object_inherits_what_cannot_be_seen() {
        let call = "Object seal() throws Exception { return MessageDigest.getInstance(SEAL); }";
        let own = "static final String SEAL = \"SHA-384\";";
        for (made, expected) in [
            (format!("new Kind() {{ {call} }}"), "SHA-1"),
            (format!("pier.new Kind() {{ {call} }}"), "unknown"),
            (format!("this.pier.new Kind() {{ {call} }}"), "unknown"),
            (format!("pier.new Kind() {{ {own} {call} }}"), "SHA-384"),
        ] {
            let source = format!(
                "package org.harborline.docks;\nimport java.security.MessageDigest;\n\
                 class Dock {{ static final String SEAL = \"SHA-1\"; Pier pier; Object kind = {made}; }}"
            );
            let pier = (
                "docks/Pier.java",
                "package org.harborline.docks;\n\
                 class Pier { class Kind { static final String SEAL = \"MD5\"; } }",
            );
            assert_eq!(
                read(&[("docks/Dock.java", &source), pier]),
                expected,
                "{made}"
            );
        }
    }

    #[test]
    fn a_copy_in_a_file_left_out_does_not_count() {
        let analyzer = Analyzer::new().unwrap();
        let class_files = ClassFiles::default();
        let source = dock("import org.harborline.marks.Marks;", "", "", "Marks.SEAL");
        let path = Path::new("docks/Dock.java");
        let scan = |path: &Path, source: &str| {
            analyzer
                .scan(path, source.as_bytes(), &class_files)
                .unwrap()
        };
        let first = scan(path, &source);
        let marks = scan(Path::new(MARKS.0), MARKS.1).declarations;
        let left_out = |path: &str, seal: &str| {
            let copy = MARKS.1.replace("SHA-384", seal);
            let read = || Ok(copy.into_bytes());
            analyzer
                .declarations(Path::new(path), &first.sought, read)
                .unwrap()
        };
        let old = left_out("old/Marks.java", "MD5");
        let older = left_out("older/Marks.java", "MD2");

        for (files, expected) in [
            (vec![marks.clone(), old.clone()], "SHA-384"),
            (vec![old.clone(), marks], "SHA-384"),
            (vec![old.clone()], "MD5"),
            (vec![old, older], "unknown"),
        ] {
            let mut index = DeclarationIndex::default();
            for file in files {
                index.add([file]);
            }
            let scan = analyzer
                .rescan(path, source.as_bytes(), &class_files, &index)
                .unwrap();
            assert_eq!(scan.findings[0].variant_name(), expected);
        }
    }

    #[test]
    fn a_method_is_read_only_from_the_class_its_call_names() {
        let kind = "static class Kind { static String mark() { return \"MD5\"; } }";
        let base = "class Base { static String mark() { return \"SHA-1\"; } }";
        let quays = quays("");
        let call = |name: &str| {
            format!(
                "Object seal() throws Exception {{ return MessageDigest.getInstance({name}); }}"
            )
        };
        for (case, classes, expected) in [
            (
                "a class of the file that inherits its method",
                format!(
                    "class Dock {{ {kind} static class Other extends Base {{ }} {} }}",
                    call("Other.mark()")
                ),
                "unknown",
            ),
            (
                "a class of another file, past the most supertypes",
                format!(
                    "class Dock extends Quay1 {{ {kind} {} }}",
                    call("Base.mark()")
                ),
                "unknown",
            ),
            (
                "a class of the file, inherited through another file",
                format!(
                    "class Pier {{ {kind} }} class Dock extends Hoist {{ {} }}",
                    call("Kind.mark()")
                ),
                "MD5",
            ),
            (
                "a class around one whose supertype cannot be seen",
                format!(
                    "class Dock {{ {kind} Pier pier; Object made = pier.new Hull() {{ {} }}; }}",
                    call("Kind.mark()")
                ),
                "unknown",
            ),
        ] {
            let source = format!(
                "package org.harborline.docks;\nimport java.security.MessageDigest;\n{classes}"
            );
            let base = format!("package org.harborline.docks;\n{base}");
            assert_eq!(
                read(&[
                    ("docks/Dock.java", &source),
                    ("docks/Base.java", &base),
                    ("docks/Quays.java", &quays),
                    (
                        "docks/Hoist.java",
                        "package org.harborline.docks;\nclass Hoist extends Pier { }"
                    ),
                ]),
                expected,
                "{case}"
            );
        }
    }

    #[test]
    fn a_file_left_out_still_gives_the_classes_no_scanned_file_has() {
        let analyzer = Analyzer::new().unwrap();
        let class_files = ClassFiles::default();
        let path = Path::new("docks/Dock.java");
        // The types of a file come in no fixed order, so there are several.
        let others = (0..16)
            .map(|other| format!("class Marks{other} {{ static final String SEAL = \"MD5\"; }}"))
            .collect::<Vec<_>>()
            .join("\n");
        let copy = format!(
            "package org.harborline.docks;\n\
             class Marks {{ static final String SEAL = \"MD2\"; }}\n{others}"
        );
        let marks = "package org.harborline.docks;\n\
                     class Marks { static final String SEAL = \"SHA-384\"; }";
        let marks = analyzer
            .scan(
                Path::new("docks/Marks.java"),
                marks.as_bytes(),
                &class_files,
            )
            .unwrap()
            .declarations;
        let names = (0..16).map(|other| (format!("Marks{other}.SEAL"), "MD5"));
        for (name, expected) in names.chain([("Marks.SEAL".to_owned(), "SHA-384")]) {
            let source = dock("", "", "", &name);
            let first = analyzer
                .scan(path, source.as_bytes(), &class_files)
                .unwrap();
            let read = || Ok(copy.clone().into_bytes());
            let old = analyzer
                .declarations(Path::new("old/Marks.java"), &first.sought, read)
                .unwrap();
            let mut index = DeclarationIndex::default();
            index.add([marks.clone()]);
            index.add([old]);
            let scan = analyzer
                .rescan(path, source.as_bytes(), &class_files, &index)
                .unwrap();
            assert_eq!(scan.findings[0].variant_name(), expected, "{name}");
        }
    }

    #[test]
    fn a_method_of_a_class_is_not_read_when_a_variable_has_its_name() {
        let kind = "static class Kind { static String mark() { return \"MD5\"; } }";
        for (inherited, expected) in [
            ("Object OTHER = null;", "MD5"),
            ("Object Kind = null;", "unknown"),
        ] {
            let base = format!("package org.harborline.docks;\nclass Base {{ {inherited} }}");
            assert_eq!(
                read(&[
                    ("docks/Dock.java", &inner(kind, "Kind.mark()")),
                    ("docks/Base.java", &base)
                ]),
                expected,
                "{inherited}"
            );
        }
    }

    #[test]
    fn a_constant_declared_with_a_name_that_is_not_sure_is_not_read() {
        let marks = |import: &str, header: &str| {
            format!(
                "package org.harborline.docks;\n{import}\n\
                 import static org.harborline.marks.Marks.*;\n\
                 class Tides {header} {{ static final String DEEP = SEAL; }}"
            )
        };
        for (import, header, expected) in [
            ("", "", "SHA-384"),
            ("import static org.lib.Seals.SEAL;", "", "unknown"),
            ("", "extends Quay2", "SHA-384"),
            ("", "extends Quay1", "unknown"),
        ] {
            let tides = marks(import, header);
            assert_eq!(
                dock_reads(
                    "",
                    "",
                    "",
                    "Tides.DEEP",
                    &[
                        ("docks/Tides.java", &tides),
                        MARKS,
                        ("docks/Quays.java", &quays(""))
                    ]
                ),
                expected,
                "{import} {header}"
            );
        }
    }

    #[test]
    fn any_number_of_constants_can_be_declared_with_names() {
        let count = 100;
        let list =
            |line: &dyn Fn(usize) -> String| (0..count).map(line).collect::<Vec<_>>().join("\n");
        let calls = list(&|index| {
            format!(
                "Object c{index}() throws Exception {{ return java.security.MessageDigest.getInstance(Tide{index}.SEAL); }}"
            )
        });
        let classes = list(&|index| {
            format!(
                "class Tide{index} {{ static final String SEAL = org.harborline.marks.Marks.SEAL; }}"
            )
        });
        let dock = format!("package org.harborline.docks;\nclass Dock {{ {calls} }}");
        let tides = format!("package org.harborline.docks;\n{classes}");
        let read = read(&[
            ("docks/Dock.java", &dock),
            ("docks/Tides.java", &tides),
            MARKS,
        ]);
        assert_eq!(read, ["SHA-384"; 100].join(" "));
    }

    #[test]
    fn a_local_hides_an_inherited_constant() {
        let source = "package org.harborline.docks;\nclass Dock extends Tides {\n\
             Object seal() throws Exception { String SEAL = \"MD5\";\n\
             return java.security.MessageDigest.getInstance(SEAL); } }";
        let tides = (
            "docks/Tides.java",
            "package org.harborline.docks;\nclass Tides { static final String SEAL = \"SHA-384\"; }",
        );
        assert_eq!(read(&[("docks/Dock.java", source), tides]), "MD5");
    }

    #[test]
    fn a_constant_declared_with_a_local_is_not_taken_for_the_field_it_hides() {
        // Java uses MD5: `Near` inherits it, and `held` is the local there.
        let source = "package org.harborline.docks;\nclass Dock {\n\
             static final String held = \"SHA-384\", SEAL = \"SHA-384\";\n\
             void one() { final String held = \"MD5\";\n\
             class Kind { static final String SEAL = held; }\n\
             class Near extends Kind { Object seal() throws Exception {\n\
             return java.security.MessageDigest.getInstance(SEAL); } } } }";
        assert_eq!(read(&[("docks/Dock.java", source)]), "unknown");
    }

    #[test]
    fn a_file_with_no_class_around_its_methods_reads_names_too() {
        for (local, expected) in [("String SEAL = \"MD5\";", "MD5"), ("", "SHA-384")] {
            let source = format!(
                "import static org.harborline.marks.Marks.*;\n\
                 Object seal() throws Exception {{ {local}\n\
                 return java.security.MessageDigest.getInstance(SEAL); }}"
            );
            assert_eq!(read(&[("Dock.java", &source), MARKS]), expected, "{local}");
        }
    }

    #[test]
    fn a_copy_of_a_class_without_the_constant_leaves_it_unread() {
        let import = "import org.harborline.marks.Marks;";
        for (name, copy, expected) in [
            (
                "Marks.SEAL",
                "static final String SEAL = \"SHA-384\";",
                "SHA-384",
            ),
            (
                "Marks.SEAL",
                "private static final String SEAL = \"SHA-384\";",
                "unknown",
            ),
            ("Marks.SEAL", "", "unknown"),
            (
                "Marks.Old.SEAL",
                "static class Old { static final String SEAL = \"SHA-1\"; }",
                "SHA-1",
            ),
            (
                "Marks.Old.SEAL",
                "private static class Old { static final String SEAL = \"SHA-1\"; }",
                "unknown",
            ),
            ("Marks.Old.SEAL", "", "unknown"),
        ] {
            let copy = format!("package org.harborline.marks;\npublic class Marks {{ {copy} }}");
            let files = [MARKS, ("copy/Marks.java", copy.as_str())];
            assert_eq!(
                dock_reads(import, "", "", name, &files),
                expected,
                "{name}, {copy}"
            );
        }
    }

    #[test]
    fn imports_are_told_apart_by_what_they_bring_in() {
        let names = (
            "marks/Names.java",
            "package org.harborline.marks;\npublic class Names { public static final int Tides = 1; }",
        );
        let tides = (
            "docks/Tides.java",
            "package org.harborline.docks;\nclass Tides { static final String SEAL = \"MD5\"; }",
        );
        let suite = (
            "docks/Suite.java",
            "package org.harborline.docks;\nenum Suite { SEAL }",
        );
        for (imports, header, name, expected) in [
            // One of another name says nothing.
            (
                "import static org.lib.Seals.OTHER;\nimport static org.harborline.marks.Marks.SEAL;",
                "",
                "SEAL",
                "SHA-384",
            ),
            // `Old` is a class that is not in the tree.
            (
                "import static org.lib.Seals.Old;\nimport org.harborline.marks.Marks.*;",
                "",
                "Old.SEAL",
                "unknown",
            ),
            // The import brings in a field, so the class is the package's.
            (
                "import static org.harborline.marks.Names.Tides;",
                "extends Tides",
                "SEAL",
                "MD5",
            ),
            // An enum constant is a field too.
            (
                "import static org.harborline.docks.Suite.*;\nimport static org.harborline.marks.Marks.*;",
                "",
                "SEAL",
                "unknown",
            ),
            // One supertype outside the tree, and one in it.
            (
                "import org.lib.Lost;",
                "extends Lost implements Tides",
                "SEAL",
                "MD5",
            ),
        ] {
            assert_eq!(
                dock_reads(imports, header, "", name, &[MARKS, names, tides, suite]),
                expected,
                "{imports} {header}"
            );
        }
    }

    #[test]
    fn a_class_of_this_file_is_found_by_every_name_it_has() {
        let own = "private static class Kind { static final String SEAL = \"MD5\"; }";
        for name in [
            "Kind.SEAL",
            "Dock.Kind.SEAL",
            "org.harborline.docks.Dock.Kind.SEAL",
        ] {
            assert_eq!(dock_reads("", "", own, name, &[]), "MD5", "{name}");
        }
        // It comes before one that an import with `.*` brings in.
        let source = dock("import org.harborline.marks.*;", "", "", "Marks.SEAL")
            + "class Marks { static final String SEAL = \"MD5\"; }";
        assert_eq!(read(&[("docks/Dock.java", &source), MARKS]), "MD5");
        // A `private` one of another file is not seen.
        let marks = (
            "marks/Marks.java",
            "package org.harborline.marks;\npublic class Marks {\n\
             private static class Kind { static final String SEAL = \"MD5\"; } }",
        );
        assert_eq!(
            dock_reads(
                "import org.harborline.marks.*;",
                "",
                "",
                "Marks.Kind.SEAL",
                &[marks]
            ),
            "unknown"
        );
        // A class that is inherited has methods too.
        let source = dock("", "extends Base", "", "Kind.mark()")
            + "class Base { static class Kind { static String mark() { return \"MD5\"; } } }";
        assert_eq!(read(&[("docks/Dock.java", &source)]), "MD5");
    }

    #[test]
    fn a_limit_passed_keeps_a_method_and_a_shared_name_of_this_file() {
        // Seven names, one more that `last` gives, and one of another file.
        let names = [
            "MD2", "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-512", "SHA3-256",
        ];
        let own = "static int size; static final String DEEP = \"SHA3-512\";\n\
                   static class Kind { static String mark() { return \"SHA3-512\"; } }";
        let base = (
            "docks/Base.java",
            "package org.harborline.docks;\nclass Base { static final String DEEP = \"SHA3-512\"; }",
        );
        for last in ["DEEP", "Kind.mark()"] {
            let choice = names
                .iter()
                .enumerate()
                .map(|(index, name)| format!("size == {index} ? \"{name}\" : "))
                .collect::<Vec<_>>()
                .join(" ");
            let choice = format!("{choice} size == 9 ? org.harborline.marks.Marks.SEAL : {last}");
            let read = read(&[("docks/Dock.java", &inner(own, &choice)), base, MARKS]);
            assert_eq!(read.matches('?').count(), 8, "{last}: {read}");
            assert!(read.contains("SHA3-512"), "{last}: {read}");
        }
    }

    /// The names of the constants listed on their own in the first file.
    fn constants(files: Files<'_>) -> Vec<String> {
        scan_first(files)
            .findings
            .iter()
            .filter(|finding| finding.kind == FindingKind::NameConstant)
            .map(shorline_core::Finding::variant_name)
            .collect()
    }

    #[test]
    fn a_constant_that_another_file_reads_is_still_listed() {
        let dock = dock("import org.harborline.marks.Marks;", "", "", "Marks.SEAL");
        assert_eq!(
            constants(&[MARKS, ("docks/Dock.java", &dock)]),
            ["SHA-384", "SHA-1"]
        );
        // One that a call of its own file reads is not, also where the call
        // could mean another constant of the same value.
        let source = inner("static final String SEAL = \"SHA-224\";", "SEAL");
        let base = (
            "docks/Base.java",
            "package org.harborline.docks;\nclass Base { static final String SEAL = \"SHA-224\"; }",
        );
        let own = [("docks/Dock.java", source.as_str()), base];
        assert_eq!(constants(&own), Vec::<String>::new());
        assert_eq!(constants(&[own[1], own[0]]), ["SHA-224"]);
    }

    #[test]
    fn only_a_scan_that_sought_a_type_the_index_gained_is_answered() {
        let analyzer = Analyzer::new().unwrap();
        let class_files = ClassFiles::default();
        let scan = |path: &str, source: &str| {
            analyzer
                .scan(Path::new(path), source.as_bytes(), &class_files)
                .unwrap()
        };
        let source = dock("import org.harborline.marks.Marks;", "", "", "Marks.SEAL");
        let path = Path::new("docks/Dock.java");
        let first = scan("docks/Dock.java", &source);
        let marks = scan(MARKS.0, MARKS.1);
        let mut index = DeclarationIndex::default();

        index.add([first.declarations.clone()]);
        assert!(!index.answers(path, &first.sought), "nothing is known yet");
        index.add([marks.declarations.clone()]);
        assert!(index.answers(path, &first.sought));
        assert!(!index.answers(Path::new(MARKS.0), &marks.sought));
        assert!(
            !index.answers(Path::new(MARKS.0), &first.sought),
            "the type is one of that file"
        );
        // A file added a second time is not new; one after it is.
        let copy = scan("copy/Marks.java", MARKS.1).declarations;
        index.add([marks.declarations.clone()]);
        assert!(!index.answers(path, &first.sought));
        index.add([marks.declarations, copy]);
        assert!(index.answers(path, &first.sought));

        // The class of that name in another package was not sought.
        let mut index = DeclarationIndex::default();
        let other = "package org.harborline.quays;\npublic class Marks { }";
        index.add([scan("quays/Marks.java", other).declarations]);
        assert!(!index.answers(path, &first.sought));

        // A file whose names are its own seeks nothing.
        let source = dock("", "", "static final String SEAL = \"MD5\";", "SEAL");
        assert!(scan("docks/Dock.java", &source).sought.is_empty());
        let source = dock("", "", "", "SEAL");
        assert!(!scan("docks/Dock.java", &source).sought.is_empty());
    }

    #[test]
    fn a_file_left_out_is_parsed_only_when_it_may_declare_what_is_sought() {
        let analyzer = Analyzer::new().unwrap();
        let dock = dock("import org.harborline.marks.Marks;", "", "", "Marks.SEAL");
        let sought = analyzer
            .scan(
                Path::new("docks/Dock.java"),
                dock.as_bytes(),
                &ClassFiles::default(),
            )
            .unwrap()
            .sought;
        let is_read = |path: &str, source: &str, sought: &Sought| {
            analyzer
                .declarations(Path::new(path), sought, || Ok(source.as_bytes().to_vec()))
                .is_some()
        };

        assert!(is_read("marks/Marks.java", "class Marks { }", &sought));
        assert!(is_read("a/B.java", "class B { String SEAL; }", &sought));
        assert!(!is_read("a/B.java", "class B { String SEALED; }", &sought));
        assert!(!is_read(
            "a/B.java",
            "class B { String SEAL; }",
            &Sought::default()
        ));
        let gone = || Err(std::io::ErrorKind::NotFound.into());
        assert_eq!(
            analyzer.declarations(Path::new("marks/Marks.java"), &sought, gone),
            None
        );
    }

    #[test]
    fn types_that_extend_each_other_end_the_search() {
        let source = "package org.harborline.docks;\nimport java.security.MessageDigest;\n\
             class Dock extends Quay { class Kind extends Kind { }\n\
             Object seal() throws Exception { return MessageDigest.getInstance(Kind.SEAL); } }\n\
             class Quay extends Dock { static final String MARK = Pier.MARK; }\n\
             class Pier { static final String MARK = Quay.MARK; }";
        assert_eq!(read(&[("docks/Dock.java", source)]), "unknown");
        let source = source.replace("Kind.SEAL", "MARK");
        assert_eq!(read(&[("docks/Dock.java", &source)]), "unknown");
    }

    #[test]
    fn classes_nested_to_any_depth_do_not_exhaust_the_stack() {
        let depth = 2000;
        let open = (0..depth)
            .map(|level| format!("class C{level} extends Lost{level}.Kind {{"))
            .collect::<Vec<_>>()
            .join(" ");
        let source = format!(
            "package org.harborline.docks;\nclass Dock {{ static final String SEAL = \"MD5\";\n{open}\n\
             Object seal() throws Exception {{\n\
             return java.security.MessageDigest.getInstance(SEAL); }}\n{} }}",
            "}".repeat(depth)
        );
        // Past the most steps, the name is read as this file shows it.
        assert_eq!(read(&[("docks/Dock.java", &source)]), "MD5");
    }

    #[test]
    fn an_import_with_too_many_names_is_not_looked_at() {
        for (names, expected) in [(65, "SHA-384"), (66, "unknown"), (20_000, "unknown")] {
            let long = vec!["a"; names].join(".");
            for import in [format!("{long}.*"), format!("static {long}.*")] {
                let imports = format!("import {import};\nimport org.harborline.marks.*;");
                assert_eq!(
                    dock_reads(&imports, "", "", "Marks.SEAL", &[MARKS]),
                    expected,
                    "{names} names"
                );
                let own = "static final String SEAL = \"MD5\";";
                assert_eq!(dock_reads(&imports, "", own, "SEAL", &[MARKS]), "MD5");
            }
        }
    }

    #[test]
    fn a_long_import_is_not_looked_at() {
        for (length, expected) in [(512, "SHA-384"), (513, "unknown")] {
            let long = "a".repeat(length);
            for import in [format!("{long}.*"), format!("static {long}.*")] {
                let imports = format!("import {import};\nimport org.harborline.marks.*;");
                assert_eq!(
                    dock_reads(&imports, "", "", "Marks.SEAL", &[MARKS]),
                    expected,
                    "{length} bytes"
                );
            }
        }
    }

    #[test]
    fn past_the_most_candidates_a_name_is_read_as_its_file_shows_it() {
        let copy =
            "package org.harborline.docks;\nclass Base { static final String SEAL = \"MD5\"; }";
        let paths: Vec<String> = (0..257).map(|copy| format!("m{copy}/Base.java")).collect();
        let own = "static final String SEAL = \"MD5\";";
        let named = dock("", "", "", "Base.SEAL");
        let inherited = inner(own, "SEAL");
        for (count, source, expected) in [
            (256, &named, "MD5"),
            (257, &named, "unknown"),
            (256, &inherited, "MD5"),
            (257, &inherited, "MD5"),
        ] {
            let mut files = vec![("docks/Dock.java", source.as_str())];
            files.extend(paths.iter().take(count).map(|path| (path.as_str(), copy)));
            assert_eq!(read(&files), expected, "{count} copies");
        }
    }

    /// `count` lines, each `line` with its number for `#`.
    fn lines(count: usize, line: &str) -> String {
        (0..count)
            .map(|number| line.replace('#', &number.to_string()))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// What `ask` gets from the search for the first of `files` at its call,
    /// and the steps it took, of `most` allowed.
    fn asked<T>(
        files: &[String],
        most: usize,
        ask: impl FnOnce(&Search<'_>, usize) -> Answer<T>,
    ) -> (Answer<T>, usize) {
        let analyzer = Analyzer::new().unwrap();
        let class_files = ClassFiles::default();
        let declared: Vec<Declarations> = files
            .iter()
            .enumerate()
            .map(|(number, source)| {
                let path = format!("docks/F{number}.java");
                let scan = analyzer.scan(Path::new(&path), source.as_bytes(), &class_files);
                scan.unwrap().declarations
            })
            .collect();
        let mut index = DeclarationIndex::default();
        index.add(declared.iter().cloned());
        let mut search = Search::new(&declared[0], &index, 0);
        search.most_steps = most;
        let place = files[0].find("getInstance(").unwrap();
        let answer = ask(&search, place);
        let steps = search.state.borrow().steps;
        (answer, steps)
    }

    /// The answer for `path` where the first of `files` hands it to a call, and
    /// the steps it took, of `most` allowed.
    fn searched(files: &[String], path: &str, most: usize) -> (Answer<Meant>, usize) {
        asked(files, most, |search, place| match path.rsplit_once('.') {
            None => search.field(path, place, None),
            Some((types, name)) => {
                let types: Vec<String> = types.split('.').map(str::to_owned).collect();
                search.field_of(&types, name, place, None)
            }
        })
    }

    /// Checks that a search for `path` takes `each` more steps for each one
    /// more that `grown` is given, and that it says so wherever its steps run
    /// out.
    fn check_steps(case: &str, path: &str, each: usize, grown: impl Fn(usize) -> Vec<String>) {
        let steps = |count| {
            let (answer, steps) = searched(&grown(count), path, usize::MAX);
            assert!(
                matches!(&answer, Answer::Sure(Meant::Text { text, .. }) if **text == *"MD5"),
                "{case}: {answer:?}"
            );
            steps
        };
        let needed = steps(3);
        assert_eq!(steps(13) - needed, 10 * each, "{case}");
        let files = grown(3);
        for most in 0..needed {
            let (answer, _) = searched(&files, path, most);
            assert_eq!(answer, Answer::Cut, "{case}: {most} of {needed} steps");
        }
        assert_ne!(searched(&files, path, needed).0, Answer::Cut, "{case}");
    }

    const PACKAGE: &str = "package org.harborline.docks;\n";

    /// A file with a class `Dock` that calls, with `before` and `after` around
    /// the method.
    fn caller(imports: &str, header: &str, before: &str, after: &str) -> String {
        format!(
            "{PACKAGE}{imports}\nclass Dock {header} {{ {before}\n\
             Object seal() throws Exception {{\n\
             return java.security.MessageDigest.getInstance(NAME); }} {after} }}"
        )
    }

    /// `first` and `count` files with a class `Marks` that has a constant, and
    /// a nested class that has one.
    fn with_marks(first: String, count: usize) -> Vec<String> {
        const SEAL: &str = "static final String SEAL = \"MD5\";";
        let marks = format!("{PACKAGE}class Marks {{ {SEAL} static class Kind {{ {SEAL} }} }}");
        let mut files = vec![first];
        files.extend(std::iter::repeat_n(marks, count));
        files
    }

    #[test]
    fn what_a_file_has_around_a_call_counts_as_steps() {
        let nested = |count: usize| ("class C {".repeat(count), "}".repeat(count));
        check_steps("classes that end before", "Marks.SEAL", 1, |count| {
            let (open, close) = nested(count);
            with_marks(caller("", "", &(open + &close), ""), 1)
        });
        // Each is gone through for a variable called `Marks` and for a type.
        check_steps("classes around", "Marks.SEAL", 2, |count| {
            let (open, close) = nested(count);
            with_marks(caller("", "", &open, &close), 1)
        });
        // Each is looked at in the class and again around it.
        check_steps("types inside methods", "Marks.SEAL", 2, |count| {
            let locals = lines(count, "void work#() { class Marks { } }");
            with_marks(caller("", "", &locals, ""), 1)
        });
        check_steps("imports of a package", "Marks.SEAL", 1, |count| {
            with_marks(caller(&lines(count, "import q#.*;"), "", "", ""), 1)
        });
        check_steps("dots of an import", "Marks.SEAL", 1, |count| {
            let long = format!("import a{}.*;", ".a".repeat(count));
            with_marks(caller(&long, "", "", ""), 1)
        });
    }

    #[test]
    fn what_other_files_have_counts_as_steps() {
        // Each is found, and its field is.
        check_steps("copies of a class", "Marks.SEAL", 2, |count| {
            with_marks(caller("", "", "", ""), count)
        });
        // Each is found, its member type is looked for and found, and the
        // field of that is.
        check_steps("copies around a class", "Marks.Kind.SEAL", 4, |count| {
            with_marks(caller("", "", "", ""), count)
        });
        check_steps("member types of a name", "Quay.Kind.SEAL", 2, |count| {
            let kind = "static class Kind { static final String SEAL = \"MD5\"; }";
            let quay = format!("{PACKAGE}class Quay {{ {} }}", lines(count, kind));
            vec![caller("", "", "", ""), quay]
        });
        // Each is found, counts as a supertype, and is asked for the field.
        check_steps("copies of a supertype", "SEAL", 3, |count| {
            with_marks(caller("", "extends Marks", "", ""), count)
        });
        let implementing = |count: usize| {
            let header = format!("extends Marks implements {} Last", lines(count, "I#,"));
            let mut files = with_marks(caller("", &header, "", ""), 1);
            files.push(format!("{PACKAGE}{}", lines(count, "interface I# { }")));
            files
        };
        // Each is a name to look up, around the class and in the package. It
        // is found, counts as a supertype, and is asked for the field.
        check_steps("supertypes", "SEAL", 6, implementing);
        // The same, and each is asked for a variable `Kind` and for a type.
        check_steps("supertypes of a type", "Kind.SEAL", 7, implementing);
    }

    #[test]
    fn the_class_of_a_method_is_not_told_when_the_steps_run_out() {
        let kind = "static class Kind { }";
        let base = |field: &str| format!("{PACKAGE}class Base {{ {field} }}");
        let ask = |search: &Search<'_>, place: usize| search.own_type("Kind", place, None);
        for (field, is_sure) in [("Object OTHER;", true), ("Object Kind;", false)] {
            let files = [caller("", "extends Base", kind, ""), base(field)];
            let (answer, needed) = asked(&files, usize::MAX, ask);
            assert_eq!(matches!(answer, Answer::Sure(_)), is_sure, "{field}");
            assert_ne!(answer, Answer::Cut, "{field}");
            assert_eq!(asked(&files, needed, ask).0, answer, "{field}");
            for most in 0..needed {
                let (answer, _) = asked(&files, most, ask);
                assert_eq!(answer, Answer::Cut, "{field} {most} of {needed} steps");
            }
        }
    }

    #[test]
    fn the_class_of_a_method_is_not_told_past_a_limit() {
        let long = "x".repeat(600);
        let files = [caller("", "", &format!("static class {long} {{ }}"), "")];
        let ask = |search: &Search<'_>, place: usize| search.own_type(&long, place, None);
        assert_eq!(asked(&files, usize::MAX, ask).0, Answer::Cut);

        let ask = |search: &Search<'_>, place: usize| search.own_type("Kind", place, None);
        for (count, is_cut) in [(255, false), (257, true)] {
            let kinds = lines(count, "static class Kind { }");
            let files = [
                caller("", "extends Base", "", ""),
                format!("{PACKAGE}class Base {{ {kinds} }}"),
            ];
            let (answer, _) = asked(&files, usize::MAX, ask);
            assert_eq!(answer == Answer::Cut, is_cut, "{count}: {answer:?}");
        }
    }

    #[test]
    fn a_file_may_take_steps_in_proportion_to_its_size() {
        let (own, index) = (Declarations::default(), DeclarationIndex::default());
        let most = |size: usize| Search::new(&own, &index, size).most_steps;
        assert_eq!((most(0), most(5_000)), (1_000, 3_500));

        let package = "package org.harborline.docks;\n";
        let named = |copies: usize, count: usize| {
            let source = format!(
                "{package}import java.security.MessageDigest;\n\
                 class Dock {{ static final String OWN = \"SHA-1\";\n{}\n\
                 Object last() throws Exception {{ return MessageDigest.getInstance(OWN); }} }}",
                lines(
                    count,
                    "Object seal#() throws Exception { return MessageDigest.getInstance(Marks.SEAL#); }"
                )
            );
            let seals = lines(count, "static final String SEAL# = \"MD5\";");
            let marks = format!("class Marks {{ {seals} }}\n");
            let others = format!("{package}{}", marks.repeat(copies));
            calls(&[("docks/Dock.java", &source), ("docks/Marks.java", &others)])
                .into_iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>()
        };
        // One call after the other goes through all the copies, until the
        // steps run out. What the file itself shows is read all the same.
        let slow = named(250, 40);
        assert_eq!((slow[0].as_str(), slow[39].as_str()), ("MD5", "unknown"));
        assert_eq!(slow[40], "SHA-1");
        // Many calls that take a few steps each are all read.
        let long = named(1, 2000);
        assert_eq!(long.iter().filter(|name| *name == "MD5").count(), 2000);
    }

    #[test]
    fn a_name_used_again_takes_hardly_any_steps() {
        let imports = lines(4, "import static org.harborline.a.b.c.d.Marks#.*;");
        let marks = (
            "marks/Marks0.java",
            "package org.harborline.a.b.c.d;\n\
             public class Marks0 { public static final String S = \"RSA\"; }",
        );
        for (name, before) in [
            ("S", ""),
            ("Marks0.S", ""),
            ("Marks0.S", "void work() { class Quay { } }"),
        ] {
            let source = format!(
                "package org.harborline.docks;\nimport javax.crypto.Cipher;\n\
                 import org.harborline.a.b.c.d.*;\n{imports}\n\
                 class Dock {{ {before} void seal() throws Exception {{\n{} }} }}",
                format!("Cipher.getInstance({name});\n").repeat(1000)
            );
            let named = calls(&[("docks/Dock.java", &source), marks]);
            assert_eq!(named.len(), 1000, "{name} {before}");
            assert!(
                named.iter().all(|(name, _)| name == "RSA"),
                "{name} {before}"
            );
        }
    }

    #[test]
    fn a_name_used_again_is_read_where_it_stands() {
        let source = "package org.harborline.docks;\n\
             import java.security.MessageDigest;\n\
             import org.harborline.marks.Marks;\n\
             class Dock extends Marks {\n\
             void field() throws Exception { MessageDigest.getInstance(SEAL); }\n\
             void local() throws Exception {\n\
             String SEAL = \"MD5\"; MessageDigest.getInstance(SEAL); }\n\
             static class Inner { static final String SEAL = \"SHA-512\";\n\
             void field() throws Exception { MessageDigest.getInstance(SEAL); } }\n\
             static class Other extends Marks.Old {\n\
             void field() throws Exception { MessageDigest.getInstance(SEAL); } }\n\
             void type() throws Exception { MessageDigest.getInstance(Marks.SEAL); }\n\
             void localType() throws Exception {\n\
             class Marks { static final String SEAL = \"SHA-1\"; }\n\
             MessageDigest.getInstance(Marks.SEAL); }\n\
             void typeAgain() throws Exception { MessageDigest.getInstance(Marks.SEAL); }\n\
             }";
        // In `Other`, the name fits the constants of both supertypes.
        assert_eq!(
            read(&[("docks/Dock.java", source), MARKS]),
            "SHA-384 MD5 SHA-512 unknown SHA-384 SHA-1 SHA-384"
        );
    }

    #[test]
    fn a_name_past_the_limit_is_read_as_its_own_file_shows_it() {
        // `~` stands for the letters that make the name as long as it says.
        for (imports, header, name, class) in [
            ("import org.harborline.marks.*;", "", "Marks.~", "Marks"),
            (
                "import org.harborline.marks.*;",
                "extends Marks",
                "~",
                "Marks",
            ),
            ("import org.harborline.marks.*;", "", "~.S", "~"),
            ("import org.harborline.marks.*;", "extends ~", "S", "~"),
            ("", "extends org.harborline.marks.~", "S", "~"),
        ] {
            for (length, expected) in [(512, "SHA-384"), (513, "unknown")] {
                let long = [name, header.trim_start_matches("extends ")]
                    .into_iter()
                    .find(|written| written.contains('~'))
                    .unwrap();
                let letters = "x".repeat(length - (long.len() - 1));
                let full = |text: &str| text.replace('~', &letters);
                let field = if name.ends_with('~') { "~" } else { "S" };
                let marks = full(&format!(
                    "package org.harborline.marks;\n\
                     public class {class} {{ public static final String {field} = \"SHA-384\"; }}"
                ));
                assert_eq!(
                    dock_reads(
                        imports,
                        &full(header),
                        "",
                        &full(name),
                        &[("marks/Marks.java", &marks)]
                    ),
                    expected,
                    "{length}: {header} {name}"
                );
            }
        }
        // One of the types it extends could not be looked up.
        for (length, expected) in [(512, "SHA-384"), (513, "unknown")] {
            let header = format!("extends Marks implements {}", "x".repeat(length));
            let imports = "import org.harborline.marks.*;";
            let read = dock_reads(imports, &header, "", "SEAL", &[MARKS]);
            assert_eq!(read, expected, "{length}");
        }
        let long = "x".repeat(600);
        let own = format!("static final String {long} = \"MD5\";");
        assert_eq!(
            dock_reads("", "extends Marks", &own, &long, &[MARKS]),
            "MD5"
        );
        let own = format!("static class {long} {{ {own} }}");
        let path = format!("{long}.{long}");
        assert_eq!(dock_reads("", "", &own, &path, &[]), "MD5");
        let method =
            format!("static class {long} {{ static String name() {{ return \"MD5\"; }} }}");
        let call = format!("{long}.name()");
        assert_eq!(dock_reads("", "", &method, &call, &[]), "MD5");
    }

    #[test]
    fn a_package_past_the_limit_is_not_looked_in() {
        for (length, expected) in [(512, "SHA-1 MD5"), (513, "unknown MD5")] {
            let package = "p".repeat(length);
            let dock = format!(
                "package {package};\nimport java.security.MessageDigest;\n\
                 class Dock {{ static final String OWN = \"MD5\";\n\
                 void seal() throws Exception {{ MessageDigest.getInstance(Quay.SEAL);\n\
                 MessageDigest.getInstance(OWN); }} }}"
            );
            let quay = format!(
                "package {package};\nclass Quay {{ static final String SEAL = \"SHA-1\"; }}"
            );
            assert_eq!(
                read(&[("docks/Dock.java", &dock), ("docks/Quay.java", &quay)]),
                expected,
                "{length}"
            );
        }
    }

    #[test]
    fn a_field_found_in_two_ways_is_one() {
        let source = dock(
            "import static org.harborline.docks.Marks.SEAL;\n\
             import static org.harborline.docks.Marks.*;",
            "",
            "",
            "SEAL",
        );
        // The names of two values are read only from the one field.
        let source = format!(
            "{source}\nclass Marks {{ static final String SEAL = Boolean.TRUE ? \"MD5\" : \"SHA-1\"; }}"
        );
        assert_eq!(read(&[("docks/Dock.java", &source)]), "MD5 SHA-1");
    }

    #[test]
    fn a_type_may_have_256_supertypes() {
        // One more is `Marks`, which has the constant.
        for (count, is_cut) in [(255, false), (256, true)] {
            let names = (0..count).map(|number| format!("I{number}"));
            let header = format!(
                "extends Marks implements {}",
                names.collect::<Vec<_>>().join(", ")
            );
            let mut files = with_marks(caller("", &header, "", ""), 1);
            files.push(format!("{PACKAGE}{}", lines(count, "interface I# { }")));
            let (answer, _) = searched(&files, "SEAL", usize::MAX);
            assert_eq!(answer == Answer::Cut, is_cut, "{count}: {answer:?}");
            assert_eq!(matches!(answer, Answer::Sure(_)), !is_cut, "{count}");
        }
    }

    #[test]
    fn only_so_many_searches_are_under_way_at_once() {
        // To find a type that one class extends takes those that the classes
        // around it extend.
        let nested = |count: usize| {
            let open = "class C extends Lost {".repeat(count);
            with_marks(caller("", "", &open, &"}".repeat(count)), 1)
        };
        let (answer, _) = searched(&nested(64), "Marks.SEAL", usize::MAX);
        assert!(matches!(answer, Answer::Sure(_)), "{answer:?}");
        let (answer, _) = searched(&nested(65), "Marks.SEAL", usize::MAX);
        assert_eq!(answer, Answer::Cut);

        // Each constant is declared with the name of the next.
        let chain = |names: usize| {
            let fields = (0..names)
                .map(|number| format!("static final String S{number} = S{};", number + 1))
                .collect::<Vec<_>>()
                .join("\n");
            let last = format!("static final String S{names} = \"MD5\";");
            let quay = format!("{PACKAGE}class Quay {{ {fields} {last} }}");
            [caller("", "", "", ""), quay]
        };
        let (answer, _) = searched(&chain(64), "Quay.S0", usize::MAX);
        assert!(
            matches!(&answer, Answer::Sure(Meant::Text { hops: 64, .. })),
            "{answer:?}"
        );
        let (answer, _) = searched(&chain(65), "Quay.S0", usize::MAX);
        assert_eq!(answer, Answer::Unsure);
    }

    #[test]
    fn a_file_may_have_2048_imports() {
        // One more is that of the class that makes the call.
        for (count, expected) in [(2046, "SHA-384"), (2047, "unknown")] {
            let others = lines(count, "import org.lib.P#;");
            let imports = format!("{others}\nimport org.harborline.marks.Marks;");
            assert_eq!(
                dock_reads(&imports, "", "", "Marks.SEAL", &[MARKS]),
                expected,
                "{count} imports before"
            );
        }
    }

    #[test]
    fn imports_past_the_limit_are_not_looked_at() {
        for (count, expected) in [(63, "SHA-384"), (64, "unknown")] {
            let others = (0..count)
                .map(|index| format!("import org.lib.p{index}.*;"))
                .collect::<Vec<_>>()
                .join("\n");
            assert_eq!(
                dock_reads(
                    &format!("{others}\nimport org.harborline.marks.*;"),
                    "",
                    "",
                    "Marks.SEAL",
                    &[MARKS]
                ),
                expected,
                "{count} imports before"
            );
            assert_eq!(
                dock_reads(
                    &format!("{others}\nimport static org.harborline.marks.Marks.*;"),
                    "",
                    "",
                    "SEAL",
                    &[MARKS]
                ),
                expected,
                "{count} imports before a static one"
            );
            let base = format!(
                "package org.harborline.docks;\n{others}\n\
                 import org.harborline.marks.*;\nclass Base extends Marks {{ }}"
            );
            let files = [("docks/Base.java", base.as_str()), MARKS];
            assert_eq!(
                dock_reads("", "extends Base", "", "SEAL", &files),
                expected,
                "{count} imports before, in the file of a supertype"
            );
        }
    }
}
