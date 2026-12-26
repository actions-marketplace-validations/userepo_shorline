//! What the constants of an enum of the file give its fields.
//!
//! A constant is a call of a constructor of its enum, and that constructor
//! can start with a call of another, `this(…)`. So the object a constant
//! makes is set up by a chain of constructors, each with the arguments it
//! is passed. A field of that object holds what those constructors give
//! it, and not what another constant's constructor does.

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::ops::Range;
use std::rc::Rc;

use tree_sitter::Node;

use super::callers::{ConstructorIndex, Holder, argument_count};
use super::{
    Method, MethodIndex, Resolved, TypeIndex, VariableIndex, VariableKind, is_of_another,
    type_names,
};
use crate::analyzer::{MAX_VALUE_HOPS, argument, declared_type};
use crate::declarations::BodyIndex;
use crate::search::Search;

/// An enum the file declares.
#[derive(Debug, Default)]
pub(super) struct EnumDecl<'tree> {
    /// Its constants, in the order of the file.
    constants: Vec<Node<'tree>>,
    /// Whether a constant has a body of its own, which can replace a method
    /// of the enum.
    has_bodies: bool,
}

impl<'tree> EnumDecl<'tree> {
    /// Adds the constant `constant`, an `enum_constant`.
    pub(super) fn add(&mut self, constant: Node<'tree>) {
        self.has_bodies |= constant.child_by_field_name("body").is_some();
        self.constants.push(constant);
    }
}

/// A constructor that runs when a constant is made, and the code that calls
/// it: the constant itself, or the `this(…)` of the constructor before it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Step<'tree> {
    pub(super) constructor: ConstructorIndex,
    pub(super) caller: Node<'tree>,
}

/// When code runs, for the object that one constant makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Runs {
    /// Not at all: it is that of a constructor which making it does not call.
    Never,
    /// While the object is set up, with the code of a lower turn first, and
    /// in the order of the file within one turn.
    SettingUp { turn: usize },
    /// When other code calls it, which can be once the object is set up.
    Later,
}

/// How the object of one constant gets what one of its fields holds.
#[derive(Debug, Default)]
struct Filling {
    /// When each value that the code gives the field is given, by the node
    /// id of the value.
    values: HashMap<usize, Runs>,
    /// The code that always replaces what the field held before it: its
    /// turn, and where it is.
    replacing: Vec<(usize, Range<usize>)>,
}

/// What making a constant passes for a parameter.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Passing<'tree> {
    /// The parameter is of no constructor of the constant's enum.
    Elsewhere,
    /// It is of one, and what it is passed cannot be told.
    Unknown,
    Value(Node<'tree>),
}

/// Whose object a value passed to a method is for, where that method is run
/// for the object that a constant makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassedFor {
    /// That object: the call is on `this`, written out or not.
    Same,
    /// Never that one: such a call in a constructor that making it does not
    /// run.
    NotIt,
    /// Any object.
    Any,
}

/// What is known of the enums of a file, each part worked out when it is
/// first asked for.
#[derive(Debug, Default)]
pub(super) struct Known<'tree> {
    /// The methods with no parameters, by the body of their type and their
    /// name.
    accessors: OnceCell<HashMap<(BodyIndex, String), MethodIndex>>,
    /// The constructors of each type, by its body, in the order of the file.
    constructors: OnceCell<HashMap<BodyIndex, Vec<ConstructorIndex>>>,
    /// The constructors that making each constant runs, by the node id of
    /// the constant; `None` where that cannot be told.
    steps: RefCell<HashMap<usize, Option<Rc<[Step<'tree>]>>>>,
    /// How each field of a constant's object is filled, by the node id of
    /// the constant and the field.
    fillings: RefCell<HashMap<(usize, VariableIndex), Rc<Filling>>>,
    /// Whether each value that a field is given depends on the constant, by
    /// the first constructor that making the constant runs and the node id
    /// of the value.
    given_by_look: RefCell<HashMap<(Option<ConstructorIndex>, usize), bool>>,
}

impl<'tree> Resolved<'tree> {
    /// Whether part of the file did not parse, so that it may hold a
    /// constant or a call that is not seen.
    pub(crate) fn is_partial(&self) -> bool {
        self.names.calls.is_partial()
    }

    /// The body of the enum of this file that `variable` is declared to
    /// hold one constant of. `None` for a type written with a name that a
    /// type parameter of the file has too, since it may mean that one.
    pub(crate) fn enum_held(
        &self,
        variable: VariableIndex,
        source: &[u8],
        search: &Search<'_>,
    ) -> Option<BodyIndex> {
        let declared = self.declared(variable)?.declared;
        // `Suite all[]` holds an array of them.
        let is_array = declared
            .parent()
            .is_some_and(|declarator| declarator.child_by_field_name("dimensions").is_some());
        if is_array {
            return None;
        }
        let written = declared_type(declared)?;
        let names = type_names(written, source)?;
        if !names.last().is_some_and(|name| self.is_enum_word(name)) {
            return None;
        }
        if let [only] = names.as_slice()
            && self.names.type_parameters.contains(&**only)
        {
            return None;
        }
        let home = search.own_class(&names, written.start_byte())?;
        self.names.enums.contains_key(&home).then_some(home)
    }

    /// What the loop `for (Suite suite : suites)` that declares `variable`
    /// goes through; `None` for a variable of any other kind.
    pub(crate) fn gone_through(&self, variable: VariableIndex) -> Option<Node<'tree>> {
        let declared = self.declared(variable)?;
        if declared.kind != VariableKind::Other {
            return None;
        }
        declared
            .declared
            .parent()
            .filter(|parent| parent.kind() == "enhanced_for_statement")?
            .child_by_field_name("value")
    }

    /// Whether `name` is the name of an enum of the file or of a constant
    /// of one. With no enum in the file, no name is.
    pub(crate) fn is_enum_word(&self, name: &str) -> bool {
        self.names.enum_words.contains(name)
    }

    /// Whether the file declares an enum with a constant.
    pub(crate) fn has_enums(&self) -> bool {
        !self.names.enums.is_empty()
    }

    /// The enum constant that `variable` is, with the body of its enum.
    pub(crate) fn constant(&self, variable: VariableIndex) -> Option<(BodyIndex, Node<'tree>)> {
        let declared = self.declared(variable)?;
        if declared.kind != VariableKind::Other {
            return None;
        }
        let constant = declared.declared.parent()?;
        self.names.constant_homes.get(&constant.id()).copied()
    }

    /// The constants of the enum with the body `home`, in the order of the
    /// file.
    pub(crate) fn constants(&self, home: BodyIndex) -> &[Node<'tree>] {
        self.names
            .enums
            .get(&home)
            .map_or(&[], |declared| declared.constants.as_slice())
    }

    /// Whether a constant of the enum with the body `home` has a body of
    /// its own.
    pub(crate) fn has_constant_bodies(&self, home: BodyIndex) -> bool {
        self.names
            .enums
            .get(&home)
            .is_some_and(|declared| declared.has_bodies)
    }

    /// The field `name` that the type with the body `home` declares.
    pub(crate) fn field_in(&self, home: BodyIndex, name: &str) -> Option<VariableIndex> {
        let owner = self.owner_of(home)?;
        self.names.fields.get(&(owner, name.to_owned())).copied()
    }

    /// The method `name` with no parameters and a body that the type with
    /// the body `home` declares. A type has one at most.
    pub(crate) fn accessor(&self, home: BodyIndex, name: &str) -> Option<&Method<'tree>> {
        let accessors = self.made.accessors.get_or_init(|| {
            let methods = self.names.methods.iter().enumerate();
            methods
                .filter(|(_, method)| method.arity == 0 && method.body.is_some())
                .map(|(index, method)| ((method.home, method.name.clone()), MethodIndex(index)))
                .collect()
        });
        let index = accessors.get(&(home, name.to_owned()))?;
        self.names.methods.get(index.0)
    }

    /// Whether `variable` is a field of the object that `constant` makes:
    /// one of its enum, and not `static`.
    pub(crate) fn is_field_of(&self, variable: VariableIndex, constant: Node<'_>) -> bool {
        let owner = self
            .names
            .constant_homes
            .get(&constant.id())
            .and_then(|(home, _)| self.owner_of(*home));
        self.declared(variable).is_some_and(|declared| {
            declared.kind == VariableKind::Field
                && !declared.is_static
                && owner.is_some()
                && declared.owner == owner
        })
    }

    /// Those of `values`, which the code gives the field `field`, that the
    /// object made by `constant` can hold where `used` reads it.
    ///
    /// Left out are the values that only a constructor it does not run
    /// gives, and those that setting it up always replaces before that
    /// place: a declared value that a constructor sets again, or what
    /// `this(…)` set when the constructor that calls it sets the field too.
    pub(crate) fn left_by_making(
        &self,
        constant: Node<'_>,
        field: VariableIndex,
        mut values: Vec<Node<'tree>>,
        used: Node<'_>,
    ) -> Vec<Node<'tree>> {
        let home = self.names.constant_homes.get(&constant.id());
        let made = home.and_then(|(home, _)| Some((*home, self.owner_of(*home)?)));
        let (Some((home, owner)), Some(steps)) = (made, self.steps(constant)) else {
            return values;
        };
        // A read outside the code that sets the object up comes after it,
        // and so does one in the code that sets up another constant.
        let read = match self.runs(home, owner, &steps, used) {
            Runs::SettingUp { turn } if !is_of_another(used) => (turn, used.start_byte()),
            _ => (usize::MAX, 0),
        };
        let filling = self.filling(constant, field, home, owner, &steps);
        values.retain(|value| match filling.values.get(&value.id()) {
            Some(Runs::Never) => false,
            Some(Runs::SettingUp { turn }) => {
                let given = (*turn, value.end_byte());
                !filling
                    .replacing
                    .iter()
                    .any(|(by, code)| given <= (*by, code.start) && (*by, code.end) <= read)
            }
            Some(Runs::Later) | None => true,
        });
        values
    }

    /// Whether one of `values`, which the code gives a field of the object
    /// that `constant` makes, depends on which constant that is.
    pub(crate) fn is_set_by_constant(
        &self,
        constant: Node<'_>,
        mut values: impl Iterator<Item = Node<'tree>>,
        source: &[u8],
    ) -> bool {
        let Some((home, _)) = self.names.constant_homes.get(&constant.id()) else {
            return false;
        };
        let steps = self.steps(constant);
        let steps = steps.as_deref().unwrap_or_default();
        let first = steps.first().map(|step| step.constructor);
        values.any(|value| {
            let key = (first, value.id());
            if let Some(known) = self.made.given_by_look.borrow().get(&key) {
                return *known;
            }
            let is_given = self.is_given_by_look(*home, steps, value, source);
            let mut known = self.made.given_by_look.borrow_mut();
            known.insert(key, is_given);
            is_given
        })
    }

    /// Whether `step` runs the constructor `declaration`.
    pub(super) fn is_declared_by(&self, step: &Step<'_>, declaration: Node<'_>) -> bool {
        self.names.calls.declaration(step.constructor) == Some(declaration)
    }

    /// How the object that `constant` makes gets what its field `field`
    /// holds, for the `home`, `owner` and `steps` that [`Self::runs`] takes.
    fn filling(
        &self,
        constant: Node<'_>,
        field: VariableIndex,
        home: BodyIndex,
        owner: TypeIndex,
        steps: &[Step<'tree>],
    ) -> Rc<Filling> {
        let key = (constant.id(), field);
        if let Some(known) = self.made.fillings.borrow().get(&key) {
            return Rc::clone(known);
        }
        let mut filling = Filling::default();
        let mut always_set = Vec::new();
        if let Some(declared) = self.declared(field).and_then(|field| field.initializer) {
            filling
                .values
                .insert(declared.id(), self.runs(home, owner, steps, declared));
            always_set.push(declared);
        }
        for index in self.changes.get(&field).map_or(&[][..], Vec::as_slice) {
            let assignment = self.names.assignments.get(index.0);
            if let Some(value) = assignment.and_then(|assignment| assignment.value) {
                filling
                    .values
                    .insert(value.id(), self.runs(home, owner, steps, value));
            }
            if let Some((overwrite, holder)) = self.always_sets(*index, owner)
                && matches!(
                    (overwrite.block.kind(), holder.kind()),
                    ("constructor_body", _) | ("block", "class_body" | "enum_body_declarations")
                )
            {
                always_set.push(overwrite.statement);
            }
        }
        for code in always_set {
            if let Runs::SettingUp { turn } = self.runs(home, owner, steps, code) {
                filling.replacing.push((turn, code.byte_range()));
            }
        }
        let filling = Rc::new(filling);
        let mut known = self.made.fillings.borrow_mut();
        known.insert(key, Rc::clone(&filling));
        filling
    }

    /// When the code at `code` runs for the object that a constant makes,
    /// where `steps` are the constructors that making it runs, and `home`
    /// and `owner` the body and the type of its enum.
    ///
    /// A constructor runs up to its `this(…)`, then the one it calls does.
    /// The last of them starts with the initializers of the fields and the
    /// initializer blocks. Then each constructor runs the code after its
    /// `this(…)`, the first one last.
    fn runs(
        &self,
        home: BodyIndex,
        owner: TypeIndex,
        steps: &[Step<'tree>],
        code: Node<'_>,
    ) -> Runs {
        let place = code.start_byte();
        // Most reads are outside the enum. Finding the member around each
        // would take long in a file with many.
        let body = self.names.bodies.get(home.0);
        if body.is_none_or(|(body, _)| !body.contains(&place)) {
            return Runs::Later;
        }
        let initializers = steps.len();
        if let Some(around) = self.constructor_around(home, place) {
            let Some(step) = steps.iter().position(|step| step.constructor == around) else {
                return Runs::Never;
            };
            if self.member_around(code, owner).is_none() {
                return Runs::Later;
            }
            let calls = &self.names.calls;
            let is_before_call = calls
                .delegation(around)
                .is_some_and(|call| place < call.end_byte());
            let turn = if is_before_call {
                step
            } else {
                initializers.saturating_mul(2).saturating_sub(step)
            };
            return Runs::SettingUp { turn };
        }
        let sets_up = self
            .member_around(code, owner)
            .is_some_and(|member| matches!(member.kind(), "field_declaration" | "block"));
        if sets_up {
            Runs::SettingUp { turn: initializers }
        } else {
            Runs::Later
        }
    }

    /// What making `constant` passes for the parameter `variable`.
    pub(crate) fn passed_making(
        &self,
        constant: Node<'_>,
        variable: VariableIndex,
    ) -> Passing<'tree> {
        let Some((Holder::Constructor(holder), position, _)) = self.holder_of(variable) else {
            return Passing::Elsewhere;
        };
        let home = self.names.constant_homes.get(&constant.id());
        let is_of_enum = home.is_some_and(|(home, _)| self.is_constructor_of(holder, *home));
        if !is_of_enum {
            return Passing::Elsewhere;
        }
        let steps = self.steps(constant);
        let passed = steps
            .iter()
            .flat_map(|steps| steps.iter())
            .find(|step| step.constructor == holder)
            .and_then(|step| step.caller.child_by_field_name("arguments"))
            .and_then(|arguments| argument(arguments, position));
        passed.map_or(Passing::Unknown, Passing::Value)
    }

    /// Whose object `value`, an argument of a call of a method, is for, where
    /// that method is run for the object that `constant` makes.
    pub(crate) fn passed_for(&self, constant: Node<'_>, value: Node<'_>) -> PassedFor {
        let is_on_this = value
            .parent()
            .and_then(|arguments| arguments.parent())
            .filter(|call| call.kind() == "method_invocation")
            .is_some_and(|call| {
                call.child_by_field_name("object")
                    .is_none_or(|object| object.kind() == "this")
            });
        if !is_on_this {
            return PassedFor::Any;
        }
        let home = self.names.constant_homes.get(&constant.id());
        let around = home.and_then(|(home, _)| self.constructor_around(*home, value.start_byte()));
        match (around, self.steps(constant)) {
            (Some(around), Some(steps)) if !steps.iter().any(|step| step.constructor == around) => {
                PassedFor::NotIt
            }
            _ => PassedFor::Same,
        }
    }

    /// Whether `constructor` is one of the type with the body `home`.
    fn is_constructor_of(&self, constructor: ConstructorIndex, home: BodyIndex) -> bool {
        self.names.calls.home_of(constructor) == Some(home)
    }

    /// Whether the constructors that making `constant` runs can be told.
    pub(crate) fn is_made_known(&self, constant: Node<'_>) -> bool {
        self.steps(constant).is_some()
    }

    /// The constructors that making `constant` runs, first to last.
    pub(super) fn steps(&self, constant: Node<'_>) -> Option<Rc<[Step<'tree>]>> {
        if let Some(known) = self.made.steps.borrow().get(&constant.id()) {
            return known.clone();
        }
        let steps = self.find_steps(constant).map(Rc::from);
        let mut known = self.made.steps.borrow_mut();
        known.insert(constant.id(), steps.clone());
        steps
    }

    /// The search behind [`Self::steps`].
    fn find_steps(&self, constant: Node<'_>) -> Option<Vec<Step<'tree>>> {
        let (home, constant) = *self.names.constant_homes.get(&constant.id())?;
        let owner = self.owner_of(home)?;
        let calls = &self.names.calls;
        let mut steps = Vec::new();
        let mut caller = constant;
        // One constructor cannot call itself, so real chains are short.
        for _ in 0..MAX_VALUE_HOPS {
            let count = caller
                .child_by_field_name("arguments")
                .map_or(0, argument_count);
            let Some(constructor) = calls.constructor_taking(owner, count) else {
                // An enum with no constructor has one that takes nothing
                // and gives no field a value.
                let has_none = self.constructors_of(home).is_empty() && !calls.has_variadic(owner);
                return (steps.is_empty() && count == 0 && has_none).then_some(steps);
            };
            steps.push(Step {
                constructor,
                caller,
            });
            match calls.delegation(constructor) {
                Some(next) => caller = next,
                None => return Some(steps),
            }
        }
        None
    }

    /// The constructors of the type with the body `home`, in the order of
    /// the file.
    fn constructors_of(&self, home: BodyIndex) -> &[ConstructorIndex] {
        let by_home = self.made.constructors.get_or_init(|| {
            let mut by_home: HashMap<BodyIndex, Vec<ConstructorIndex>> = HashMap::new();
            for (index, home, _) in self.names.calls.constructors() {
                by_home.entry(home).or_default().push(index);
            }
            by_home
        });
        by_home.get(&home).map_or(&[], Vec::as_slice)
    }

    /// The constructor of the type with the body `home` whose code holds
    /// `place`. Those of one type stand side by side, in order.
    fn constructor_around(&self, home: BodyIndex, place: usize) -> Option<ConstructorIndex> {
        let constructors = self.constructors_of(home);
        let code_of = |index: &ConstructorIndex| self.names.calls.code_of(*index);
        let after = constructors
            .partition_point(|index| code_of(index).is_some_and(|code| code.start <= place));
        let last = constructors.get(after.checked_sub(1)?)?;
        code_of(last)
            .is_some_and(|code| code.contains(&place))
            .then_some(*last)
    }

    /// The type with the body `home`, when it has a name.
    pub(super) fn owner_of(&self, home: BodyIndex) -> Option<TypeIndex> {
        let (_, owner) = self.names.bodies.get(home.0)?;
        *owner
    }
}

#[cfg(test)]
mod tests {
    use crate::search::tests::{read, scan_first};

    /// An enum with a field that its constructor sets, and a method that
    /// returns it.
    const SUITE: &str = r#"enum Suite {
            OLD("MD5"), MID("SHA-1"), NEW("SHA-256");
            private final String text;
            Suite(String text) { this.text = text; }
            String text() { return text; }
        }"#;

    /// What the calls of a class `Seal` with `members` read, in order: each
    /// name, with a `?` after a default.
    fn seal(members: &str) -> String {
        read(&[("Seal.java", &file(members))])
    }

    fn file(members: &str) -> String {
        format!(
            "package org.harborline.docks;\nimport java.security.*;\n\
             import javax.crypto.spec.*;\nimport javax.net.ssl.*;\n\
             class Seal {{\n{members}\n}}\n"
        )
    }

    /// Checks each of `cases`: code in a class with [`SUITE`], and what it
    /// reads.
    fn check(cases: &[(&str, &str)]) {
        for (members, expected) in cases {
            assert_eq!(seal(&format!("{SUITE}\n{members}")), *expected, "{members}");
        }
    }

    #[test]
    fn a_name_that_can_hold_any_constant_gives_the_names_of_all() {
        check(&[
            // A parameter that other code can pass.
            (
                "void a(Suite s) { MessageDigest.getInstance(s.text()); }",
                "MD5 SHA-1 SHA-256",
            ),
            (
                "void a(Suite s) { MessageDigest.getInstance(s.text); }",
                "MD5 SHA-1 SHA-256",
            ),
            (
                "void a(Suite s) { MessageDigest.getInstance((s).text()); }",
                "MD5 SHA-1 SHA-256",
            ),
            (
                "void a(Suite s) { MessageDigest.getInstance(((Suite) s).text); }",
                "MD5 SHA-1 SHA-256",
            ),
            // A field that other code can set, whatever it is declared with.
            (
                "Suite s = Suite.MID;\nvoid a() { MessageDigest.getInstance(s.text()); }",
                "MD5 SHA-1 SHA-256",
            ),
            (
                "Suite s = Suite.MID;\nvoid a() { MessageDigest.getInstance(this.s.text()); }",
                "MD5 SHA-1 SHA-256",
            ),
            // What a method returns, a loop variable and a pattern variable.
            (
                "void a() { Suite s = pick(); MessageDigest.getInstance(s.text()); }",
                "MD5 SHA-1 SHA-256",
            ),
            (
                "void a() { for (Suite s : Suite.values()) MessageDigest.getInstance(s.text()); }",
                "MD5 SHA-1 SHA-256",
            ),
            (
                "void a(Object o) { if (o instanceof Suite s) MessageDigest.getInstance(s.text()); }",
                "MD5 SHA-1 SHA-256",
            ),
            (
                "void a(String n) { Suite s = Suite.valueOf(n); MessageDigest.getInstance(s.text()); }",
                "MD5 SHA-1 SHA-256",
            ),
            // One value that the code does not fix is enough.
            (
                "void a(Suite p) { Suite s = p == null ? Suite.NEW : p;\n\
                 MessageDigest.getInstance(s.text()); }",
                "MD5 SHA-1 SHA-256",
            ),
        ]);
    }

    #[test]
    fn a_constant_written_out_gives_its_own_name() {
        check(&[
            (
                "void a() { MessageDigest.getInstance(Suite.NEW.text()); }",
                "SHA-256",
            ),
            (
                "void a() { MessageDigest.getInstance(Suite.MID.text); }",
                "SHA-1",
            ),
            (
                "void a() { MessageDigest.getInstance(Seal.Suite.OLD.text()); }",
                "MD5",
            ),
            (
                "void a() { MessageDigest.getInstance(org.harborline.docks.Seal.Suite.OLD.text()); }",
                "MD5",
            ),
        ]);
        // By its name alone, in the enum itself.
        let inside = r#"enum Suite {
                OLD("MD5"), NEW("SHA-256");
                private final String text;
                Suite(String text) { this.text = text; }
                String text() { return text; }
                static void a() { MessageDigest.getInstance(NEW.text()); }
            }"#;
        assert_eq!(seal(inside), "SHA-256");
    }

    #[test]
    fn a_name_given_only_constants_gives_the_names_of_those() {
        check(&[
            (
                "void a() { Suite s = Suite.NEW; MessageDigest.getInstance(s.text()); }",
                "SHA-256",
            ),
            (
                "void a(boolean b) { Suite s = b ? Suite.NEW : Suite.OLD;\n\
                 MessageDigest.getInstance(s.text()); }",
                "MD5 SHA-256",
            ),
            (
                "void a(boolean b) { Suite s = Suite.NEW; if (b) s = Suite.MID;\n\
                 MessageDigest.getInstance(s.text); }",
                "SHA-1 SHA-256",
            ),
            (
                "private static final Suite S = Suite.MID;\n\
                 void a() { MessageDigest.getInstance(S.text()); }",
                "SHA-1",
            ),
            (
                "private Suite s = Suite.MID;\nvoid set() { s = Suite.NEW; }\n\
                 void a() { MessageDigest.getInstance(s.text()); }",
                "SHA-1 SHA-256",
            ),
            // Through another name, and `null` is no constant.
            (
                "void a() { Suite first = Suite.OLD; Suite s = null; s = first;\n\
                 MessageDigest.getInstance(s.text()); }",
                "MD5",
            ),
            (
                "void a(boolean b) { Suite s = b ? null : Suite.NEW;\n\
                 MessageDigest.getInstance(s.text); }",
                "SHA-256",
            ),
            // What every call of a `private` method passes.
            (
                "private void a(Suite s) { MessageDigest.getInstance(s.text()); }\n\
                 void b() { a(Suite.OLD); a(Suite.NEW); }",
                "MD5 SHA-256",
            ),
            (
                "private void a(Suite s) { MessageDigest.getInstance(s.text()); }\n\
                 void b(Suite other) { a(Suite.OLD); a(other); }",
                "MD5 SHA-1 SHA-256",
            ),
        ]);
    }

    #[test]
    fn a_name_whose_constant_the_code_fixes_elsewhere_is_not_read() {
        check(&[
            (
                r#"void a() { Suite s = Suite.valueOf("NEW"); MessageDigest.getInstance(s.text()); }"#,
                "unknown",
            ),
            (
                "static final String PICK = \"NEW\";\n\
                 void a() { Suite s = Suite.valueOf(PICK); MessageDigest.getInstance(s.text()); }",
                "unknown",
            ),
            (
                r#"void a() { String n = "NEW"; Suite s = Enum.valueOf(Suite.class, n);
                MessageDigest.getInstance(s.text()); }"#,
                "unknown",
            ),
            // A field of another file.
            (
                "void a() { Suite s = Dock.SUITE; MessageDigest.getInstance(s.text()); }",
                "unknown",
            ),
            (
                "void a(boolean b) { Suite s = b ? Suite.NEW : Dock.SUITE;\n\
                 MessageDigest.getInstance(s.text()); }",
                "unknown",
            ),
            // A name with no type of its own.
            (
                "void a() { var s = Suite.NEW; MessageDigest.getInstance(s.text()); }",
                "unknown",
            ),
            (
                "void a() { MessageDigest.getInstance(Suite.valueOf(\"NEW\").text()); }",
                "unknown",
            ),
            // Assigned again after the read, as in a loop.
            (
                "void a() { Suite s = Suite.NEW; while (go()) {\n\
                 MessageDigest.getInstance(s.text()); s = Suite.OLD; } }",
                "unknown",
            ),
            // No constant at all.
            (
                "void a() { Suite s = null; MessageDigest.getInstance(s.text()); }",
                "unknown",
            ),
            // Not one constant, but several.
            (
                "void a(Suite[] all) { MessageDigest.getInstance(all[0].text()); }",
                "unknown",
            ),
            (
                "void a(Suite all[]) { MessageDigest.getInstance(all.text); }",
                "unknown",
            ),
        ]);
    }

    #[test]
    fn a_private_name_that_is_not_all_read_is_not_read_as_any_constant() {
        check(&[
            // A field set on another object, or one of the same name.
            (
                "private Suite s = Suite.NEW;\n\
                 Seal copy() { Seal c = new Seal(); c.s = s; return c; }\n\
                 void a() { MessageDigest.getInstance(s.text()); }",
                "unknown",
            ),
            (
                "static class Other { int s; }\nprivate Suite s = Suite.NEW;\n\
                 void b(Other o) { o.s = 3; }\n\
                 void a() { MessageDigest.getInstance(s.text()); }",
                "unknown",
            ),
            // One that other code can set still holds any.
            (
                "Suite s = Suite.NEW;\n\
                 Seal copy() { Seal c = new Seal(); c.s = s; return c; }\n\
                 void a() { MessageDigest.getInstance(s.text()); }",
                "MD5 SHA-1 SHA-256",
            ),
            // Two methods with as many parameters.
            (
                "void b() { p(Suite.NEW); }\nprivate void p(String s) { }\n\
                 private void p(Suite s) { MessageDigest.getInstance(s.text()); }",
                "unknown",
            ),
            (
                "void b() { p(Suite.NEW); }\nvoid p(String s) { }\n\
                 void p(Suite s) { MessageDigest.getInstance(s.text()); }",
                "MD5 SHA-1 SHA-256",
            ),
            // A method reference, and one that nothing calls.
            (
                "void b() { java.util.List.of(Suite.NEW).forEach(this::p); }\n\
                 private void p(Suite s) { MessageDigest.getInstance(s.text()); }",
                "unknown",
            ),
            (
                "private Seal(Suite s) { MessageDigest.getInstance(s.text()); }\n\
                 private Seal(String s) { }\nstatic Seal b() { return new Seal(Suite.NEW); }",
                "unknown",
            ),
            // Only its constants run a constructor of an enum.
            (
                "enum Kind { A(Suite.NEW), B(\"x\"); Kind(String s) { }\n\
                 Kind(Suite s) { try { MessageDigest.getInstance(s.text()); }\n\
                 catch (Exception e) { } } }",
                "unknown",
            ),
            // A variable number of arguments.
            (
                "void b() { p(Suite.NEW); }\n\
                 private void p(Suite... all) { for (Suite s : all) MessageDigest.getInstance(s.text()); }",
                "unknown",
            ),
            (
                "void b() { p(Suite.NEW); }\n\
                 void p(Suite... all) { for (Suite s : all) MessageDigest.getInstance(s.text()); }",
                "MD5 SHA-1 SHA-256",
            ),
        ]);
    }

    #[test]
    fn a_private_name_in_a_loop_is_judged_as_it_is_alone() {
        let any = "MD5 SHA-1 SHA-256";
        for (members, expected) in [
            // Never set in the file.
            (
                "private Suite s; void a() { for (Suite e : new Suite[] { s, Suite.NEW }) { CALL } }",
                "unknown",
            ),
            (
                "private Suite s; void a() { for (Suite e : List.of(s)) { CALL } }",
                "unknown",
            ),
            (
                "private Suite[] all; void a() { for (Suite e : all) { CALL } }",
                "unknown",
            ),
            (
                "Suite[] all; void a() { for (Suite e : all) { CALL } }",
                any,
            ),
            // Given another constant after the loop, inside another one.
            (
                "void a(boolean b) { Suite s = Suite.NEW; do {\n\
                 for (Suite e : new Suite[] { s }) { CALL } s = Suite.MID; } while (b); }",
                "unknown",
            ),
            (
                "private void b(Suite s) { for (Suite e : List.of(s)) { CALL } s = null; }\n\
                 void a() { b(Suite.NEW); }",
                "unknown",
            ),
            // Other code can pass another, but the method replaces it.
            (
                "void a(Suite s) { s = Suite.NEW; for (Suite e : List.of(s)) { CALL } }",
                "unknown",
            ),
            (
                "void a(Suite s) { for (Suite e : List.of(s)) { CALL } }",
                any,
            ),
            // What a map or a list that is not written out gives is any.
            (
                "private Map<String, Suite> map; void a(String n) { Suite e = map.get(n); CALL }",
                any,
            ),
            (
                "private Map<String, Suite> map; Seal b() { Seal c = new Seal(); c.map = map; return c; }\n\
                 void a(String n) { Suite e = map.get(n); CALL }",
                any,
            ),
            // A text that the file never sets, and one put together.
            (
                "private String n; void a() { Suite e = Suite.valueOf(n); CALL }",
                "unknown",
            ),
            (
                "void a(String[] all) { String n = \"\"; for (String p : all) n += p;\n\
                 Suite e = Suite.valueOf(n); CALL }",
                any,
            ),
        ] {
            let members = members.replace("CALL", "MessageDigest.getInstance(e.text());");
            assert_eq!(seal(&format!("{SUITE}\n{members}")), expected, "{members}");
        }
    }

    #[test]
    fn a_name_for_any_constant_leaves_out_what_none_holds() {
        let suite = r#"enum Suite { OLD("SHA-1"), NEW("MD5", 1); private String t;
            Suite(String t) { this.t = t; }
            Suite(String t, int i) { this(t); this.t = "SHA-256"; }
            String t() { return t; } }"#;
        for read in ["s.t", "s.t()"] {
            let members =
                format!("{suite}\nvoid a(Suite s) {{ MessageDigest.getInstance({read}); }}");
            assert_eq!(seal(&members), "SHA-1 SHA-256", "{read}");
        }
    }

    #[test]
    fn constants_that_pass_on_each_others_fields_give_what_one_holds() {
        let suite = r#"enum Suite {
            A("MD5", 1), B(A), C(A), D(C);
            private String t;
            private String u;
            Suite(Suite o) {
                this("MD2", 1);
                u = o == null ? "SHA-512" : o.t;
                t = t;
                u = o == null ? "SHA-224" : o.u;
                if (o != null) t = o.t;
            }
            Suite(String s, int i) { t = s; t = u; } }"#;
        for (read, expected) in [
            ("s.t", "SHA-512 SHA-224"),
            ("Suite.D.t", "SHA-512 SHA-224"),
            ("Suite.D.u", "SHA-224"),
        ] {
            let members =
                format!("{suite}\nvoid a(Suite s) {{ MessageDigest.getInstance({read}); }}");
            assert_eq!(seal(&members), expected, "{read}");
        }
    }

    #[test]
    fn many_constants_that_take_many_steps_are_read_together() {
        let names = [
            "MD2", "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-256",
        ];
        let constants: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(index, name)| format!("C{index}(\"{name}\", {index})"))
            .collect();
        let suite = format!(
            "enum Suite {{ {}; final String t; final String u;\n\
             Suite(String t, int i) {{ this(t, i, 1); }}\n\
             Suite(String t, int i, int j) {{ this(t); }}\n\
             Suite(String t) {{ if (t == null) t = \"MD5\"; this.u = t; this.t = u; }}\n\
             String t() {{ return t == null ? \"MD5\" : t; }} }}",
            constants.join(", ")
        );
        let read = seal(&format!(
            "{suite}\nvoid a(Suite s) {{ MessageDigest.getInstance(s.t()); }}"
        ));
        let mut read: Vec<_> = read.split(' ').collect();
        read.sort_unstable();
        assert_eq!(read, names);
    }

    #[test]
    fn a_method_that_a_constructor_calls_sets_that_constant() {
        check_texts(&[
            (
                r#"A("MD5"), B("SHA-256"); private String text;
                    Suite(String given) { set(given); }
                    private void set(String v) { text = v; }"#,
                ["MD5", "SHA-256"],
            ),
            // Through another method, on `this`.
            (
                r#"A("MD5"), B("SHA-256"); private String text;
                    Suite(String given) { this.init(given); }
                    private void init(String w) { if (w != null) set(w); }
                    private void set(String v) { text = v; }"#,
                ["MD5", "SHA-256"],
            ),
            // `B` does not run the constructor that sets SHA-1.
            (
                r#"A(1, 2), B("SHA-256"); private String text;
                    Suite(int i, int j) { set("SHA-1"); }
                    Suite(String given) { set(given); }
                    private void set(String v) { text = v; }"#,
                ["SHA-1", "SHA-256"],
            ),
            // A call on another object is not read, and may set another.
            (
                r#"A("MD5", null), B("SHA-256", A); private String text;
                    Suite(String given, Suite other) {
                        set(given); if (other != null) other.set("SHA-1");
                    }
                    private void set(String v) { text = v; }"#,
                ["MD5?", "SHA-256?"],
            ),
        ]);
    }

    #[test]
    fn a_method_that_picks_by_constant_is_read_only_for_any() {
        for body in [
            r#"switch (this) { case OLD: return "MD5"; default: return "SHA-256"; }"#,
            r#"if (this == OLD) return "MD5"; return "SHA-256";"#,
            r#"return OLD.equals(this) ? "MD5" : "SHA-256";"#,
            r#"return ordinal() == 0 ? "MD5" : "SHA-256";"#,
            r#"return this.name().equals("OLD") ? "MD5" : "SHA-256";"#,
            // Through other methods of the enum, one of which calls itself.
            r#"return old(1) ? "MD5" : "SHA-256"; }
               boolean old(int i) { return i > 0 ? old(i - 1) : this.isOld(); }
               private boolean isOld() { return this == OLD;"#,
        ] {
            let read = seal(&format!(
                "enum Suite {{ OLD, NEW; String t() {{ {body} }} }}\n\
                 void a(Suite s) {{ MessageDigest.getInstance(s.t()); }}\n\
                 void b() {{ MessageDigest.getInstance(Suite.NEW.t()); }}"
            ));
            assert_eq!(read, "MD5 SHA-256 unknown", "{body}");
        }
        // All constants written out can give all of its names.
        let read = seal(
            r#"enum Suite { OLD, NEW; String t() { return this == OLD ? "MD5" : "SHA-256"; } }
            void a(boolean b) {
                Suite s = b ? Suite.OLD : Suite.NEW; MessageDigest.getInstance(s.t());
            }"#,
        );
        assert_eq!(read, "MD5 SHA-256");
    }

    #[test]
    fn a_method_that_returns_one_thing_is_read_whatever_it_does_with_this() {
        for (body, expected) in [
            (
                r#"if (t == null) throw new IllegalStateException("none for " + this); return t;"#,
                "SHA-1",
            ),
            (
                "if (t == null) { throw new IllegalStateException(name()); } return this.t;",
                "SHA-1",
            ),
            ("synchronized (this) { return (t); }", "SHA-1"),
            (
                r#"if (this == A) return null; return "SHA-512";"#,
                "SHA-512",
            ),
            ("log(this); String own = t; return own;", "SHA-1"),
            ("log(this); return A.t;", "MD5"),
            ("log(this); return FIXED;", "SHA-384"),
            // A field read on `this` tells nothing of the constant.
            (
                "if (t == null) return FIXED; return this.t;",
                "SHA-384 SHA-1",
            ),
            (
                "if (none()) return FIXED; return this.t; } boolean none() { return t == null;",
                "SHA-384 SHA-1",
            ),
            // Nor does what is thrown, or what a call that stands alone is
            // given: either `return` can give the name.
            (
                r#"if (t == null) { log(this); return "SHA-512"; } return t;"#,
                "SHA-512 SHA-1",
            ),
            (
                "assert this != null; if (t == null) throw new Error(name()); \
                 if (t.isEmpty()) return FIXED; return (this).t;",
                "SHA-384 SHA-1",
            ),
            // What a call gives can pick.
            (
                r#"boolean first = equals(A); if (first) return "MD5"; return t;"#,
                "unknown",
            ),
            (
                r#"boolean first; first = equals(A); if (first) return "MD5"; return t;"#,
                "unknown",
            ),
            // Here the constant can pick, by way of a local.
            (
                r#"String own = "MD5"; if (this == B) own = "SHA-256"; return own;"#,
                "unknown",
            ),
            (
                r#"String own = this == A ? "MD5" : "SHA-256"; return own;"#,
                "unknown",
            ),
            ("Kind own = this == A ? B : A; return own.t;", "unknown"),
        ] {
            let read = seal(&format!(
                "enum Kind {{ A(\"MD5\"), B(\"SHA-1\"); final String t;\n\
                 static final String FIXED = \"SHA-384\";\n\
                 Kind(String t) {{ this.t = t; }}\n\
                 static void log(Kind kind) {{ }}\nString t() {{ {body} }} }}\n\
                 void a() {{ MessageDigest.getInstance(Kind.B.t()); }}"
            ));
            assert_eq!(read, expected, "{body}");
        }
    }

    #[test]
    fn this_in_parentheses_is_this() {
        // Java takes it even where a `final` field is set.
        check(&[
            (
                "private final String s;\nSeal() { (this).s = \"MD5\"; }\n\
                 Seal(int i) { s = \"SHA-1\"; }\n\
                 void a() { MessageDigest.getInstance(s); }",
                "MD5 SHA-1",
            ),
            (
                "private String s = \"SHA-1\";\nSeal() { ((this)).s = \"MD5\"; }\n\
                 void a() { MessageDigest.getInstance((this).s); }",
                "MD5",
            ),
        ]);
        check_texts(&[(
            r#"A("MD5"), B("SHA-256"); private String text = "SHA-1";
                Suite(String text) { (this).text = text; }"#,
            ["MD5", "SHA-256"],
        )]);
    }

    #[test]
    fn a_final_field_is_not_set_through_another_object() {
        for (modifiers, expected) in [("private final", "SHA-256"), ("private", "unknown")] {
            check(&[(
                &format!(
                    "static class Other {{ int s; }}\n{modifiers} Suite s;\n\
                     Seal() {{ s = Suite.NEW; }}\nvoid b(Other o) {{ o.s = 3; }}\n\
                     void a() {{ MessageDigest.getInstance(s.text()); }}"
                ),
                expected,
            )]);
        }
        // The same goes for a name with no enum.
        for (modifiers, expected) in [("private final", "MD5"), ("private", "MD5?")] {
            let read = seal(&format!(
                "static class Other {{ int s; }}\n{modifiers} String s;\n\
                 Seal() {{ s = \"MD5\"; }}\nvoid b(Other o) {{ o.s = 3; }}\n\
                 void a() {{ MessageDigest.getInstance(s); }}"
            ));
            assert_eq!(read, expected, "{modifiers}");
        }
    }

    #[test]
    fn an_element_of_an_array_is_as_fixed_as_the_array_is() {
        let any = "MD5 SHA-1 SHA-256";
        let call = "MessageDigest.getInstance(s.text());";
        for (members, expected) in [
            // One written out rules constants out, whatever the index is.
            (
                "static final Suite[] ALL = { Suite.MID, Suite.NEW };\n\
                 void a() { Suite s = ALL[0]; CALL }",
                "unknown",
            ),
            (
                "static final Suite[] ALL = { Suite.MID, Suite.NEW };\n\
                 void a(int i) { Suite s = ALL[i]; CALL }",
                "unknown",
            ),
            (
                "static final Suite[] ALL = { Suite.MID, Suite.NEW };\n\
                 void a() { for (Suite s : ALL) { CALL } }",
                "unknown",
            ),
            (
                "void a() { for (Suite s : new Suite[] { Suite.NEW }) { CALL } }",
                "unknown",
            ),
            (
                "void a() { Suite[] all = { Suite.NEW }; for (Suite s : all) { CALL } }",
                "unknown",
            ),
            // So does one that every call of a `private` method passes.
            (
                "private void a(Suite[] all) { for (Suite s : all) { CALL } }\n\
                 void b() { a(new Suite[] { Suite.NEW }); }",
                "unknown",
            ),
            // A field of another file, constant or not.
            ("void a() { for (Suite s : Dock.ALL) { CALL } }", "unknown"),
            // One that other code gives, or a method returns.
            ("void a(Suite[] all) { Suite s = all[0]; CALL }", any),
            ("void a(Suite[][] all) { Suite s = all[0][1]; CALL }", any),
            ("void a(Suite... all) { for (Suite s : all) { CALL } }", any),
            (
                "void a(Suite[][] all) { for (Suite[] some : all) for (Suite s : some) { CALL } }",
                any,
            ),
            (
                "Suite[] all = { Suite.NEW };\nvoid a() { for (Suite s : all) { CALL } }",
                any,
            ),
            ("void a() { Suite s = Suite.values()[0]; CALL }", any),
            (
                "void a(boolean b) { Suite[] all = b ? Suite.values() : null;\n\
                 for (Suite s : all) { CALL } }",
                any,
            ),
            // A list can be filled after it is made.
            (
                "private final java.util.List<Suite> all = new java.util.ArrayList<>();\n\
                 void a() { for (Suite s : all) { CALL } }",
                any,
            ),
        ] {
            let members = members.replace("CALL", call);
            assert_eq!(seal(&format!("{SUITE}\n{members}")), expected, "{members}");
        }
    }

    #[test]
    fn an_element_of_a_list_is_as_fixed_as_what_the_list_is_made_of() {
        let any = "MD5 SHA-1 SHA-256";
        for (list, expected) in [
            ("List.of(Suite.MID, Suite.NEW)", "unknown"),
            ("java.util.Set.of(Suite.NEW)", "unknown"),
            ("Arrays.asList(Suite.NEW)", "unknown"),
            ("EnumSet.range(Suite.MID, Suite.NEW)", "unknown"),
            ("EnumSet.complementOf(EnumSet.of(Suite.OLD))", "unknown"),
            (
                "Collections.unmodifiableList(Arrays.asList(Suite.NEW))",
                "unknown",
            ),
            ("new Suite[] { Suite.NEW }", "unknown"),
            ("other ? List.of(Suite.NEW) : List.of(Suite.MID)", "unknown"),
            ("List.of(Suite.valueOf(\"NEW\"))", "unknown"),
            ("OK", "unknown"),
            // An element that is not fixed can be any constant.
            ("List.of(Suite.NEW, given)", any),
            ("new Suite[] { given, Suite.NEW }", any),
            ("List.of(Suite.values())", any),
            ("List.copyOf(all)", any),
            ("List.of(Suite.valueOf(name))", any),
            // What these hold is not shown by what they are passed.
            ("EnumSet.allOf(Suite.class)", any),
            ("Docks.of(Suite.NEW)", any),
            ("new java.util.ArrayList<>(List.of(Suite.NEW))", any),
        ] {
            let members = format!(
                "{SUITE}\nprivate static final List<Suite> OK = List.of(Suite.NEW);\n\
                 void a(boolean other, Suite given, List<Suite> all, String name) {{\n\
                 for (Suite s : {list}) {{ MessageDigest.getInstance(s.text()); }} }}"
            );
            assert_eq!(seal(&members), expected, "{list}");
        }
        for (element, expected) in [
            ("OK.get(0)", "unknown"),
            ("OK.getFirst()", "unknown"),
            ("List.of(Suite.NEW).get(i)", "unknown"),
            ("MORE.get(0).get(i)", "unknown"),
            ("List.of(given).get(0)", any),
            ("all.get(0)", any),
            // `get` of anything but a list gives what the file does not show.
            ("BY_NAME.get(name)", any),
            ("Docks.get(name)", any),
            ("held.get()", any),
            ("Suite.NEW.get(i)", any),
        ] {
            let members = format!(
                "{SUITE}\nprivate static final List<Suite> OK = List.of(Suite.NEW);\n\
                 private static final List<List<Suite>> MORE = List.of(OK);\n\
                 private static final Map<String, Suite> BY_NAME = Map.of(\"new\", Suite.NEW);\n\
                 private final Supplier<Suite> held = () -> Docks.pick();\n\
                 void a(int i, Suite given, List<Suite> all, String name) {{\n\
                 Suite s = {element}; MessageDigest.getInstance(s.text()); }}"
            );
            assert_eq!(seal(&members), expected, "{element}");
        }
    }

    #[test]
    fn a_constant_named_alone_is_fixed_and_is_no_list() {
        for (code, expected) in [
            (
                "static void a() { for (Suite s : List.of(NEW)) { CALL } }",
                "unknown",
            ),
            (
                "static void a() { Suite s = NEW.get(0); CALL }",
                "MD5 SHA-256",
            ),
        ] {
            let code = code.replace("CALL", "MessageDigest.getInstance(s.text);");
            let members = format!(
                r#"enum Suite {{
                    OLD("MD5"), NEW("SHA-256");
                    private final String text;
                    Suite(String text) {{ this.text = text; }}
                    {code}
                }}"#
            );
            assert_eq!(seal(&members), expected, "{code}");
        }
    }

    #[test]
    fn a_constant_looked_up_by_its_name_is_as_fixed_as_the_name_is() {
        let any = "MD5 SHA-1 SHA-256";
        let call = "MessageDigest.getInstance(s.text());";
        for (members, expected) in [
            // Every call of a `private` method passes a text written out.
            (
                "private void a(String n) { Suite s = Suite.valueOf(n); CALL }\n\
                 void b() { a(\"NEW\"); a(\"MID\"); }",
                "unknown",
            ),
            (
                "static final String[] ALL = { \"NEW\" };\n\
                 void a(int i) { Suite s = Suite.valueOf(ALL[i]); CALL }",
                "unknown",
            ),
            (
                "void a() { for (String n : new String[] { \"NEW\" }) {\n\
                 Suite s = Suite.valueOf(n); CALL } }",
                "unknown",
            ),
            // One call passes a text that is not known.
            (
                "private void a(String n) { Suite s = Suite.valueOf(n); CALL }\n\
                 void b(String other) { a(\"NEW\"); a(other); }",
                any,
            ),
            (
                "void a(String[] all) { Suite s = Suite.valueOf(all[0]); CALL }",
                any,
            ),
            (
                "void a(java.util.List<String> all) { for (String n : all) {\n\
                 Suite s = Suite.valueOf(n); CALL } }",
                any,
            ),
        ] {
            let members = members.replace("CALL", call);
            assert_eq!(seal(&format!("{SUITE}\n{members}")), expected, "{members}");
        }
    }

    #[test]
    fn a_type_parameter_with_the_name_of_an_enum_hides_it() {
        let named = "interface Named { String text(); }";
        for members in [
            "<Suite extends Named> void a(Suite s) { MessageDigest.getInstance(s.text()); }",
            "static class Box<Suite extends Named> { Suite s;\n\
             void a() { MessageDigest.getInstance(s.text()); } }",
            "static class Box<@Deprecated Suite extends Named> {\n\
             void a(Suite s) { MessageDigest.getInstance(s.text()); } }",
        ] {
            let members = format!("{SUITE}\n{named}\n{members}");
            assert_eq!(seal(&members), "unknown", "{members}");
        }
        // One of another name does not, and a type parameter has no path.
        check(&[
            (
                "<T> void a(T other, Suite s) { MessageDigest.getInstance(s.text()); }",
                "MD5 SHA-1 SHA-256",
            ),
            (
                "<Suite> void a(Seal.Suite s) { MessageDigest.getInstance(s.text()); }",
                "MD5 SHA-1 SHA-256",
            ),
        ]);
    }

    #[test]
    fn a_constant_that_is_read_through_an_enum_is_not_listed_alone() {
        let source = file(
            r#"enum Suite { A, B; static final String TEXT = "MD5"; static final String REST = "SHA-1"; }
            void a(Suite s) { MessageDigest.getInstance(Suite.A.TEXT); MessageDigest.getInstance(s.TEXT); }"#,
        );
        let scan = scan_first(&[("Seal.java", &source)]);
        let symbols: Vec<_> = scan
            .findings
            .iter()
            .filter_map(|found| found.symbol.as_deref())
            .collect();
        assert_eq!(
            symbols,
            [
                "Seal.Suite.REST",
                "MessageDigest.getInstance",
                "MessageDigest.getInstance"
            ]
        );
    }

    #[test]
    fn the_name_of_a_constant_is_read_as_its_text_is() {
        let kinds = "enum Kind { MD2, MD5 }";
        for (members, expected) in [
            (
                "void a(Kind k) { MessageDigest.getInstance(k.name()); }",
                "MD2 MD5",
            ),
            (
                "void a() { MessageDigest.getInstance(Kind.MD5.name()); }",
                "MD5",
            ),
            (
                "void a() { Kind k = Kind.MD2; MessageDigest.getInstance(k.name()); }",
                "MD2",
            ),
            (
                r#"void a() { Kind k = Kind.valueOf("MD5"); MessageDigest.getInstance(k.name()); }"#,
                "unknown",
            ),
            // Only `name()` is sure to give it.
            (
                "void a(Kind k) { MessageDigest.getInstance(k.toString()); }",
                "unknown",
            ),
            (
                "void a(Kind k) { MessageDigest.getInstance(k.name(1)); }",
                "unknown",
            ),
        ] {
            assert_eq!(seal(&format!("{kinds}\n{members}")), expected, "{members}");
        }
    }

    #[test]
    fn a_constant_gives_what_the_constructors_it_runs_set() {
        let suite = r#"enum Suite {
                A, B("MD5"), C("SHA-1", 1), D(1, 2, 3);
                private final String text;
                Suite() { this("SHA-256"); }
                Suite(String text) { this.text = text; }
                Suite(String given, int i) { this(given); }
                Suite(int i, int j, int k) { this.text = "SHA-512"; }
                String text() { return text; }
            }"#;
        for (members, expected) in [
            (
                "void a() { MessageDigest.getInstance(Suite.A.text()); }",
                "SHA-256",
            ),
            (
                "void a() { MessageDigest.getInstance(Suite.B.text()); }",
                "MD5",
            ),
            (
                "void a() { MessageDigest.getInstance(Suite.C.text); }",
                "SHA-1",
            ),
            (
                "void a() { MessageDigest.getInstance(Suite.D.text()); }",
                "SHA-512",
            ),
            (
                "void a(boolean b) { Suite s = b ? Suite.A : Suite.C;\n\
                 MessageDigest.getInstance(s.text()); }",
                "SHA-256 SHA-1",
            ),
            (
                "void a(Suite s) { MessageDigest.getInstance(s.text()); }",
                "SHA-256 MD5 SHA-1 SHA-512",
            ),
        ] {
            assert_eq!(seal(&format!("{suite}\n{members}")), expected, "{members}");
        }
        // With no constructor, a field keeps what it is declared with.
        assert_eq!(
            seal(
                r#"enum Suite { A, B; final String text = "MD5"; }
                void a() { MessageDigest.getInstance(Suite.B.text); }"#
            ),
            "MD5"
        );
        // A class in the constructor that sets the field has a constructor
        // of its own, which gets what any call passes.
        assert_eq!(
            seal(
                r#"enum Suite {
                    A("MD5"), B("SHA-1");
                    private String text;
                    Suite(String given) {
                        class Setter { Setter(String set) { text = set; } }
                        new Setter(given);
                    }
                }
                void a() { MessageDigest.getInstance(Suite.A.text); }"#
            ),
            "MD5? SHA-1?"
        );
        // A fallback of the constructor stays beside what the constant passes.
        assert_eq!(
            seal(
                r#"enum Suite {
                    A(null), B("MD5");
                    private final String text;
                    Suite(String text) { if (text == null) text = "SHA-1"; this.text = text; }
                }
                void a() { MessageDigest.getInstance(Suite.B.text); }
                void b() { MessageDigest.getInstance(Suite.A.text); }"#
            ),
            "MD5 SHA-1 SHA-1"
        );
    }

    /// Checks each of `cases`: what is in an enum with the constants `A` and
    /// `B`, and what its field `text` gives for `A` and for `B`.
    fn check_texts(cases: &[(&str, [&str; 2])]) {
        for (body, expected) in cases {
            for (constant, expected) in ["A", "B"].iter().zip(expected) {
                let members = format!(
                    "enum Suite {{ {body} }}\n\
                     void a() {{ MessageDigest.getInstance(Suite.{constant}.text); }}"
                );
                assert_eq!(seal(&members), *expected, "{constant} of {body}");
            }
        }
    }

    #[test]
    fn a_constant_does_not_give_what_its_constructors_replace() {
        check_texts(&[
            // A declared value, which only `A` keeps.
            (
                r#"A, B("SHA-256");
                private String text = "MD5";
                Suite() { }
                Suite(String text) { this.text = text; }"#,
                ["MD5", "SHA-256"],
            ),
            // One that an initializer block replaces, and one it does not.
            (
                r#"A, B("SHA-256");
                private String text = "MD5";
                { text = "SHA-1"; }
                Suite() { }
                Suite(String text) { this.text = text; }"#,
                ["SHA-1", "SHA-256"],
            ),
            // A block that a later one replaces.
            (
                r#"A, B("SHA-256");
                private String text;
                { text = "SHA-1"; }
                { text = "MD5"; }
                Suite() { }
                Suite(String text) { this.text = text; }"#,
                ["MD5", "SHA-256"],
            ),
            // A block above the declaration, which the declared value replaces.
            (
                r#"A, B("SHA-256");
                { text = "SHA-1"; }
                private String text = "MD5";
                Suite() { }
                Suite(String text) { this.text = text; }"#,
                ["MD5", "SHA-256"],
            ),
            // What `this(…)` set, when the caller sets the field after it.
            (
                r#"A("MD5"), B("MD5", 1);
                private String text;
                Suite(String text) { this.text = text; }
                Suite(String text, int i) { this(text); this.text = "SHA-256"; }"#,
                ["MD5", "SHA-256"],
            ),
            // The other way round, as Java 25 allows.
            (
                r#"A(1, 2), B("SHA-256");
                private String text;
                Suite(int i, int j) { this.text = "MD5"; this("SHA-1"); }
                Suite(String text) { this.text = text; }"#,
                ["SHA-1", "SHA-256"],
            ),
            (
                r#"A(1), B(1, 2);
                private String text;
                Suite(int i) { this.text = "MD5"; this(i, i); }
                Suite(int i, int j) { }"#,
                ["MD5", "unknown"],
            ),
            // Twice in one constructor.
            (
                r#"A, B("SHA-256");
                private String text;
                Suite() { text = "MD5"; text = "SHA-1"; }
                Suite(String text) { this.text = text; }"#,
                ["SHA-1", "SHA-256"],
            ),
        ]);
    }

    #[test]
    fn a_constant_gives_each_value_that_may_be_left() {
        check_texts(&[
            // An assignment that may not run leaves both.
            (
                r#"A(null), B("SHA-256");
                private String text = "MD5";
                Suite(String text) { if (text != null) this.text = text; }"#,
                ["MD5", "MD5 SHA-256"],
            ),
            (
                r#"A(null), B("SHA-256");
                private String text = "MD5";
                Suite(String text) { if (text == null) return; this.text = text; }"#,
                ["MD5", "MD5 SHA-256"],
            ),
            // Code that runs once the constant is made can set it again.
            (
                r#"A, B("SHA-256");
                private String text = "MD5";
                Suite() { }
                Suite(String text) { this.text = text; }
                void weaken() { text = "SHA-1"; }"#,
                ["MD5 SHA-1", "SHA-256 SHA-1"],
            ),
            (
                r#"A, B("SHA-256");
                private String text;
                Suite() { Runnable later = () -> text = "MD5"; text = "SHA-1"; }
                Suite(String text) { this.text = text; }"#,
                ["MD5 SHA-1", "SHA-256"],
            ),
            // A read in a constructor sees what was set before it. What is set
            // after it stays too, since a loop could bring that back.
            (
                r#"A(1, 2), B("SHA-256");
                private String first;
                private String text;
                Suite(String text) { first = text; this.text = text; }
                Suite(int i, int j) { this("MD5"); text = first; first = "SHA-1"; }"#,
                ["MD5 SHA-1", "SHA-256"],
            ),
            (
                r#"A(1, 2), B("SHA-256");
                private String first;
                private String text;
                Suite(String text) { first = text; this.text = text; }
                Suite(int i, int j) { this("MD5"); first = "SHA-1"; text = first; }"#,
                ["SHA-1", "SHA-256"],
            ),
            // Another constant that a constructor reads is set up by then, so
            // what the constructor did to its own object does not count.
            (
                r#"A("MD5", 1), B(A);
                private String first = "SHA-1";
                private String text;
                Suite(Suite other) { first = "SHA-256"; text = other.first; }
                Suite(String text, int i) { this.text = text; }"#,
                ["MD5", "SHA-1"],
            ),
            (
                r#"A(null), B(A);
                private String first;
                private String text;
                Suite(Suite other) {
                    text = other == null ? "SHA-1" : other.first;
                    first = "MD5";
                }"#,
                ["SHA-1?", "SHA-1 MD5"],
            ),
            (
                r#"A(null), B(A);
                private String first;
                private String text;
                Suite(Suite other) {
                    text = other == null ? "SHA-1" : other.first;
                    first = "MD5";
                    first = "SHA-256";
                }"#,
                ["SHA-1?", "SHA-1 SHA-256"],
            ),
        ]);
    }

    #[test]
    fn constructors_that_cannot_be_told_apart_leave_a_constant_unread() {
        for (constructors, expected) in [
            // Two that take one argument.
            (
                "Suite(String text) { this.text = text; } Suite(Object o) { this.text = \"SHA-1\"; }",
                "unknown",
            ),
            // One that takes any number.
            (
                "Suite(String text) { this.text = text; } Suite(int... all) { this.text = \"SHA-1\"; }",
                "unknown",
            ),
            // A chain that never ends.
            ("Suite(String text) { this(text); }", "unknown"),
        ] {
            let members = format!(
                "enum Suite {{ A(\"MD5\"); private final String text; {constructors} }}\n\
                 void a() {{ MessageDigest.getInstance(Suite.A.text); }}"
            );
            assert_eq!(seal(&members), expected, "{constructors}");
        }
        // Such a constant can give a name that is not shown, so the names
        // beside it are defaults.
        let suite = r#"enum Suite {
                A("MD5"), B("SHA-1", 1);
                final String text;
                Suite(String text) { this.text = text; }
                Suite(String text, int i) { this.text = text; }
                Suite(String text, long l) { this.text = text; }
            }"#;
        for (members, expected) in [
            (
                "void a(boolean b) { MessageDigest.getInstance(b ? \"SHA-512\" : Suite.B.text); }",
                "SHA-512?",
            ),
            (
                "void a(boolean b) { Suite s = b ? Suite.A : Suite.B;\n\
                 MessageDigest.getInstance(s.text); }",
                "MD5?",
            ),
        ] {
            assert_eq!(seal(&format!("{suite}\n{members}")), expected, "{members}");
        }
    }

    #[test]
    fn a_constant_whose_argument_cannot_be_read_makes_the_others_defaults() {
        let suite = r#"enum Suite {
                A("MD5"), B(System.getProperty("b")), C("");
                private final String text;
                Suite(String text) { this.text = text; }
                String text() { return text; }
            }"#;
        for (members, expected) in [
            (
                "void a(Suite s) { MessageDigest.getInstance(s.text()); }",
                "MD5?",
            ),
            // One that the name cannot hold changes nothing.
            (
                "void a() { MessageDigest.getInstance(Suite.A.text()); }",
                "MD5",
            ),
            (
                "void a() { MessageDigest.getInstance(Suite.B.text()); }",
                "unknown",
            ),
            (
                "void a() { MessageDigest.getInstance(Suite.C.text); }",
                "unknown",
            ),
            (
                "void a(boolean b) { Suite s = b ? Suite.A : Suite.B;\n\
                 MessageDigest.getInstance(s.text()); }",
                "MD5?",
            ),
        ] {
            assert_eq!(seal(&format!("{suite}\n{members}")), expected, "{members}");
        }
    }

    #[test]
    fn a_field_that_other_code_can_set_gives_defaults() {
        for (field, expected) in [
            ("String text;", "MD5?"),
            ("private String text;", "MD5"),
            ("final String text;", "MD5"),
        ] {
            let members = format!(
                "enum Suite {{ A(\"MD5\"); {field} Suite(String text) {{ this.text = text; }}\n\
                 String text() {{ return text; }} }}\n\
                 void a(Suite s) {{ MessageDigest.getInstance(s.text()); }}\n\
                 void b() {{ MessageDigest.getInstance(Suite.A.text); }}"
            );
            assert_eq!(seal(&members), format!("{expected} {expected}"), "{field}");
        }
        // A `private` one that a method of the enum sets holds that too.
        assert_eq!(
            seal(
                r#"enum Suite {
                    A("MD5");
                    private String text;
                    Suite(String text) { this.text = text; }
                    void weaken() { text = "MD2"; }
                }
                void a() { MessageDigest.getInstance(Suite.A.text); }"#
            ),
            "MD5 MD2"
        );
        // Also when it stands after a constructor that the constant does
        // not run.
        assert_eq!(
            seal(
                r#"enum Suite {
                    A("MD5"), B(1, 2);
                    private String text;
                    Suite(String text) { this.text = text; }
                    Suite(int i, int j) { this.text = "SHA-1"; }
                    void weaken() { text = "MD2"; }
                }
                void a() { MessageDigest.getInstance(Suite.A.text); }"#
            ),
            "MD5 MD2"
        );
    }

    #[test]
    fn a_static_field_is_not_one_of_the_object_a_constant_makes() {
        // Every constant sets it, and the last one wins.
        assert_eq!(
            seal(
                r#"enum Suite {
                    A("MD5"), B("SHA-1");
                    private static String last;
                    Suite(String text) { keep(text); }
                    private static void keep(String text) { last = text; }
                    String text() { return last; }
                }
                void a() { MessageDigest.getInstance(Suite.A.text()); }"#
            ),
            "MD5 SHA-1"
        );
        // Java does not let a constructor of an enum set one itself, and
        // such a file is read all the same.
        assert_eq!(
            seal(
                r#"enum Suite {
                    A("MD5"), B("SHA-1");
                    private static String last;
                    Suite(String text) { last = text; }
                }
                void a() { MessageDigest.getInstance(Suite.A.last); }"#
            ),
            "MD5 SHA-1"
        );
    }

    #[test]
    fn an_enum_whose_constants_have_bodies_gives_only_their_names() {
        let suite = r#"enum Suite {
                OLD("MD5") { String text() { return "SHA-1"; } }, NEW("SHA-256");
                final String text;
                Suite(String text) { this.text = text; }
                String text() { return text; }
            }"#;
        for (members, expected) in [
            (
                "void a(Suite s) { MessageDigest.getInstance(s.text()); }",
                "unknown",
            ),
            (
                "void a() { MessageDigest.getInstance(Suite.NEW.text()); }",
                "unknown",
            ),
            (
                "void a() { MessageDigest.getInstance(Suite.NEW.text); }",
                "unknown",
            ),
            (
                "void a(Suite s) { MessageDigest.getInstance(s.name()); }",
                "OLD NEW",
            ),
        ] {
            assert_eq!(seal(&format!("{suite}\n{members}")), expected, "{members}");
        }
    }

    #[test]
    fn a_method_of_an_enum_is_read_as_one_of_the_file_is() {
        let suite = |method: &str| {
            format!(
                "enum Suite {{ A(\"MD5\"), B(\"SHA-1\"); final String text;\n\
                 Suite(String text) {{ this.text = text; }}\n{method} }}\n\
                 void a(Suite s) {{ MessageDigest.getInstance(s.text()); }}"
            )
        };
        for (method, expected) in [
            ("String text() { return this.text; }", "MD5 SHA-1"),
            // Its own literals and branches.
            (
                "String text() { return text == null ? \"SHA-256\" : text; }",
                "SHA-256 MD5 SHA-1",
            ),
            ("static String text() { return \"SHA-512\"; }", "SHA-512"),
            // What another method returns is not followed.
            (
                "String text() { return other(); } String other() { return text; }",
                "unknown",
            ),
            // One that the enum does not declare, or with no body.
            ("String other() { return text; }", "unknown"),
            ("native String text();", "unknown"),
            ("String text(int i) { return text; }", "unknown"),
        ] {
            assert_eq!(seal(&suite(method)), expected, "{method}");
        }
    }

    #[test]
    fn a_method_read_for_what_it_returns_does_not_follow_a_method_of_an_enum() {
        check(&[
            (
                "static String of(Suite s) { return s.text(); }\n\
                 void a() { MessageDigest.getInstance(of(Suite.NEW)); }",
                "unknown",
            ),
            // A field and a name are no methods.
            (
                "static String of(Suite s) { return s.text; }\n\
                 void a() { MessageDigest.getInstance(of(Suite.NEW)); }",
                "SHA-256",
            ),
            (
                "static String of(Suite s) { return s.name(); }\n\
                 void a() { MessageDigest.getInstance(of(Suite.MID)); }",
                "MID",
            ),
        ]);
    }

    #[test]
    fn names_from_an_enum_stand_beside_the_others() {
        check(&[
            (
                "void a(Suite s, boolean b) {\n\
                 MessageDigest.getInstance(b ? \"SHA-512\" : s.text()); }",
                "SHA-512 MD5 SHA-1 SHA-256",
            ),
            // A value that is not shown still makes them defaults.
            (
                "void a(Suite s, String n) {\n\
                 MessageDigest.getInstance(n != null ? n : s.text()); }",
                "MD5? SHA-1? SHA-256?",
            ),
            // Held in a name of its own.
            (
                "void a(Suite s) { String n = s.text(); MessageDigest.getInstance(n); }",
                "MD5 SHA-1 SHA-256",
            ),
            (
                "private final String kept;\nSeal(Suite s) { kept = s.text; }\n\
                 void a() { MessageDigest.getInstance(kept); }",
                "MD5 SHA-1 SHA-256",
            ),
        ]);
    }

    #[test]
    fn an_enum_with_more_names_than_a_call_can_have_is_left_out() {
        let constants: Vec<String> = (1..=9).map(|at| format!("MD{at}")).collect();
        let kinds = format!("enum Kind {{ {} }}", constants.join(", "));
        for (members, expected) in [
            (
                "void a(Kind k) { MessageDigest.getInstance(k.name()); }",
                "unknown",
            ),
            // The call keeps what it has without the enum.
            (
                "void a(Kind k, boolean b) { MessageDigest.getInstance(b ? \"MD5\" : k.name()); }",
                "MD5?",
            ),
            // The constants that the name holds are few enough.
            (
                "void a(boolean b) { Kind k = b ? Kind.MD2 : Kind.MD5;\n\
                 MessageDigest.getInstance(k.name()); }",
                "MD2 MD5",
            ),
        ] {
            assert_eq!(seal(&format!("{kinds}\n{members}")), expected, "{members}");
        }
    }

    #[test]
    fn a_name_that_takes_too_many_steps_to_read_is_left_out() {
        // `length` names that each hold the one before.
        let chain = |kind: &str, length: usize| {
            let links = (1..length).map(|at| format!("{kind} n{at} = n{};", at.saturating_sub(1)));
            links.collect::<Vec<_>>().join(" ")
        };
        let constants = |length: usize| {
            let links = chain("Suite", length);
            let last = length.saturating_sub(1);
            format!(
                "void a() {{ Suite n0 = Suite.NEW; {links}\n\
                 MessageDigest.getInstance(n{last}.text()); }}"
            )
        };
        let texts = |length: usize| {
            let links = chain("String", length);
            let last = length.saturating_sub(1);
            format!(
                "void a() {{ String n0 = Suite.NEW.text; {links}\n\
                 MessageDigest.getInstance(n{last}); }}"
            )
        };
        check(&[
            (&constants(8), "SHA-256"),
            (&constants(9), "unknown"),
            (&texts(6), "SHA-256"),
            (&texts(7), "unknown"),
        ]);
        // The read through the enum is a step of its own.
        let fixed = |length: usize| {
            let links = chain("String", length);
            let last = length.saturating_sub(1);
            format!(
                "enum Kind {{ A; String fixed() {{ return \"SHA-512\"; }} }}\n\
                 void a() {{ String n0 = Kind.A.fixed(); {links}\n\
                 MessageDigest.getInstance(n{last}); }}"
            )
        };
        assert_eq!(seal(&fixed(7)), "SHA-512");
        assert_eq!(seal(&fixed(8)), "unknown");
    }

    #[test]
    fn an_enum_is_read_only_where_its_name_is_sure_to_mean_it() {
        let call = "void a(Suite s) { MessageDigest.getInstance(s.text()); }";
        let nested = |header: &str| {
            file(&format!(
                "{SUITE}\nstatic class In {header} {{ {call}\n\
                 void b() {{ MessageDigest.getInstance(Suite.NEW.text()); }} }}"
            ))
        };
        // `Dock` has a class of that name too, which `In` inherits.
        let dock = "package org.harborline.docks;\n\
                    class Dock { static class Suite { String text() { return \"MD2\"; } } }\n";
        let files = |header: &str| read(&[("Seal.java", &nested(header)), ("Dock.java", dock)]);
        assert_eq!(files(""), "MD5 SHA-1 SHA-256 SHA-256");
        assert_eq!(files("extends Dock"), "unknown unknown");
        // An enum of another file is not read.
        let far = "package org.harborline.docks;\n\
                   enum Kind { A(\"MD5\"); final String text; Kind(String text) { this.text = text; } }\n";
        let near = file(
            "void a(Kind k) { MessageDigest.getInstance(k.text); }\n\
             void b() { MessageDigest.getInstance(Kind.A.text); }",
        );
        assert_eq!(
            read(&[("Seal.java", &near), ("Kind.java", far)]),
            "unknown unknown"
        );
    }

    #[test]
    fn a_file_that_does_not_parse_leaves_only_defaults() {
        check(&[
            (
                "void a(Suite s) { MessageDigest.getInstance(s.text()); }\nvoid b() { int = ; }",
                "MD5? SHA-1? SHA-256?",
            ),
            (
                "void a(Suite s) { MessageDigest.getInstance(s.name()); }\nvoid b() { int = ; }",
                "OLD? MID? NEW?",
            ),
            (
                "void a() { MessageDigest.getInstance(Suite.NEW.text); }\nvoid b() { int = ; }",
                "SHA-256?",
            ),
        ]);
    }

    #[test]
    fn a_key_a_protocol_and_a_curve_are_read_through_an_enum() {
        let kinds = r#"enum Kind {
                A("AES", "TLSv1.2", "secp256r1");
                final String key, protocol, curve;
                Kind(String key, String protocol, String curve) {
                    this.key = key; this.protocol = protocol; this.curve = curve;
                }
                String key() { return key; }
            }"#;
        for (members, expected) in [
            (
                "void a(Kind k, byte[] b) { new SecretKeySpec(b, k.key()); }",
                "AES",
            ),
            (
                "void a(Kind k) { SSLContext.getInstance(k.protocol); }",
                "TLS 1.2",
            ),
            (
                "void a(Kind k) { new java.security.spec.ECGenParameterSpec(k.curve); }",
                "EC-secp256r1",
            ),
        ] {
            assert_eq!(seal(&format!("{kinds}\n{members}")), expected, "{members}");
        }
    }
}
