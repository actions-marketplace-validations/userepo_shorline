//! What the file shows of the type of an expression: above all, whether the
//! file declares it. A method of such a type can do anything, whatever it is
//! called, so its name does not tell what it asks or gives.

use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use tree_sitter::Node;

use super::asks::COUNTING_METHODS;
use super::callers::formal_parameters;
use super::flow::{LocalIndex, Written, brackets_in, children, type_of};
use super::picks::{Around, Named, name_of, passed_by};
use super::{Method, Resolved, TypeIndex, Variable, VariableIndex, is_on_this, text, type_names};
use crate::analyzer::{MAX_VALUE_NODES, argument, branches, unwrapped};
use crate::declarations::BodyIndex;

/// The methods of every object that types often declare again.
const COMMON_METHODS: [&str; 3] = ["equals", "hashCode", "toString"];

/// What is known of the type of an expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// A number, a letter or a truth value, none of which is ever empty.
    Number,
    /// One that another file declares, such as `String`, or an array of those.
    Elsewhere,
    /// The same, but it can give out objects of a type of this file, as
    /// `List<Quay>` and `Quay[]` do.
    Holder,
    /// One that this file declares, where it is known which.
    File(Option<TypeIndex>),
    Unknown,
}

impl Kind {
    /// That of what has one or the other. A type of the file comes first,
    /// since that is what matters here.
    fn or(self, other: Self) -> Self {
        match (self, other) {
            (one, two) if one == two => one,
            (Self::File(_), Self::File(_)) => Self::File(None),
            (own @ Self::File(_), _) | (_, own @ Self::File(_)) => own,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Holder, _) | (_, Self::Holder) => Self::Holder,
            _ => Self::Elsewhere,
        }
    }

    /// Whether no object of a type of the file can come out of it.
    fn is_closed(self) -> bool {
        matches!(self, Self::Number | Self::Elsewhere)
    }
}

/// What the code of a file shows of its types, each part worked out when it
/// is first asked for.
#[derive(Debug, Default)]
pub(super) struct Known<'tree> {
    own: OnceCell<OwnNames>,
    fields: RefCell<HashMap<VariableIndex, FieldType<'tree>>>,
    /// The body of each type that has a name.
    homes: OnceCell<HashMap<TypeIndex, BodyIndex>>,
    /// The parameters of the constructors of each enum, by its body, that get
    /// an object of a type of the file, by their names.
    passed_own: RefCell<HashMap<BodyIndex, Rc<HashSet<String>>>>,
}

/// The names of what the file declares, whichever type has it.
#[derive(Debug)]
struct OwnNames {
    /// Those of the methods, also the ones that a record has for its parts,
    /// without those that every object has.
    methods: HashSet<String>,
    fields: HashSet<String>,
    /// Those of the types that one of the file extends or implements, an
    /// anonymous class too.
    extended: HashSet<String>,
}

/// Where a method is from that is called on a type of the file, on an object
/// of one, or by its name alone inside one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Origin {
    /// This type of the file declares it.
    File(TypeIndex),
    /// A type that another file declares, and nothing in this one changes
    /// what it does.
    Elsewhere,
    /// The same, but this file may replace a method that it calls on the
    /// object, as the `isEmpty()` of many lists calls `size()`.
    Changed,
    Unknown,
}

#[derive(Debug, Clone, Copy)]
struct FieldType<'tree> {
    /// What the field is declared as.
    written: Option<Written<'tree>>,
    /// The kind of what it holds.
    kind: Kind,
}

impl<'tree> Resolved<'tree> {
    fn own_names(&self, source: &[u8]) -> &OwnNames {
        self.kinds.own.get_or_init(|| {
            let components = || self.names.components.keys().map(|(_, name)| name);
            let methods = self.names.method_keys.keys().map(|(name, _)| name);
            let methods = methods.chain(&self.names.variadic).chain(components());
            let fields = self.names.fields.keys().map(|(_, name)| name);
            let extended = self.passed_on(source).values().flatten();
            let extended = extended.flat_map(|ty| &ty.above);
            OwnNames {
                methods: methods
                    .filter(|name| !COMMON_METHODS.contains(&name.as_str()))
                    .cloned()
                    .collect(),
                fields: fields.chain(components()).cloned().collect(),
                extended: extended
                    .chain(&self.names.made_with_body)
                    .cloned()
                    .collect(),
            }
        })
    }

    /// The kind of what is left of the type `written` after an element is
    /// taken out of it `elements` times.
    fn kind_of_type(&self, written: Written<'_>, elements: usize, source: &[u8]) -> Kind {
        let Written { mut ty, mut arrays } = written;
        while ty.kind() == "array_type" {
            let brackets = ty.child_by_field_name("dimensions");
            arrays = arrays.saturating_add(brackets.map_or(0, brackets_in));
            let Some(element) = ty.child_by_field_name("element") else {
                return Kind::Unknown;
            };
            ty = element;
        }
        let kind = self.kind_of_element(ty, source);
        match arrays.checked_sub(elements) {
            Some(0) => kind,
            Some(_) if kind.is_closed() => Kind::Elsewhere,
            Some(_) => Kind::Holder,
            None => Kind::Unknown,
        }
    }

    /// The kind of `ty`, which is no array.
    fn kind_of_element(&self, ty: Node<'_>, source: &[u8]) -> Kind {
        if matches!(
            ty.kind(),
            "boolean_type" | "floating_point_type" | "integral_type"
        ) {
            return Kind::Number;
        }
        let Some(name) = type_names(ty, source).and_then(|mut names| names.pop()) else {
            return Kind::Unknown;
        };
        if &*name == "var" || self.names.type_parameters.contains(&*name) {
            Kind::Unknown
        } else if !self.types_named(&name).is_empty() {
            Kind::File(self.type_named(&name))
        } else if self.is_naming_own(ty, source) {
            Kind::Holder
        } else {
            Kind::Elsewhere
        }
    }

    /// Whether a type of the file, or a type parameter, is named in `ty`, as in
    /// `List<Quay>`. One with more parts than are looked at counts as such.
    fn is_naming_own(&self, ty: Node<'_>, source: &[u8]) -> bool {
        let mut pending = vec![ty];
        let mut looked = 0_usize;
        while let Some(node) = pending.pop() {
            looked = looked.saturating_add(1);
            if looked > MAX_VALUE_NODES {
                return true;
            }
            if node.kind() == "type_identifier" {
                let name = text(node, source);
                if self.names.type_parameters.contains(&name) || !self.types_named(&name).is_empty()
                {
                    return true;
                }
            }
            pending.extend(children(node));
        }
        false
    }

    fn type_of_field(&self, field: VariableIndex, source: &[u8]) -> FieldType<'tree> {
        if let Some(known) = self.kinds.fields.borrow().get(&field) {
            return *known;
        }
        let written = |declared: &Variable<'tree>| {
            let declaration = declared.declaration?;
            let mut walker = declaration.walk();
            let named = declaration
                .children_by_field_name("declarator", &mut walker)
                .find(|part| part.child_by_field_name("name") == Some(declared.declared))?;
            type_of(declaration, named)
        };
        let written = self.declared(field).and_then(written);
        let mut kind = written.map_or(Kind::Unknown, |ty| self.kind_of_type(ty, 0, source));
        if matches!(kind, Kind::Elsewhere | Kind::Holder) && self.is_given_own(field, source) {
            kind = Kind::File(None);
        }
        let known = FieldType { written, kind };
        self.kinds.fields.borrow_mut().insert(field, known);
        known
    }

    /// Whether the code gives `field` an object of a type of the file, also
    /// one that a constant of an enum passes. Where it gives it more than are
    /// looked at, it is taken to.
    fn is_given_own(&self, field: VariableIndex, source: &[u8]) -> bool {
        let Some(declared) = self.declared(field) else {
            return false;
        };
        let changes = self.changes.get(&field).map_or(&[][..], Vec::as_slice);
        if changes.len() > MAX_VALUE_NODES {
            return true;
        }
        let set = changes
            .iter()
            .filter_map(|index| self.names.assignments.get(index.0)?.value);
        let mut given = declared.initializer.into_iter().chain(set).map(unwrapped);
        given.any(|value| {
            self.is_making_own(value, source)
                || value.kind() == "identifier"
                    && declared.owner.is_some_and(|owner| {
                        self.passed_own(owner, source)
                            .contains(&text(value, source))
                    })
        })
    }

    /// Whether `value` makes an object of a type of the file, or of a class
    /// that is written there.
    fn is_making_own(&self, value: Node<'_>, source: &[u8]) -> bool {
        value.kind() == "object_creation_expression"
            && matches!(self.kind_of_made(value, source), Kind::File(_))
    }

    /// The kind of the type that `made`, a `new`, names.
    fn kind_of_made(&self, made: Node<'_>, source: &[u8]) -> Kind {
        if children(made)
            .iter()
            .any(|part| part.kind() == "class_body")
        {
            return Kind::File(None);
        }
        let ty = made.child_by_field_name("type");
        let written = ty.map(|ty| Written { ty, arrays: 0 });
        written.map_or(Kind::Unknown, |ty| self.kind_of_type(ty, 0, source))
    }

    /// The parameters of the constructors of the enum `owner` that get an
    /// object of a type of the file, by their names. Those of its other
    /// constructors that are called alike count as well.
    fn passed_own(&self, owner: TypeIndex, source: &[u8]) -> Rc<HashSet<String>> {
        let homes = self.kinds.homes.get_or_init(|| {
            let bodies = self.names.bodies.iter().enumerate();
            bodies
                .filter_map(|(index, (_, owner))| Some(((*owner)?, BodyIndex(index))))
                .collect()
        });
        let Some(home) = homes.get(&owner) else {
            return Rc::default();
        };
        if let Some(known) = self.kinds.passed_own.borrow().get(home) {
            return Rc::clone(known);
        }
        let mut passed = HashSet::new();
        for constant in self.constants(*home) {
            // One can hand on to the next what it is passed.
            for step in self.steps(*constant).iter().flat_map(|steps| steps.iter()) {
                let declaration = self.names.calls.declaration(step.constructor);
                let parameters = declaration
                    .and_then(|declaration| declaration.child_by_field_name("parameters"))
                    .map_or_else(Vec::new, formal_parameters);
                let arguments = passed_by(step.caller).into_iter().map(unwrapped);
                for (parameter, given) in parameters.into_iter().zip(arguments) {
                    let is_own = self.is_making_own(given, source)
                        || given.kind() == "identifier" && passed.contains(&text(given, source));
                    let name = parameter.child_by_field_name("name").filter(|_| is_own);
                    passed.extend(name.map(|name| text(name, source)));
                }
            }
        }
        let passed = Rc::new(passed);
        let mut known = self.kinds.passed_own.borrow_mut();
        known.insert(*home, Rc::clone(&passed));
        passed
    }

    /// The kind of what `call` gives when it is made on an object of `ty`,
    /// after an element is taken out of it `elements` times; `None` when `ty`
    /// does not show a method of that name.
    fn kind_given_by(
        &self,
        ty: TypeIndex,
        call: Node<'_>,
        elements: usize,
        source: &[u8],
    ) -> Option<Kind> {
        let name = name_of(call, source);
        let count = passed_by(call).len();
        let methods = self.methods_of(ty, &name);
        if methods.len() > MAX_VALUE_NODES {
            return Some(Kind::Unknown);
        }
        let of_type = |ty| self.kind_of_type(ty, elements, source);
        let taking = methods
            .iter()
            .filter_map(|index| self.names.methods.get(index.0))
            .filter(|method| method.arity == count);
        let given = taking.map(|method| {
            let returned = method.returned.map(|ty| Written { ty, arrays: 0 });
            returned.map_or(Kind::Unknown, of_type)
        });
        if let Some(given) = given.reduce(Kind::or) {
            return Some(given);
        }
        let part = self.part_of_record(ty, &name, source);
        part.filter(|_| count == 0).map(of_type)
    }

    /// What the part `name` of the record `ty` is declared as.
    fn part_of_record(&self, ty: TypeIndex, name: &str, source: &[u8]) -> Option<Written<'tree>> {
        self.passed_on_by(ty, source)?.parts.get(name).copied()
    }

    /// Where the method called `name` that takes `count` arguments is from,
    /// when it is called on `ty` or on an object of it.
    pub(super) fn origin_of(
        &self,
        ty: TypeIndex,
        name: &str,
        count: usize,
        source: &[u8],
    ) -> Origin {
        let extended = &self.own_names(source).extended;
        let declared = self.names.types.get(ty.0);
        let mut can_change = declared.is_none_or(|ty| extended.contains(&ty.name));
        // A class comes before the interfaces beside it, and what a class has
        // before what an interface does.
        let mut pending = vec![ty];
        let mut found: Option<TypeIndex> = None;
        let mut looked = 0_usize;
        while let Some(at) = pending.pop() {
            let Some(declared) = self.passed_on_by(at, source) else {
                return Origin::Unknown;
            };
            // Those that are `private`, or `static` in an interface, stay there.
            let is_had = |method: &&Method<'_>| {
                at == ty || !(method.is_private || declared.is_interface && method.is_fixed)
            };
            // Where some are passed, their types can tell this one.
            let is_variadic = self.is_variadic_in(at, name);
            if is_variadic && count > 0 {
                return Origin::Unknown;
            }
            let methods = self.methods_of(at, name).iter();
            let methods = methods.filter_map(|index| self.names.methods.get(index.0));
            if methods.filter(is_had).any(|method| method.arity == count)
                || count == 0 && declared.parts.contains_key(name)
            {
                if !declared.is_interface {
                    return Origin::File(at);
                }
                // Of two interfaces, the one that extends the other counts.
                found = match found {
                    Some(known) if known == at || self.is_under(known, at, source) => found,
                    Some(known) if !self.is_under(at, known, source) => return Origin::Unknown,
                    _ => Some(at),
                };
                continue;
            }
            if is_variadic {
                return Origin::Unknown;
            }
            // A lambda can be what an interface does.
            can_change |= declared.can_replace || at == ty && declared.is_interface;
            for above in declared.above.iter().rev() {
                looked = looked.saturating_add(1);
                match self.types_named(above) {
                    _ if looked > MAX_VALUE_NODES => return Origin::Unknown,
                    [] => {}
                    [only] => pending.push(*only),
                    // It is not known which of them is meant.
                    _ => {
                        let above = vec![std::slice::from_ref(above)];
                        if self.is_passed_on(above, source, |ty| ty.methods.contains(name)) {
                            return Origin::Unknown;
                        }
                        can_change = true;
                    }
                }
            }
        }
        match found {
            Some(found) => Origin::File(found),
            None if can_change => Origin::Changed,
            None => Origin::Elsewhere,
        }
    }

    /// The same for a call by the name alone in `owner`: the method is from
    /// the innermost type around the call that has one, or else from one that
    /// the file imports it from, as far as the file shows it.
    pub(super) fn origin_around(
        &self,
        owner: Option<TypeIndex>,
        name: &str,
        count: usize,
        source: &[u8],
    ) -> Origin {
        let has = |around| match around {
            Around::Type(ty) => self.origin_of(ty, name, count, source),
            Around::Unnamed(body)
                if self.is_in_unnamed(body, source, |ty| ty.methods.contains(name)) =>
            {
                Origin::Unknown
            }
            Around::Unnamed(_) => Origin::Elsewhere,
        };
        self.around(owner)
            .map(has)
            .find(|origin| matches!(origin, Origin::File(_) | Origin::Unknown))
            .unwrap_or_else(|| self.origin_outside(name, count, source))
    }

    /// The same for a method that no type around the call has: one outside
    /// any class, which is not looked into, or one that the file imports with
    /// `import static` from a type of its own.
    pub(super) fn origin_outside(&self, name: &str, count: usize, source: &[u8]) -> Origin {
        let is_passed_on = |from: TypeIndex| {
            let mut methods = self.methods_of(from, name).iter();
            methods.any(|index| {
                let method = self.names.methods.get(index.0);
                // One that is `static`.
                method.is_some_and(|method| {
                    method.arity == count && method.is_fixed && !method.is_private
                })
            })
        };
        let imported = self.imported(source);
        let types = imported.types_with(name);
        let Some(types) = types.filter(|_| !imported.outside.contains(name)) else {
            return Origin::Unknown;
        };
        let mut found = None;
        for ty in types {
            let origin = match ty.map(|ty| self.origin_of(ty, name, count, source)) {
                Some(Origin::File(from)) if is_passed_on(from) => Origin::File(from),
                Some(Origin::Unknown) => Origin::Unknown,
                Some(_) => continue,
                None => Origin::Elsewhere,
            };
            // Of two, what is passed tells which.
            if found.is_some_and(|found| found != origin) {
                return Origin::Unknown;
            }
            found = Some(origin);
        }
        found.unwrap_or(Origin::Elsewhere)
    }

    /// The method of `ty` that `call`, which passes nothing, runs.
    fn method_without_parameters(
        &self,
        ty: TypeIndex,
        call: Node<'_>,
        source: &[u8],
    ) -> Option<&Method<'tree>> {
        let named = self.methods_of(ty, &name_of(call, source)).iter();
        // A type has one such method, among few of that name.
        let mut named = named.take(MAX_VALUE_NODES);
        named.find_map(|index| {
            let method = self.names.methods.get(index.0);
            method.filter(|method| method.arity == 0)
        })
    }
}

impl<'tree> Named<'_, 'tree> {
    /// Whether the file declares a type called `name`.
    pub(super) fn is_own_type(&self, name: &str) -> bool {
        !self.resolved.types_named(name).is_empty()
    }

    /// The name of the type that `node` names, where another file declares
    /// it, as `Objects` in `Objects.isNull(text)`. By the custom of Java, a
    /// name does that the file does not declare and that starts with a
    /// capital, but is not all capitals, as those of constants are.
    pub(super) fn type_elsewhere(&self, node: Node<'tree>, source: &[u8]) -> Option<String> {
        let last = match node.kind() {
            // After the name of a package.
            "field_access" => node
                .child_by_field_name("field")
                .filter(|_| text(node, source).starts_with(char::is_lowercase)),
            "identifier" | "type_identifier" => Some(node),
            _ => None,
        };
        let name = text(last?, source);
        let is_type = name.starts_with(char::is_uppercase)
            && name.contains(char::is_lowercase)
            && !self.is_own_type(&name)
            && !self.resolved.names.enum_words.contains(&name)
            && self.flow.local(node, source).is_none()
            && self
                .resolved
                .field_named(self.owner, node, source)
                .is_none();
        is_type.then_some(name)
    }

    /// Whether the method or the field of an object that `asked` names may be
    /// one that the file declares.
    pub(super) fn may_be_own(&self, asked: Node<'tree>, source: &[u8]) -> bool {
        let Some(object) = asked.child_by_field_name("object") else {
            return false;
        };
        let own = || self.resolved.own_names(source);
        let named = |part| {
            let name = asked.child_by_field_name(part);
            name.map_or_else(String::new, |name| text(name, source))
        };
        match self.kind(object, source) {
            Kind::File(Some(ty)) if asked.kind() == "method_invocation" => {
                self.origin_on(object, ty, asked, source) != Origin::Elsewhere
            }
            Kind::File(_) => true,
            Kind::Elsewhere | Kind::Holder | Kind::Number => false,
            Kind::Unknown if asked.kind() == "field_access" => {
                own().fields.contains(&named("field"))
            }
            Kind::Unknown => own().methods.contains(&named("name")),
        }
    }

    /// Whether `call`, which passes nothing, is made on an object of a type of
    /// the file and may do more than give a field of it.
    pub(super) fn is_working_out(&self, call: Node<'tree>, source: &[u8]) -> bool {
        let Some(object) = call.child_by_field_name("object") else {
            return false;
        };
        let Kind::File(ty) = self.kind(object, source) else {
            return false;
        };
        let ty = match ty.map(|ty| self.origin_on(object, ty, call, source)) {
            Some(Origin::File(ty)) => ty,
            Some(Origin::Elsewhere) => return false,
            Some(Origin::Changed | Origin::Unknown) | None => return true,
        };
        // The part of a record has no method that is written out.
        let Some(method) = self.resolved.method_without_parameters(ty, call, source) else {
            return false;
        };
        let mut code = method.body.map_or_else(Vec::new, children);
        code.retain(|part| !part.is_extra());
        let [only] = code.as_slice() else {
            return true;
        };
        let given = argument(*only, 0).map(unwrapped);
        let is_plain = only.kind() == "return_statement"
            && given.is_some_and(|given| match given.kind() {
                "identifier" => true,
                "field_access" => is_on_this(given),
                _ => false,
            });
        !is_plain
    }

    /// Where the method is from that `call` runs on `object`, which is of
    /// `ty` or names it. No object changes what a `static` one does.
    fn origin_on(
        &self,
        object: Node<'tree>,
        ty: TypeIndex,
        call: Node<'_>,
        source: &[u8],
    ) -> Origin {
        let is_type = || {
            self.flow.local(object, source).is_none()
                && self
                    .resolved
                    .field_named(self.owner, object, source)
                    .is_none()
                && self.is_own_type(&text(object, source))
        };
        let count = passed_by(call).len();
        match self
            .resolved
            .origin_of(ty, &name_of(call, source), count, source)
        {
            Origin::Changed if is_type() => Origin::Elsewhere,
            origin => origin,
        }
    }

    /// These names inside `function`, a lambda that a method of `object`
    /// calls: what it is passed is of a type elsewhere where all that `object`
    /// can give is.
    pub(super) fn within(
        &self,
        function: Node<'tree>,
        object: Option<Node<'tree>>,
        source: &[u8],
    ) -> Self {
        let is_closed = object.is_some_and(|object| self.kind(object, source) == Kind::Elsewhere);
        Self {
            lambda: is_closed.then_some(function),
            ..*self
        }
    }

    /// The kind of what `node`, an expression or the name of a type, gives.
    pub(super) fn kind(&self, node: Node<'tree>, source: &[u8]) -> Kind {
        let mut left = MAX_VALUE_NODES;
        self.kind_of(node, 0, &mut left, source)
    }

    /// The kind of what `node` gives, after an element is taken out of it
    /// `elements` times. Looks at `left` more expressions.
    fn kind_of(&self, node: Node<'tree>, elements: usize, left: &mut usize, source: &[u8]) -> Kind {
        let Some(rest) = left.checked_sub(1) else {
            return Kind::Unknown;
        };
        *left = rest;
        let part = |name| node.child_by_field_name(name);
        let of_type = |ty| self.resolved.kind_of_type(ty, elements, source);
        match node.kind() {
            "parenthesized_expression" => {
                let inner = argument(node, 0);
                inner.map_or(Kind::Unknown, |inner| {
                    self.kind_of(inner, elements, left, source)
                })
            }
            "array_access" => {
                let elements = elements.saturating_add(1);
                part("array").map_or(Kind::Unknown, |array| {
                    self.kind_of(array, elements, left, source)
                })
            }
            "cast_expression" => {
                let mut walker = node.walk();
                let types: Vec<_> = node.children_by_field_name("type", &mut walker).collect();
                match *types.as_slice() {
                    [ty] => of_type(Written { ty, arrays: 0 }),
                    _ => Kind::Unknown,
                }
            }
            "array_creation_expression" => {
                let arrays = children(node).into_iter().map(|part| match part.kind() {
                    "dimensions_expr" => 1,
                    "dimensions" => brackets_in(part),
                    _ => 0,
                });
                let arrays = arrays.sum();
                part("type").map_or(Kind::Unknown, |ty| of_type(Written { ty, arrays }))
            }
            "assignment_expression" => part("left").map_or(Kind::Unknown, |changed| {
                self.kind_of(changed, elements, left, source)
            }),
            "ternary_expression" => {
                let sides = branches(node).map(|side| self.kind_of(side, elements, left, source));
                sides.reduce(Kind::or).unwrap_or(Kind::Unknown)
            }
            "field_access" | "identifier" => self.kind_of_name(node, elements, left, source),
            "method_invocation" => self.kind_of_call(node, elements, left, source),
            "object_creation_expression" => {
                let kind = self.resolved.kind_of_made(node, source);
                let is_holding = kind == Kind::Elsewhere
                    && !passed_by(node)
                        .into_iter()
                        .all(|passed| self.is_closed(passed, left, source));
                if is_holding { Kind::Holder } else { kind }
            }
            "binary_expression" => {
                let is_sum = part("operator").is_some_and(|operator| operator.kind() == "+");
                let sides = ["left", "right"].map(part).into_iter().flatten();
                let mut sides = sides.map(|side| self.kind_of(side, 0, left, source));
                // What is no number is a text.
                if is_sum && !sides.all(|side| side == Kind::Number) {
                    Kind::Elsewhere
                } else {
                    Kind::Number
                }
            }
            "class_literal" => {
                let ty = argument(node, 0).map(|ty| Written { ty, arrays: 0 });
                match ty.map(|ty| self.resolved.kind_of_type(ty, 0, source)) {
                    Some(kind) if kind.is_closed() => Kind::Elsewhere,
                    _ => Kind::Holder,
                }
            }
            "this" => Kind::File(self.owner),
            "string_literal" => Kind::Elsewhere,
            "false"
            | "instanceof_expression"
            | "true"
            | "unary_expression"
            | "update_expression" => Kind::Number,
            // `null` can stand for any type, and leaves it to what is beside it.
            kind if kind.ends_with("_literal") => Kind::Number,
            _ => Kind::Unknown,
        }
    }

    /// The kind of what `name` holds, or of the type that it names itself.
    fn kind_of_name(
        &self,
        name: Node<'tree>,
        elements: usize,
        left: &mut usize,
        source: &[u8],
    ) -> Kind {
        if let Some(local) = self.flow.local(name, source) {
            return self.kind_of_local(local, elements, left, source);
        }
        let resolved = self.resolved;
        let of_field = |field| {
            let known = resolved.type_of_field(field, source);
            match known.written {
                Some(written) if elements > 0 => resolved.kind_of_type(written, elements, source),
                _ => known.kind,
            }
        };
        if let Some(field) = resolved.field_named(self.owner, name, source) {
            return of_field(field);
        }
        let word = text(name, source);
        if self.is_own_type(&word) {
            return Kind::File(resolved.type_named(&word));
        }
        if self.type_elsewhere(name, source).is_some() {
            return Kind::Elsewhere;
        }
        let part = |part| name.child_by_field_name(part);
        let (Some(object), Some(field)) = (part("object"), part("field")) else {
            return Kind::Unknown;
        };
        let field = text(field, source);
        match self.kind_of(object, 0, left, source) {
            Kind::Elsewhere | Kind::Holder if field == "length" => Kind::Number,
            Kind::Elsewhere => Kind::Elsewhere,
            Kind::File(Some(ty)) => {
                let declared = resolved.names.fields.get(&(ty, field.clone())).copied();
                let is_constant = || resolved.names.enum_words.contains(&field);
                let of_part = |ty| resolved.kind_of_type(ty, elements, source);
                declared
                    .map(of_field)
                    .or_else(|| resolved.part_of_record(ty, &field, source).map(of_part))
                    .or_else(|| is_constant().then_some(Kind::File(Some(ty))))
                    .unwrap_or(Kind::Unknown)
            }
            _ => Kind::Unknown,
        }
    }

    /// The kind of what `local` holds.
    fn kind_of_local(
        &self,
        local: LocalIndex,
        elements: usize,
        left: &mut usize,
        source: &[u8],
    ) -> Kind {
        let written = self.flow.type_of(local);
        let is_open = written.is_none_or(|written| written.is_var(source));
        if is_open
            && self
                .lambda
                .is_some_and(|lambda| self.flow.is_declared_in(local, lambda))
        {
            return Kind::Elsewhere;
        }
        let Some(written) = written else {
            return Kind::Unknown;
        };
        let given = || self.flow.values(local).unwrap_or_default().into_iter();
        // What it is first given tells the type.
        if is_open {
            return given().next().map_or(Kind::Unknown, |value| {
                self.kind_of(value, elements, left, source)
            });
        }
        let kind = self.resolved.kind_of_type(written, elements, source);
        let can_hold_own = matches!(kind, Kind::Elsewhere | Kind::Holder)
            && elements == 0
            && !self.flow.is_text_or_number(local);
        if !can_hold_own {
            return kind;
        }
        let given = given().map(|value| self.kind_of(value, 0, left, source));
        let own = given.filter(|kind| matches!(kind, Kind::File(_)));
        own.reduce(Kind::or).unwrap_or(kind)
    }

    /// The kind of what `call` gives.
    fn kind_of_call(
        &self,
        call: Node<'tree>,
        elements: usize,
        left: &mut usize,
        source: &[u8],
    ) -> Kind {
        let Some(object) = call.child_by_field_name("object") else {
            return self.kind_of_own_call(call, elements, source);
        };
        match self.kind_of(object, 0, left, source) {
            Kind::File(Some(ty)) => self.kind_from(
                self.origin_on(object, ty, call, source),
                call,
                elements,
                source,
            ),
            Kind::Elsewhere | Kind::Holder
                if COUNTING_METHODS.contains(&&*name_of(call, source)) =>
            {
                Kind::Number
            }
            // One of a type elsewhere, unless it gives what it is passed, as
            // `Objects.requireNonNull(quay)` does.
            Kind::Elsewhere => {
                let is_closed = passed_by(call)
                    .into_iter()
                    .all(|passed| self.is_closed(passed, left, source));
                if is_closed {
                    Kind::Elsewhere
                } else {
                    Kind::Unknown
                }
            }
            _ => Kind::Unknown,
        }
    }

    /// The kind of what `call`, the call of a method by its name alone, gives:
    /// one of the type of the code, or of the nearest around it that has one
    /// of that name, or one that the file imports from a type of its own.
    fn kind_of_own_call(&self, call: Node<'tree>, elements: usize, source: &[u8]) -> Kind {
        let resolved = self.resolved;
        let name = name_of(call, source);
        let count = passed_by(call).len();
        for around in resolved.around(self.owner) {
            // It may have one from a type that another file declares.
            let Around::Type(ty) = around else {
                return Kind::Unknown;
            };
            let origin = resolved.origin_of(ty, &name, count, source);
            if matches!(origin, Origin::File(_) | Origin::Unknown)
                || resolved.has_types_above(ty, source)
            {
                return self.kind_from(origin, call, elements, source);
            }
        }
        let origin = resolved.origin_outside(&name, count, source);
        self.kind_from(origin, call, elements, source)
    }

    /// The kind of what `call` gives, whose method is from `origin`.
    fn kind_from(&self, origin: Origin, call: Node<'tree>, elements: usize, source: &[u8]) -> Kind {
        let Origin::File(from) = origin else {
            return Kind::Unknown;
        };
        let given = self.resolved.kind_given_by(from, call, elements, source);
        given.unwrap_or(Kind::Unknown)
    }

    /// Whether no object of a type of the file comes with `passed`, an
    /// argument of a method of a type elsewhere. A function brings none when
    /// what it gives is no such object.
    fn is_closed(&self, passed: Node<'tree>, left: &mut usize, source: &[u8]) -> bool {
        match passed.kind() {
            "method_reference" => {
                argument(passed, 0).is_some_and(|of| self.type_elsewhere(of, source).is_some())
            }
            "lambda_expression" => {
                let inside = Self {
                    lambda: Some(passed),
                    ..*self
                };
                passed
                    .child_by_field_name("body")
                    .is_some_and(|body| inside.kind_of(body, 0, left, source).is_closed())
            }
            _ => self.kind_of(passed, 0, left, source).is_closed(),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::analyzer::MAX_VALUE_NODES;
    use crate::search::tests::read;

    /// What `Kind.B.digest()` reads, which gives "MD5" when `question` holds and
    /// "SHA-1" otherwise. The code before it and the members of the enum give
    /// it names to ask. The class `Quay` has methods with the names that ask
    /// for nothing, or keep a text, for other types.
    fn asked(question: &str) -> String {
        asked_of("Kind", question)
    }

    /// The same for an enum that starts with `kind`, its name and what it
    /// implements.
    fn asked_of(kind: &str, question: &str) -> String {
        let file = format!(
            "package org.harborline.docks;\nimport java.security.*;\nimport java.util.*;\n\
             class Seal {{\n\
             static class Quay {{ int i; int length; String sign; List<String> all; Quay next;\n\
             Quay(int i) {{ this.i = i; }} Quay(String s) {{ sign = s; i = s.length() - 3; }}\n\
             static Quay of(String s) {{ return new Quay(s); }} Quay[] quays() {{ return null; }}\n\
             boolean isEmpty() {{ return i == 0; }} int size() {{ return i; }}\n\
             boolean isPresent() {{ return i > 0; }} String trim() {{ return i == 0 ? null : \"\"; }}\n\
             String get() {{ return i == 0 ? null : \"\"; }} String look() {{ return all.get(i); }}\n\
             String sign() {{ return sign; }} String mark() {{ /* The same. */ return this.sign; }}\n\
             String next() {{ return next.sign; }}\n\
             String both() {{ all.clear(); return sign; }} String over(int i) {{ return sign; }}\n\
             String over() {{ return over(1); }} Quay self() {{ return this; }}\n\
             Quay far() {{ return this; }} String far(int i) {{ return \"\"; }} <T> T made() {{ return null; }}\n\
             }}\n\
             interface Dock {{ default Quay sign(int i) {{ return QUAY; }} default Quay pick(String s) {{ return QUAY; }} }}\n\
             record Pier(String sign, Quay quay) implements Dock {{ }} record Slip(String look) {{ }}\n\
             enum Mode {{ ON; Quay quay() {{ return QUAY; }} }}\n\
             static final Quay QUAY = new Quay(1); static final Pier PIER = new Pier(\"a\", QUAY);\n\
             static class Load extends ArrayList<String> {{ int i; Load(int i) {{ this.i = i; }}\n\
             Load(String s) {{ i = s.length() - 3; }} public boolean isEmpty() {{ return i == 0; }} }}\n\
             static <T extends Quay> boolean bare(T some) {{ return some.isEmpty(); }}\n\
             static String wide(String s) {{ return s; }} static <T> T same(T some) {{ return some; }}\n\
             static <T> boolean few(T[] all) {{ return all.length == 0; }}\n\
             static <T extends Quay> boolean first(List<T> all) {{ return all.getFirst().isEmpty(); }}\n\
             static String sum(String a, String b) {{ return a + b; }}\n\
             static Quay sum(Quay... all) {{ return all[0]; }} static String pick(String s) {{ return s; }}\n\
             enum {kind} {{ A(0, \"MD5\"), B(1, \"SHA-1\"); static int count;\n\
             final int at; final String t; final String[] own = {{ \"a\" }};\n\
             final Quay quay = new Quay(1); final Object any = quay; final Quay[] row = {{ quay }};\n\
             final Quay rows[] = {{ quay }}; final List<Quay> list = List.of(quay);\n\
             final Map.Entry<String, List<Quay>> deep = null; final List<String> load = new Load(1);\n\
             final List<String> late; final List<String> plain = List.of(\"a\");\n\
             final List<String> here = new ArrayList<>() {{ public boolean isEmpty() {{ return at == 0; }} }};\n\
             final Pier pier = new Pier(\"a\", quay);\n\
             Kind(int i, String s) {{ at = i; t = s; late = new Load(i); }}\n\
             String text() {{ return t; }} String text(int i) {{ return t; }} Quay quay() {{ return quay; }}\n\
             String[] parts() {{ return own; }} String parts[] = {{ \"a\" }};\n\
             String or() {{ return t; }} Quay or(Quay other) {{ return other; }}\n\
             Object or(String other) {{ return other; }}\n\
             String digest() {{ String part; var held = t; var kept = quay; var each = list;\n\
             var made = new Quay[] {{ quay }}; List<String> local = new Load(t); var still = QUAY;\n\
             List<String> fixed = new Load(1);\n\
             return {question} ? \"MD5\" : \"SHA-1\"; }} }}\n\
             void a() {{ MessageDigest.getInstance(Kind.B.digest()); }}\n}}\n"
        );
        read(&[("Seal.java", &file)])
    }

    #[test]
    fn a_text_is_told_from_an_object_of_a_type_of_the_file() {
        for question in [
            // What a method of the file is declared to give.
            "text().isEmpty()",
            "this.text().isEmpty()",
            "text(1).isEmpty()",
            "or().isEmpty()",
            "text().trim().isEmpty()",
            "wide(t).isEmpty()",
            "quay.sign().isEmpty()",
            "parts()[0].isEmpty()",
            "wide(quay.sign()).isEmpty()",
            "pier.sign().isEmpty()",
            // An element of an array, and a part of an object.
            "own[0].isEmpty()",
            "Objects.requireNonNull(own)[0].isEmpty()",
            "few(own)",
            "new String[] { t }[0].isEmpty()",
            "new String[][] { { t } }[0][0].isEmpty()",
            "quay.sign.isEmpty()",
            "pier.sign.isEmpty()",
            // What a type elsewhere gives.
            "t.toLowerCase(Locale.ROOT).isEmpty()",
            "Objects.toString(t, \"\").isEmpty()",
            "Objects.requireNonNull(text()).isEmpty()",
            "Optional.ofNullable(t).isPresent()",
            "Optional.ofNullable(t).get().isEmpty()",
            "Optional.ofNullable(t).map(String::trim).isPresent()",
            "Optional.ofNullable(t).map(s -> s.trim()).isPresent()",
            "Optional.ofNullable(t).map((String s) -> s.trim()).isPresent()",
            "Optional.ofNullable(t).map((var s) -> s.trim()).isPresent()",
            "org.harborline.Texts.trim(t).isEmpty()",
            // What stands for one of several, or is put together.
            "(t == null ? \"\" : t).isEmpty()",
            "(t + 1).isEmpty()",
            "(part = t).isEmpty()",
            "((String) any).isEmpty()",
            "held.isEmpty()",
            "plain.isEmpty()",
            // The length of an array of objects is that of an array.
            "row.length == 0",
            "rows.length == 0",
            "made.length == 0",
            // What only gives a field may be `null` as the field may.
            "quay.sign() == null",
            "quay.mark() == null",
            "pier.sign() == null",
            "Objects.isNull(quay.sign())",
        ] {
            let read = asked(question);
            assert!(!read.contains("unknown"), "{question}: {read}");
        }
    }

    #[test]
    fn what_a_type_of_the_file_does_is_not_told_by_its_name() {
        for question in [
            // By a cast, an array, a method or a name.
            "((Quay) any).isEmpty()",
            "((Runnable & Quay) any).isEmpty()",
            "row[0].isEmpty()",
            "rows[0].isEmpty()",
            "made[0].isEmpty()",
            "quay().isEmpty()",
            "or(quay).isEmpty()",
            "quay.self().isEmpty()",
            "Quay.of(t).isEmpty()",
            "new Quay[] { quay }[0].isEmpty()",
            "(count == 0 ? null : quay).isEmpty()",
            "(count == 0 ? quay : pier).isEmpty()",
            "(count == 0 ? new Slip(null) : quay).look() == null",
            "(count == 0 ? quay : new Slip(null)).look() == null",
            "same(quay).isEmpty()",
            "same(quay).length == 0",
            "Objects.requireNonNull(row)[0].isEmpty()",
            "(count == 0 ? list : plain).getFirst().isEmpty()",
            "first(list)",
            "kept.isEmpty()",
            "pier.quay().isEmpty()",
            "pier.quay.isEmpty()",
            "bare(quay)",
            // Out of what holds one.
            "list.getFirst().isEmpty()",
            "list.stream().findFirst().get().isEmpty()",
            "each.getFirst().isEmpty()",
            "deep.getValue().getFirst().isEmpty()",
            "List.of(quay).getFirst().isEmpty()",
            "new ArrayList<>(list).getFirst().isEmpty()",
            "Objects.requireNonNull(quay).isEmpty()",
            "Optional.of(t).map(Quay::new).get().isEmpty()",
            "Optional.of(t).map(s -> new Quay(s)).get().isEmpty()",
            "Optional.of(t).map(s -> { return new Quay(s); }).get().isEmpty()",
            "Optional.of(t).map(s -> Optional.of(quay)).get().get().isEmpty()",
            "quay.made().isEmpty()",
            "Far.make(Quay.class, t).isEmpty()",
            // A list of a class of the file.
            "load.isEmpty()",
            "late.isEmpty()",
            "here.isEmpty()",
            "local.isEmpty()",
            // What it works out can be `null` for some of the constants.
            "quay.get() == null",
            "quay.look() == null",
            "quay.next() == null",
            "quay.both() == null",
            "quay.over() == null",
            "quay.far(at) == null",
            "quay.get(at) == null",
            "kept.look() == null",
        ] {
            assert_eq!(asked(question), "unknown", "{question}");
        }
    }

    #[test]
    fn a_number_is_not_asked_for_nothing() {
        for number in [
            "at",
            "at + 1",
            "-at",
            "(at)",
            "(int) at",
            "at == 0",
            "at == 0 ? 1 : at",
            "quay.i + at",
            "own.length",
            "row.length",
            "own.length - at",
            "at == Far.at()",
            "count == 0 ? null : at",
            "t.length() + at",
        ] {
            for question in ["Far.isEmpty(#)", "Far.size(#) == 0", "Far.trim(#) == null"] {
                let question = question.replace('#', number);
                assert_eq!(asked(&question), "unknown", "{question}");
            }
        }
        for question in [
            "Far.isEmpty(t)",
            "Far.size(t) == 0",
            "Far.isEmpty(t + at)",
            "Far.isEmpty(\"\" + at)",
        ] {
            assert_eq!(asked(question), "MD5 SHA-1", "{question}");
        }
    }

    /// Asks the text of the constant for nothing, or in its place what `other`
    /// gives. That can be done by the name `isEmpty` alone, unless `other` can
    /// be of a type of the file. The two need not fit each other, as they do in
    /// code that compiles, which shows the type of `other` by itself.
    fn asked_beside(other: &str) -> String {
        asked(&format!("(count == 0 ? {other} : t).isEmpty()"))
    }

    #[test]
    fn what_can_give_an_object_of_a_type_of_the_file_is_told() {
        for own in [
            "QUAY",
            "new Quay(1)",
            "Quay.of(null)",
            "QUAY.far()",
            "QUAY.quays()[0]",
            "PIER.quay()",
            "PIER.sign(1)",
            "Mode.ON.quay()",
            "sum(QUAY, QUAY)",
            "same(QUAY)",
            "still",
            "fixed",
            "Far.make(Quay.class)",
            "Far.make(new Quay[1])",
            "Far.make(List.of(QUAY))",
            "Optional.of(1).map(Quay::new).get()",
            "Optional.of(1).map(i -> still).get()",
            "Optional.of(1).map(i -> new Quay(i)).get()",
        ] {
            assert_eq!(asked_beside(own), "unknown", "{own}");
        }
        for text in [
            "null",
            "QUAY.far(1)",
            "QUAY.sign",
            "PIER.sign()",
            "wide(null)",
            "pick(null)",
            "(new String[1])[0]",
            "(new String[1][1])[0][0]",
            "Far.make(String.class)",
            "Far.make(new String[1])",
            "Optional.of(1).map(String::valueOf).get()",
            "Optional.of(1).map(i -> i + 1).get()",
        ] {
            assert_eq!(asked_beside(text), "MD5 SHA-1", "{text}");
        }
    }

    #[test]
    fn a_method_from_above_comes_before_one_of_the_class_around() {
        for kind in ["Kind implements Dock", "Kind implements Far"] {
            let read = asked_of(kind, "(count == 0 ? pick(null) : t).isEmpty()");
            assert_eq!(read, "unknown", "{kind}");
        }
    }

    /// What `Kind.B.digest()` reads, which gives "MD5" when `question` holds.
    /// It asks that of the field `quay`, whose type `Quay` is one of `types`.
    /// `question` can also be all the code up to there, with its `return`.
    fn asked_of_quay(types: &str, question: &str) -> String {
        let start = if question.contains("return") {
            ""
        } else {
            "return "
        };
        let file = format!(
            "package org.harborline.docks;\nimport java.security.*;\nimport java.util.*;\n\
             class Seal {{\n{types}\n\
             enum Kind {{ A(\"MD5\", null), B(\"SHA-1\", null); final String t; final Quay quay;\n\
             Kind(String s, Quay q) {{ t = s; quay = q; }}\n\
             String digest() {{ {start}{question} ? \"MD5\" : t; }} }}\n\
             void a() {{ MessageDigest.getInstance(Kind.B.digest()); }}\n}}\n"
        );
        read(&[("Seal.java", &file)])
    }

    #[test]
    fn a_method_from_a_type_above_is_as_plain_as_one_of_its_own() {
        let pier = "class Pier { String s; String sign() { return s; } }";
        for quay in [
            "class Quay extends Pier { }",
            "class Quay extends Dock { } class Dock extends Pier { }",
            "class Quay extends Pier { String sign(int i) { return i == 0 ? null : s; } }",
            // A class comes before an interface.
            "class Quay extends Pier implements Dock { } interface Dock { String sign(); }",
            // The one with no parameters is what a call without arguments runs.
            "class Quay extends Pier { String sign() { return s; } String sign(int... i) { return s; } }",
            // What asks the result goes by its type, not by another class.
            "class Quay extends Pier { } class Dock { boolean isEmpty() { return true; } }",
        ] {
            let types = format!("{pier} {quay}");
            for question in ["quay.sign() == null", "quay.sign().isEmpty()"] {
                let read = asked_of_quay(&types, question);
                assert_eq!(read, "MD5 SHA-1", "{quay} {question}");
            }
        }
        for types in [
            "class Pier { int i; String sign() { return i == 0 ? null : \"\"; } }\n\
             class Quay extends Pier { }",
            "class Pier { int i; String sign() { return i == 0 ? null : \"\"; } }\n\
             class Quay extends Pier { String sign(int i) { return \"\"; } }",
            "class Quay { int i; private String sign() { return i == 0 ? null : \"\"; } }",
            "interface Quay { String sign(); }",
            "interface Pier { String sign(); } class Quay extends Far implements Pier { }",
            // It is not known which of them is meant.
            "class Dock { static class Pier { String s; String sign() { return s; } } }\n\
             class Pier { String s; String sign() { return s; } } class Quay extends Pier { }",
            "class Quay extends Pier { } class Pier extends Quay { }",
        ] {
            let read = asked_of_quay(types, "quay.sign() == null");
            assert_eq!(read, "unknown", "{types}");
        }
    }

    #[test]
    fn of_two_interfaces_the_one_that_extends_the_other_counts() {
        let plain = "default String sign() { return S; }";
        let other = "default String sign() { return size() == 0 ? null : \"\"; }";
        let quay = |above: &str, low: &str, high: &str| {
            let types = format!(
                "interface Pier {{ String S = \"\"; {low} }} interface Dock extends Pier {{ {high} }}\n\
                 interface Slip extends Pier {{ }} interface Mole extends Slip, Dock {{ }}\n\
                 interface Reef {{ {low} }} class Quay {above} {{ }}\n\
                 class Base implements Pier {{ }} class Own implements Pier {{ {low} }}"
            );
            asked_of_quay(&types, "quay.sign() == null")
        };
        for above in [
            "implements Dock",
            "implements Slip, Dock",
            "implements Dock, Slip",
            "implements Pier, Dock",
            "implements Dock, Pier",
            "implements Mole",
            "implements Slip, Mole",
            "extends Base implements Dock",
        ] {
            assert_eq!(quay(above, plain, other), "unknown", "{above}");
            assert_eq!(quay(above, other, plain), "MD5 SHA-1", "{above}");
        }
        // What a class has comes before that.
        let above = "extends Own implements Dock";
        assert_eq!(quay(above, plain, other), "MD5 SHA-1");
        // Of two that have nothing to do with each other, none does.
        for above in ["implements Pier, Reef", "implements Reef, Pier"] {
            assert_eq!(quay(above, plain, other), "unknown", "{above}");
        }
    }

    #[test]
    fn what_a_method_gives_is_told_where_the_file_imports_it_or_has_it_around() {
        let text = "static String look(String s) { return s; }";
        let quay = "static Quay look(String s) { return new Quay(s); }";
        for (import, seal) in [
            (
                "import static org.harborline.docks.Seal.Texts.look;",
                "static class Texts { LOOK } KIND void a() { RUN }",
            ),
            (
                "import static org.harborline.docks.Seal.Texts.*;",
                "static class Texts { LOOK } KIND void a() { RUN }",
            ),
            ("", "LOOK void a() { KIND RUN }"),
        ] {
            for (look, expected) in [(text, "MD5 SHA-1"), (quay, "unknown")] {
                let read = asked_about_look(import, &seal.replace("LOOK", look));
                assert_eq!(read, expected, "{import} {look} {seal}");
            }
        }
        // A class with no name can have one of its own, or from its type.
        for made in ["Object", "Far"] {
            let own = if made == "Far" { "" } else { quay };
            let seal =
                format!("{text} Object o = new {made}() {{ {own} KIND void b() {{ RUN }} }};");
            assert_eq!(asked_about_look("", &seal), "unknown", "{seal}");
        }
    }

    /// What `Kind.B.digest()` reads, which asks whether what `look` gives for
    /// the text of the constant is empty. `KIND` in `seal`, what the class
    /// around it has, is the enum, and `RUN` the call.
    fn asked_about_look(import: &str, seal: &str) -> String {
        let kind = "enum Kind { A(\"MD5\"), B(\"SHA-1\"); final String t; Kind(String s) { t = s; }\n\
                    String digest() { return look(t).isEmpty() ? \"MD5\" : t; } }";
        let run = "MessageDigest.getInstance(Kind.B.digest());";
        let seal = seal.replace("KIND", kind).replace("RUN", run);
        let file = format!(
            "package org.harborline.docks;\nimport java.security.*;\n{import}\nclass Seal {{\n\
             static class Quay {{ String s; Quay(String s) {{ this.s = s; }}\n\
             boolean isEmpty() {{ return s.length() == 3; }} }}\n{seal}\n}}\n"
        );
        read(&[("Seal.java", &file)])
    }

    #[test]
    fn a_method_from_a_type_elsewhere_goes_by_its_name_where_nothing_changes_it() {
        let load = "extends ArrayList<String>";
        let size = "public int size() { return 0; }";
        for (types, expected) in [
            ("class Quay LOAD { }", "MD5 SHA-1"),
            ("class Quay LOAD { Quay() { } }", "MD5 SHA-1"),
            (
                "class Quay LOAD { static Quay of() { return null; } private void sort() { } }",
                "MD5 SHA-1",
            ),
            (
                "class Quay extends Pier { } class Pier LOAD { }",
                "MD5 SHA-1",
            ),
            (
                "class Quay LOAD { } class Pier { SIZE boolean isEmpty() { return true; } }",
                "MD5 SHA-1",
            ),
            // The `isEmpty()` of Java calls `size()`.
            ("class Quay LOAD { SIZE }", "unknown"),
            (
                "class Quay extends Pier { } class Pier LOAD { SIZE }",
                "unknown",
            ),
            (
                "class Quay LOAD { } class Pier extends Quay { SIZE }",
                "unknown",
            ),
            (
                "enum Quay implements CharSequence { A; public int length() { return 0; } }",
                "unknown",
            ),
            (
                "class Quay LOAD { } Quay own = new Quay() { SIZE };",
                "unknown",
            ),
            ("class Quay LOAD { } Quay own = new Quay();", "MD5 SHA-1"),
            // It is not known which of them is meant.
            (
                "class Quay extends Pier { } class Pier LOAD { } class Dock { class Pier { SIZE } }",
                "unknown",
            ),
            ("enum Quay { A { SIZE } }", "unknown"),
            ("enum Quay { A }", "MD5 SHA-1"),
            // Each part of a record is a method, and a lambda can be one.
            ("record Quay(int size) implements Far { }", "unknown"),
            ("record Quay() implements Far { }", "MD5 SHA-1"),
            ("interface Quay extends Far { }", "unknown"),
            (
                "class Quay LOAD implements Pier { } interface Pier { }",
                "MD5 SHA-1",
            ),
        ] {
            let types = types.replace("LOAD", load).replace("SIZE", size);
            let read = asked_of_quay(&types, "quay.isEmpty()");
            assert_eq!(read, expected, "{types}");
        }
        let variadic = "class Quay { static boolean isEmpty(String... s) { return true; } }";
        assert_eq!(asked_of_quay(variadic, "Quay.isEmpty(t)"), "unknown");
        // The parts of a record with no type above it replace nothing.
        let part = "record Quay(String s) { }";
        assert_eq!(
            asked_of_quay(part, "quay.toString().isEmpty()"),
            "MD5 SHA-1"
        );
        // No object changes what a `static` one does.
        let more = "class Quay extends Far { int far() { return 1; } }";
        assert_eq!(asked_of_quay(more, "Quay.isEmpty(t)"), "MD5 SHA-1");
        assert_eq!(asked_of_quay(more, "quay.isEmpty()"), "unknown");
        let local = "Quay Quay = quay; return Quay.isEmpty()";
        assert_eq!(asked_of_quay(more, local), "unknown");
        for (code, expected) in [("s == null", "MD5 SHA-1"), ("s.length() == 3", "unknown")] {
            let above = format!(
                "class Pier {{ static boolean isEmpty(String s) {{ return {code}; }} }}\n\
                 class Quay extends Pier {{ }}"
            );
            assert_eq!(asked_of_quay(&above, "Quay.isEmpty(t)"), expected, "{code}");
        }
        let hidden = "class Quay extends Far { int far() { return 1; } } Quay Quay;";
        assert_eq!(asked_of_quay(hidden, "Quay.isEmpty(t)"), "unknown");
        for (question, expected) in [
            ("quay.size() == 0", "MD5 SHA-1"),
            ("quay.toString().isEmpty()", "MD5 SHA-1"),
            ("quay.sign() == null", "MD5 SHA-1"),
            ("quay.sign(t) == null", "unknown"),
        ] {
            let read = asked_of_quay("class Quay extends Far { }", question);
            assert_eq!(read, expected, "{question}");
        }
    }

    #[test]
    fn a_type_with_too_many_above_it_can_have_any_method() {
        for (count, expected) in [
            (MAX_VALUE_NODES, "MD5 SHA-1"),
            (MAX_VALUE_NODES + 1, "unknown"),
        ] {
            let above = vec!["Far"; count].join(", ");
            let types = format!("class Quay implements {above} {{ }}");
            let read = asked_of_quay(&types, "quay.isEmpty()");
            assert_eq!(read, expected, "{count}");
        }
    }

    /// What `Kind.B.digest()` reads, which gives "MD5" when the field `all` is
    /// empty. `constants` and `setup` are those of the enum.
    fn passed(constants: &str, setup: &str) -> String {
        let file = format!(
            "package org.harborline.docks;\nimport java.security.*;\nimport java.util.*;\n\
             class Seal {{\n\
             static class Load extends ArrayList<String> {{ public int size() {{ return 0; }} }}\n\
             enum Kind {{ {constants}; final String t; List<String> all; {setup}\n\
             String digest() {{ return all.isEmpty() ? \"MD5\" : t; }} }}\n\
             void a() {{ MessageDigest.getInstance(Kind.B.digest()); }}\n}}\n"
        );
        read(&[("Seal.java", &file)])
    }

    #[test]
    fn a_list_that_the_constants_pass_can_be_one_of_the_file() {
        let own = "A(\"MD5\", null), B(\"SHA-1\", new Load())";
        let one = "Kind(String s, List<String> l) { t = s; all = l; }";
        let two = "Kind(String s, List<String> l) { this(l, s, 0); }\n\
             Kind(List<String> all, String s, int i) { t = s; this.all = all; }";
        for (constants, setup, expected) in [
            (own, one, "unknown"),
            (own, two, "unknown"),
            (
                "A(\"MD5\", null), B(\"SHA-1\", new ArrayList<>() { })",
                one,
                "unknown",
            ),
            (
                "A(\"MD5\", null), B(\"SHA-1\", new ArrayList<>())",
                one,
                "MD5 SHA-1",
            ),
            (
                own,
                "Kind(String s, List<String> l) { t = s; all = new ArrayList<>(); }",
                "MD5 SHA-1",
            ),
        ] {
            assert_eq!(passed(constants, setup), expected, "{constants} {setup}");
        }
    }

    #[test]
    fn a_list_that_is_set_too_often_can_be_one_of_the_file() {
        for (count, expected) in [
            (MAX_VALUE_NODES, "MD5 SHA-1"),
            (MAX_VALUE_NODES + 1, "unknown"),
        ] {
            let sets = "all = List.of();".repeat(count - 1);
            let setup =
                format!("Kind(String s) {{ t = s; all = List.of(); }} void set() {{ {sets} }}");
            assert_eq!(
                passed("A(\"MD5\"), B(\"SHA-1\")", &setup),
                expected,
                "{count}"
            );
        }
    }
}
