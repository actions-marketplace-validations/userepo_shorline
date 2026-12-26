//! What the calls in one file pass to the parameters of its own methods and
//! constructors.
//!
//! A call is read only when it is sure to run the method: the file declares
//! one of its name and number of arguments, the call is made where the name
//! means that one, and no supertype in the tree has a method that could take
//! the call instead. Any other call that may run the method is still told
//! apart, since a `private` method takes no other names than those its calls
//! pass, and only when all of them are read are these all it can take.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;

use tree_sitter::Node;

use super::{
    Frame, Method, MethodIndex, Names, Resolved, TypeContext, TypeIndex, VariableIndex, arity,
    delegates, has_modifiers, has_super_after_type, is_made_on_object, is_past_type,
    qualified_name, text, type_names, unparenthesized,
};
use crate::analyzer::{MAX_VALUE_NODES, argument, declared_type};
use crate::declarations::{Arity, BodyIndex, Inheritable};
use crate::search::{Answer, Search};

/// The most parameters of a method whose callers are looked for. Java allows
/// no more.
const MAX_PARAMETERS: usize = 255;

/// A constructor the file declares, by its place among those it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct ConstructorIndex(usize);

/// A constructor with a fixed number of parameters.
#[derive(Debug)]
struct Constructor<'tree> {
    /// The body of the type it makes.
    home: BodyIndex,
    declaration: Node<'tree>,
    parameters: Node<'tree>,
    /// Where its code is.
    body: Range<usize>,
    /// The call of another constructor of its class, `this(…)`, that it
    /// starts with.
    delegation: Option<Node<'tree>>,
    /// Whether only code of this file can call it: it is `private`, or that
    /// of an enum.
    is_private: bool,
}

/// What a parameter belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Holder {
    Method(MethodIndex),
    Constructor(ConstructorIndex),
}

/// Code that may run a method or a constructor of the file: a call, a
/// constant of an enum, or a reference such as `this::seal`.
#[derive(Debug, Clone, Copy)]
struct Site<'tree> {
    node: Node<'tree>,
    /// The innermost type body around it.
    body: Option<BodyIndex>,
    /// For `super(…)`, the type that the class around it extends.
    superclass: Option<Node<'tree>>,
}

impl Site<'_> {
    /// Whether it stands in `code`.
    fn is_in(&self, code: Option<&Range<usize>>) -> bool {
        code.is_some_and(|code| code.contains(&self.node.start_byte()))
    }
}

/// What a [`Site`] is to one method or constructor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    /// A call that is sure to run it.
    Read,
    /// It may run it.
    Unread,
    /// It runs something else.
    Other,
}

/// The constructors of a file, and what may call them and its methods.
#[derive(Debug, Default)]
pub(super) struct Calls<'tree> {
    /// What [`Names::link_calls`] sorts into the maps below.
    sites: Vec<Site<'tree>>,
    constructors: Vec<Constructor<'tree>>,
    /// Constructors by their type and number of parameters; `None` where the
    /// type has two.
    constructor_keys: HashMap<(TypeIndex, usize), Option<ConstructorIndex>>,
    /// The types with a constructor that takes a variable number of
    /// arguments, which a call with any number of them may run.
    variadic_types: HashSet<TypeIndex>,
    /// What each parameter belongs to, by the node id of the body it is for.
    holders: HashMap<usize, Holder>,
    /// The calls of each method that is the one of its name and number of
    /// arguments, by those.
    of_methods: HashMap<(String, usize), Vec<Site<'tree>>>,
    /// The calls of the constructors of types with one name, by that and the
    /// number of arguments.
    of_constructors: HashMap<(String, usize), Vec<Site<'tree>>>,
    /// The references to methods, by the method's name.
    references: HashMap<String, Vec<Site<'tree>>>,
    /// The names of the types with a reference to a constructor, `Type::new`.
    made_by_reference: HashSet<String>,
    /// The calls, by node id, that give an object of a library's class.
    foreign: HashSet<usize>,
    /// Whether part of the file did not parse, or names a type in a way that
    /// is not read. A call may be there that is not seen.
    is_partial: bool,
}

/// The calls that run one method or constructor.
#[derive(Debug, Default)]
struct Callers<'tree> {
    /// The arguments of each call that is read, in the order of the file.
    read: Vec<Vec<Node<'tree>>>,
    /// Whether something else can call it, or a call of it is not read. With
    /// no call from outside its own code, something else has to.
    is_open: bool,
}

/// The calls of the constructors that have as many parameters, of all types
/// with one name.
#[derive(Debug, Default)]
struct Made<'tree> {
    by_type: HashMap<BodyIndex, Vec<Site<'tree>>>,
    /// Whether the type that a call makes may be any of them.
    is_open: bool,
}

/// What is known of the calls in a file, each part worked out when it is
/// first asked for: a hostile file can have as many parameters as calls.
#[derive(Debug, Default)]
pub(super) struct Known<'tree> {
    /// Each parameter by the node id of its name, with its place, for the
    /// methods and constructors in `placed`.
    places: RefCell<HashMap<usize, (usize, Node<'tree>)>>,
    placed: RefCell<HashSet<Holder>>,
    callers: RefCell<HashMap<Holder, Rc<Callers<'tree>>>>,
    /// By the type's name and the number of arguments.
    made: RefCell<HashMap<(String, usize), Rc<Made<'tree>>>>,
    passed: RefCell<HashMap<VariableIndex, Rc<Passed<'tree>>>>,
}

/// What the calls in the file pass to one parameter.
#[derive(Debug)]
pub(crate) struct Passed<'tree> {
    /// In the order of the file.
    pub(crate) values: Vec<Node<'tree>>,
    /// Whether a call that is not read can pass another value.
    pub(crate) is_open: bool,
}

/// What the calls of a file's own methods are written with.
#[derive(Debug, Default)]
pub(crate) struct CallParts<'tree> {
    /// The plain names that such calls and references are made on.
    pub(crate) objects: Vec<Node<'tree>>,
    pub(crate) arguments: Vec<Node<'tree>>,
}

/// The parameters of `parameters` that have a name and take one value.
pub(super) fn formal_parameters(parameters: Node<'_>) -> Vec<Node<'_>> {
    let mut walker = parameters.walk();
    parameters
        .named_children(&mut walker)
        .filter(|child| child.kind() == "formal_parameter")
        .collect()
}

/// The types of a method's parameters, each as written: `String[]` for
/// `String names[]`. That of a variable number has no dots.
pub(super) fn parameter_types(parameters: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut walker = parameters.walk();
    parameters
        .named_children(&mut walker)
        .filter(|child| matches!(child.kind(), "formal_parameter" | "spread_parameter"))
        .map(|parameter| {
            let part = |field| {
                parameter
                    .child_by_field_name(field)
                    .map_or_else(String::new, |part| qualified_name(part, source))
            };
            part("type") + &part("dimensions")
        })
        .collect()
}

/// The call of another constructor of the same class, `this(…)`, in the
/// constructor body `body`. Other statements may come before it.
fn delegation(body: Node<'_>) -> Option<Node<'_>> {
    let mut walker = body.walk();
    body.named_children(&mut walker).find(|child| {
        child.kind() == "explicit_constructor_invocation"
            && child
                .child_by_field_name("constructor")
                .is_some_and(|called| called.kind() == "this")
    })
}

/// How many arguments a call passes. Comments between them are not counted.
pub(super) fn argument_count(arguments: Node<'_>) -> usize {
    let mut walker = arguments.walk();
    arguments
        .named_children(&mut walker)
        .filter(|node| !node.is_extra())
        .count()
}

/// What the call or enum constant `node` passes, in order.
fn arguments_of(node: Node<'_>) -> Vec<Node<'_>> {
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut walker = arguments.walk();
    arguments
        .named_children(&mut walker)
        .filter(|node| !node.is_extra())
        .collect()
}

/// The name that `object` is, also inside parentheses. It has to be looked up
/// to tell its type.
fn plain_name(object: Node<'_>) -> Option<Node<'_>> {
    Some(unparenthesized(object)).filter(|object| object.kind() == "identifier")
}

/// The simple name of the type `written`: `Inner` in `Outer.Inner<String>`.
fn simple_name(written: Node<'_>, source: &[u8]) -> Option<Box<str>> {
    type_names(written, source)?.pop()
}

impl Method<'_> {
    /// Whether the type of the method may inherit one that a call of this
    /// method could mean instead. It is worked out once.
    fn may_be_another(&self, search: &Search<'_>, source: &[u8]) -> bool {
        *self.may_be_another.get_or_init(|| {
            let types = parameter_types(self.parameters, source);
            search.may_inherit_like(
                self.home,
                Inheritable::new(&self.name, &types, Arity::Fixed),
            )
        })
    }
}

impl<'tree> Calls<'tree> {
    /// Whether a call may be in the file that is not seen.
    pub(super) fn is_partial(&self) -> bool {
        self.is_partial
    }

    /// Each constructor with the body of its type and where its own code
    /// is, in the order of the file.
    pub(super) fn constructors(
        &self,
    ) -> impl Iterator<Item = (ConstructorIndex, BodyIndex, &Range<usize>)> {
        self.constructors
            .iter()
            .enumerate()
            .map(|(index, made)| (ConstructorIndex(index), made.home, &made.body))
    }

    /// The constructor of the type `owner` that a call with `count`
    /// arguments is sure to run: the only one that takes as many, in a type
    /// that has none with a variable number.
    pub(super) fn constructor_taking(
        &self,
        owner: TypeIndex,
        count: usize,
    ) -> Option<ConstructorIndex> {
        let index = (*self.constructor_keys.get(&(owner, count))?)?;
        (!self.variadic_types.contains(&owner)).then_some(index)
    }

    /// Whether the type `owner` has a constructor with a variable number of
    /// parameters.
    pub(super) fn has_variadic(&self, owner: TypeIndex) -> bool {
        self.variadic_types.contains(&owner)
    }

    /// The declaration of the constructor at `index`.
    pub(super) fn declaration(&self, index: ConstructorIndex) -> Option<Node<'tree>> {
        Some(self.constructors.get(index.0)?.declaration)
    }

    /// The body of the type that the constructor at `index` makes.
    pub(super) fn home_of(&self, index: ConstructorIndex) -> Option<BodyIndex> {
        self.constructors.get(index.0).map(|made| made.home)
    }

    /// Where the code of the constructor at `index` is.
    pub(super) fn code_of(&self, index: ConstructorIndex) -> Option<&Range<usize>> {
        self.constructors.get(index.0).map(|made| &made.body)
    }

    /// The `this(…)` call that the constructor at `index` starts with.
    pub(super) fn delegation(&self, index: ConstructorIndex) -> Option<Node<'tree>> {
        self.constructors.get(index.0)?.delegation
    }

    /// Notes that `body` is that of the method at `index`.
    pub(super) fn add_method(&mut self, index: MethodIndex, body: Option<Node<'tree>>) {
        if let Some(body) = body {
            self.holders.insert(body.id(), Holder::Method(index));
        }
    }
}

impl<'tree> Names<'tree> {
    /// Notes `node` when it may run a method or a constructor of the file
    /// with arguments. `frames` are its ancestors.
    pub(super) fn site(&mut self, node: Node<'tree>, frames: &[Frame<'tree>]) {
        let Some(parent) = frames.last() else {
            self.root = Some(node);
            self.calls.is_partial = node.has_error();
            return;
        };
        let passes_some = || {
            node.child_by_field_name("arguments")
                .is_some_and(|arguments| arguments.named_child_count() > 0)
        };
        let is_site = match node.kind() {
            "method_reference" => true,
            "method_invocation"
            | "object_creation_expression"
            | "enum_constant"
            | "explicit_constructor_invocation" => passes_some(),
            _ => false,
        };
        // Code that does not parse makes the file partial as it is.
        if !is_site || parent.in_error {
            return;
        }
        let calls_super = node
            .child_by_field_name("constructor")
            .is_some_and(|called| called.kind() == "super");
        let superclass = calls_super
            .then(|| {
                // The call sits in the body of a constructor, in that of the
                // class.
                let class = frames.get(frames.len().checked_sub(4)?)?.node;
                let clause = class.child_by_field_name("superclass")?;
                let mut walker = clause.walk();
                clause
                    .named_children(&mut walker)
                    .find(|child| !child.is_extra())
            })
            .flatten();
        self.calls.is_partial |= calls_super && superclass.is_none();
        self.calls.sites.push(Site {
            node,
            body: parent.body,
            superclass,
        });
    }

    /// Records the constructor `node`, whose ancestors are `frames`.
    pub(super) fn constructor(
        &mut self,
        node: Node<'tree>,
        frames: &[Frame<'tree>],
        source: &[u8],
    ) {
        let Some(parent) = frames.last() else {
            return;
        };
        let TypeContext::Body(owner) = parent.context else {
            return;
        };
        if !delegates(node) {
            self.constructors.push((owner, node));
        }
        let (Some(home), Some(parameters), Some(body)) = (
            parent.body,
            node.child_by_field_name("parameters"),
            node.child_by_field_name("body"),
        ) else {
            return;
        };
        let calls = &mut self.calls;
        let Some(count) = arity(parameters) else {
            calls.variadic_types.insert(owner);
            return;
        };
        let index = ConstructorIndex(calls.constructors.len());
        calls.constructors.push(Constructor {
            home,
            declaration: node,
            parameters,
            body: body.byte_range(),
            delegation: delegation(body),
            is_private: parent.node.kind() == "enum_body_declarations"
                || has_modifiers(node, &["private"]),
        });
        calls.holders.insert(body.id(), Holder::Constructor(index));
        calls
            .constructor_keys
            .entry((owner, count))
            .and_modify(|known| *known = None)
            .or_insert(Some(index));
        // A record has a constructor that takes its components, written or not.
        let components = frames
            .len()
            .checked_sub(2)
            .and_then(|index| frames.get(index))
            .filter(|declared| declared.node.kind() == "record_declaration")
            .and_then(|declared| declared.node.child_by_field_name("parameters"));
        let Some(components) = components else {
            return;
        };
        match arity(components) {
            None => {
                calls.variadic_types.insert(owner);
            }
            Some(own) if own == count => {
                if parameter_types(components, source) != parameter_types(parameters, source) {
                    calls.constructor_keys.insert((owner, count), None);
                }
            }
            Some(_) => {}
        }
    }

    /// The simple name of the type with the body `body`.
    fn type_name(&self, body: Option<BodyIndex>) -> Option<&str> {
        let (_, ty) = self.bodies.get(body?.0)?;
        Some(self.types.get((*ty)?.0)?.name.as_str())
    }

    /// Sorts the calls in the file by which of its methods and constructors
    /// they may run, and gives what those are written with. `foreign` holds
    /// the calls, by node id, that give an object of a library's class.
    ///
    /// Until then no call is known to pass anything.
    pub(crate) fn link_calls(
        &mut self,
        foreign: HashSet<usize>,
        source: &[u8],
    ) -> CallParts<'tree> {
        let mut parts = CallParts::default();
        // Types of one name are told apart when a call is read.
        let made: HashSet<(String, usize)> = self
            .calls
            .constructor_keys
            .keys()
            .filter_map(|(owner, count)| Some((self.types.get(owner.0)?.name.clone(), *count)))
            .collect();
        for site in std::mem::take(&mut self.calls.sites) {
            if site.node.kind() == "method_reference" {
                parts.objects.extend(self.reference(site, source));
                continue;
            }
            let Some(arguments) = site.node.child_by_field_name("arguments") else {
                continue;
            };
            let count = argument_count(arguments);
            let calls = if site.node.kind() == "method_invocation" {
                let Some(name) = site.node.child_by_field_name("name") else {
                    continue;
                };
                let key = (text(name, source), count);
                let is_one = matches!(self.method_keys.get(&key), Some(Some(_)))
                    && !self.variadic.contains(&key.0);
                if !is_one {
                    continue;
                }
                let object = site.node.child_by_field_name("object");
                parts.objects.extend(object.and_then(plain_name));
                self.calls.of_methods.entry(key)
            } else {
                let written = site.superclass.or(site.node.child_by_field_name("type"));
                let name = match written {
                    Some(written) => simple_name(written, source).map(String::from),
                    // `this(…)`, or a constant of an enum.
                    None => self.type_name(site.body).map(ToOwned::to_owned),
                };
                let Some(name) = name else {
                    self.calls.is_partial = true;
                    continue;
                };
                let key = (name, count);
                if !made.contains(&key) {
                    continue;
                }
                self.calls.of_constructors.entry(key)
            };
            calls.or_default().push(site);
            parts.arguments.extend(arguments_of(site.node));
        }
        self.calls.foreign = foreign;
        parts
    }

    /// Notes what the reference `site` names. Gives the plain name that one
    /// to a method is made on.
    fn reference(&mut self, site: Site<'tree>, source: &[u8]) -> Option<Node<'tree>> {
        let node = site.node;
        let last = node
            .child_count()
            .checked_sub(1)
            .and_then(|last| node.child(last));
        let (Some(on), Some(last)) = (node.named_child(0), last) else {
            return None;
        };
        if last.kind() == "identifier" {
            self.calls
                .references
                .entry(text(last, source))
                .or_default()
                .push(site);
            return plain_name(on);
        }
        let name = match on.kind() {
            // `Type[]::new` makes an array.
            "array_type" => return None,
            "identifier" => Some(text(on, source)),
            "field_access" => on
                .child_by_field_name("field")
                .map(|field| text(field, source)),
            _ => simple_name(on, source).map(String::from),
        };
        match name {
            Some(name) => {
                self.calls.made_by_reference.insert(name);
            }
            None => self.calls.is_partial = true,
        }
        None
    }
}

impl<'tree> Resolved<'tree> {
    /// What the calls in the file pass to the parameter `variable`. Of more
    /// than [`MAX_VALUE_NODES`] values it gives that many: a reading that
    /// came here by the parameter's name passes the limit with them.
    pub(crate) fn passed(
        &self,
        variable: VariableIndex,
        source: &[u8],
        search: &Search<'_>,
    ) -> Rc<Passed<'tree>> {
        if let Some(known) = self.known.passed.borrow().get(&variable) {
            return Rc::clone(known);
        }
        let passed = Rc::new(self.find_passed(variable, source, search));
        let mut known = self.known.passed.borrow_mut();
        known.insert(variable, Rc::clone(&passed));
        passed
    }

    /// The search behind [`Self::passed`].
    fn find_passed(
        &self,
        variable: VariableIndex,
        source: &[u8],
        search: &Search<'_>,
    ) -> Passed<'tree> {
        let nothing = Passed {
            values: Vec::new(),
            is_open: true,
        };
        let Some((holder, position, parameter)) = self.holder_of(variable) else {
            return nothing;
        };
        if let Holder::Method(index) = holder {
            let method = self.names.methods.get(index.0);
            if !method.is_some_and(|method| Self::is_sure(method, parameter, source, search)) {
                return nothing;
            }
        }
        let callers = self.callers(holder, source, search);
        let values: Vec<_> = callers
            .read
            .iter()
            .filter_map(|arguments| arguments.get(position).copied())
            .collect();
        Passed {
            values,
            is_open: callers.is_open,
        }
    }

    /// The calls that run the method or constructor `holder`. Of those read,
    /// it gives [`MAX_VALUE_NODES`] at most.
    fn callers(&self, holder: Holder, source: &[u8], search: &Search<'_>) -> Rc<Callers<'tree>> {
        if let Some(known) = self.known.callers.borrow().get(&holder) {
            return Rc::clone(known);
        }
        let mut callers = match holder {
            Holder::Method(index) => self.callers_of_method(index, source, search),
            Holder::Constructor(index) => self.callers_of_constructor(index, source, search),
        };
        callers.is_open |= self.names.calls.is_partial;
        let callers = Rc::new(callers);
        let mut known = self.known.callers.borrow_mut();
        known.insert(holder, Rc::clone(&callers));
        callers
    }

    /// The value that `call`, which runs the method that `variable` is a
    /// parameter of, passes for it.
    pub(crate) fn passed_by<'call>(
        &self,
        call: Node<'call>,
        variable: VariableIndex,
        source: &[u8],
        search: &Search<'_>,
    ) -> Option<Node<'call>> {
        let (Holder::Method(index), position, parameter) = self.holder_of(variable)? else {
            return None;
        };
        let method = self.names.methods.get(index.0)?;
        if !Self::is_sure(method, parameter, source, search) {
            return None;
        }
        argument(call.child_by_field_name("arguments")?, position)
    }

    /// What the parameter `variable` belongs to, its place there, and where
    /// it is declared.
    pub(super) fn holder_of(
        &self,
        variable: VariableIndex,
    ) -> Option<(Holder, usize, Node<'tree>)> {
        let declared = self.declared(variable)?;
        let holder = *self.names.calls.holders.get(&declared.entry?.id())?;
        let mut places = self.known.places.borrow_mut();
        if self.known.placed.borrow_mut().insert(holder) {
            let parameters = match holder {
                Holder::Method(index) => self.names.methods.get(index.0)?.parameters,
                Holder::Constructor(index) => {
                    let constructors = &self.names.calls.constructors;
                    constructors.get(index.0)?.parameters
                }
            };
            let parameters = formal_parameters(parameters).into_iter().enumerate();
            places.extend(parameters.take(MAX_PARAMETERS).filter_map(|place| {
                let name = place.1.child_by_field_name("name")?;
                Some((name.id(), place))
            }));
        }
        let (position, parameter) = *places.get(&declared.declared.id())?;
        Some((holder, position, parameter))
    }

    /// Whether a call by the name of `method`, with as many arguments, made
    /// where its type is meant, is sure to run it with a name for
    /// `parameter`.
    ///
    /// A method that the type inherits from outside the tree cannot be seen,
    /// and could fit the arguments better. In a class that extends another,
    /// only a parameter declared `String` counts, which none fits better.
    fn is_sure(
        method: &Method<'tree>,
        parameter: Node<'_>,
        source: &[u8],
        search: &Search<'_>,
    ) -> bool {
        let is_string = || {
            parameter.child_by_field_name("dimensions").is_none()
                && parameter.child_by_field_name("type").is_some_and(|ty| {
                    matches!(
                        qualified_name(ty, source).as_str(),
                        "String" | "java.lang.String"
                    )
                })
        };
        (!method.has_superclass || is_string()) && !method.may_be_another(search, source)
    }

    /// The search behind [`Self::callers`] for a method.
    fn callers_of_method(
        &self,
        index: MethodIndex,
        source: &[u8],
        search: &Search<'_>,
    ) -> Callers<'tree> {
        let mut callers = Callers {
            read: Vec::new(),
            is_open: true,
        };
        let calls = &self.names.calls;
        let Some(method) = self.names.methods.get(index.0) else {
            return callers;
        };
        // Only the one method of its name and number of arguments has any.
        let Some(sites) = calls.of_methods.get(&(method.name.clone(), method.arity)) else {
            return callers;
        };
        let own_code = method.body.map(|body| body.byte_range());
        let mut is_called = false;
        callers.is_open = !method.is_private;
        for site in sites {
            let object = site.node.child_by_field_name("object");
            match self.use_of(method, *site, object, source, search) {
                Use::Read => {
                    is_called |= !site.is_in(own_code.as_ref());
                    callers.read.push(arguments_of(site.node));
                }
                Use::Unread => callers.is_open = true,
                Use::Other => {}
            }
            if callers.read.len() >= MAX_VALUE_NODES {
                return callers;
            }
        }
        // Other code can run a method that is not `private` anyway.
        let references = calls.references.get(&method.name).into_iter().flatten();
        callers.is_open = callers.is_open
            || !is_called
            || references.into_iter().any(|site| {
                let on = site.node.named_child(0);
                self.use_of(method, *site, on, source, search) != Use::Other
            });
        callers
    }

    /// What `site`, a call or a reference with the name of `method`, made on
    /// `object`, is to it.
    fn use_of(
        &self,
        method: &Method<'tree>,
        site: Site<'tree>,
        object: Option<Node<'tree>>,
        source: &[u8],
        search: &Search<'_>,
    ) -> Use {
        let is_at_home = site.body == Some(method.home);
        let place = site.node.start_byte();
        match object {
            // In a class nested there, the name may mean a method that class
            // inherits.
            None if is_at_home => Use::Read,
            None if method.members.contains(&place) => Use::Unread,
            None => Use::Other,
            Some(object) => match object.kind() {
                "this" => self.use_of(method, site, None, source, search),
                // From a subclass in the same file it may run it.
                "super" if is_at_home => Use::Other,
                "identifier"
                    if search.own_type(
                        &text(object, source),
                        object.start_byte(),
                        self.nearest(object),
                    ) == Answer::Sure(method.members.clone())
                        && !is_past_type(site.node, &method.members) =>
                {
                    Use::Read
                }
                // For one that is not `private` it makes no difference.
                _ if !method.is_private => Use::Unread,
                // It runs one that `Type` inherits, which may be this one.
                _ if has_super_after_type(site.node) => Use::Unread,
                _ if self.may_be_of(object, method.home, source, search) => Use::Unread,
                _ => Use::Other,
            },
        }
    }

    /// Whether `object` may be of the type with the body `home`, or name it.
    ///
    /// A `private` method can be called only on what is declared to be of its
    /// own type. So an object of a type with another name is not one, even
    /// when it is a supertype.
    fn may_be_of(
        &self,
        object: Node<'tree>,
        home: BodyIndex,
        source: &[u8],
        search: &Search<'_>,
    ) -> bool {
        let object = unparenthesized(object);
        if self.names.calls.foreign.contains(&object.id()) {
            return false;
        }
        let ty = match object.kind() {
            "string_literal" => return false,
            "object_creation_expression" | "cast_expression" => object.child_by_field_name("type"),
            "type_identifier" | "scoped_type_identifier" | "generic_type" => Some(object),
            // One that `link_calls` had looked up.
            "identifier" => {
                let name = text(object, source);
                if search.may_be_field(&name, object.start_byte(), self.nearest(object)) {
                    return true;
                }
                let Some(variable) = self.variable(object) else {
                    return self.names.type_name(Some(home)) == Some(name.as_str());
                };
                self.declared(variable)
                    .and_then(|variable| declared_type(variable.declared))
            }
            _ => None,
        };
        // `var` says nothing of the type. `Type.super`, before `::`, is read
        // as a type too, and means the one that `Type` extends.
        ty.and_then(|ty| simple_name(ty, source))
            .is_none_or(|name| {
                matches!(&*name, "var" | "super")
                    || self.names.type_name(Some(home)) == Some(&*name)
            })
    }

    /// The search behind [`Self::callers`] for a constructor.
    fn callers_of_constructor(
        &self,
        index: ConstructorIndex,
        source: &[u8],
        search: &Search<'_>,
    ) -> Callers<'tree> {
        let nothing = Callers {
            read: Vec::new(),
            is_open: true,
        };
        let calls = &self.names.calls;
        let Some(constructor) = calls.constructors.get(index.0) else {
            return nothing;
        };
        let home = constructor.home;
        let Some(owner) = self.names.bodies.get(home.0).and_then(|(_, owner)| *owner) else {
            return nothing;
        };
        let count = formal_parameters(constructor.parameters).len();
        let is_one = calls.constructor_keys.get(&(owner, count)) == Some(&Some(index))
            && !calls.variadic_types.contains(&owner);
        let name = self.names.type_name(Some(home)).unwrap_or_default();
        if !is_one {
            return nothing;
        }
        let made = self.made((name.to_owned(), count), source, search);
        let sites = made.by_type.get(&home).map_or(&[][..], Vec::as_slice);
        let own_code = Some(&constructor.body);
        Callers {
            read: sites
                .iter()
                .take(MAX_VALUE_NODES)
                .map(|site| arguments_of(site.node))
                .collect(),
            is_open: made.is_open
                || !constructor.is_private
                || sites.iter().all(|site| site.is_in(own_code))
                || calls.made_by_reference.contains(name),
        }
    }

    /// The calls that `key`, a type's name and a number of arguments, stands
    /// for, sorted by the type that each makes.
    fn made(&self, key: (String, usize), source: &[u8], search: &Search<'_>) -> Rc<Made<'tree>> {
        if let Some(known) = self.known.made.borrow().get(&key) {
            return Rc::clone(known);
        }
        let mut made = Made::default();
        let sites = self.names.calls.of_constructors.get(&key);
        for site in sites.into_iter().flatten() {
            let written = site.superclass.or(site.node.child_by_field_name("type"));
            let class = match written {
                // `this(…)`, or a constant of an enum.
                None => site.body,
                Some(written) => type_names(written, source)
                    .filter(|_| !is_made_on_object(site.node))
                    .and_then(|names| search.own_class(&names, written.start_byte())),
            };
            match class {
                Some(body) => made.by_type.entry(body).or_default().push(*site),
                None => made.is_open = true,
            }
        }
        let made = Rc::new(made);
        let mut known = self.known.made.borrow_mut();
        known.insert(key, Rc::clone(&made));
        made
    }
}

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use crate::search::tests::read;

    /// What the calls of a class `Seal` with `members` read, in order: each
    /// name, with a `?` after a default.
    fn seal(members: &str) -> String {
        seal_in("", "", members, "")
    }

    /// The same with `header` after the class's name, `imports` above it and
    /// `rest` below it.
    fn seal_in(imports: &str, header: &str, members: &str, rest: &str) -> String {
        read(&[("Seal.java", &file(imports, header, members, rest))])
    }

    fn file(imports: &str, header: &str, members: &str, rest: &str) -> String {
        format!(
            "package org.harborline.docks;\nimport java.security.*;\n{imports}\n\
             class Seal {header} {{\n{members}\n}}\n{rest}\n"
        )
    }

    /// Checks each of `cases`, the members of a class and what they read.
    fn check(cases: &[(&str, &str)]) {
        for (members, expected) in cases {
            assert_eq!(seal(members), *expected, "{members}");
        }
    }

    #[test]
    fn a_parameter_of_a_private_method_holds_what_its_calls_pass() {
        check(&[
            (
                r#"private void hash(String n) { MessageDigest.getInstance(n); }
                void a() { hash("MD5"); this.hash("SHA-1"); }
                static void b(Seal s) { }"#,
                "MD5 SHA-1",
            ),
            (
                r#"private static void hash(int i, String n) { MessageDigest.getInstance(n); }
                void a() { Seal.hash(1, "SHA-256"); hash(2, /* new */ "SHA-1"); }"#,
                "SHA-256 SHA-1",
            ),
            // Through a second method, a local and a constant.
            (
                r#"static final String N = "SHA-384";
                private void hash(String n) { MessageDigest.getInstance(n); }
                private void pass(String m) { String n = m; hash(n); }
                void a() { pass(N); }"#,
                "SHA-384",
            ),
            // A method that calls itself adds nothing.
            (
                r#"private void hash(String n) { MessageDigest.getInstance(n); hash(n); }
                void a() { hash("MD5"); }"#,
                "MD5",
            ),
            // `null` is no name.
            (
                r#"private void hash(String n) { MessageDigest.getInstance(n); }
                void a() { hash(null); hash("MD5"); }"#,
                "MD5",
            ),
        ]);
    }

    #[test]
    fn a_parameter_that_other_code_can_give_a_name_has_only_defaults() {
        check(&[
            // Not `private`, whatever else it is.
            (
                r#"void hash(String n) { MessageDigest.getInstance(n); }
                void a() { hash("MD5"); }"#,
                "MD5?",
            ),
            (
                r#"public static final void hash(String n) { MessageDigest.getInstance(n); }
                void a() { hash("MD5"); }"#,
                "MD5?",
            ),
            // A call passes what cannot be read.
            (
                r#"private void hash(String n) { MessageDigest.getInstance(n); }
                void a(String m) { hash("MD5"); hash(m); }"#,
                "MD5?",
            ),
            (
                r#"private void hash(String n) { MessageDigest.getInstance(n); }
                void a() { hash("MD5"); hash(System.getProperty("n")); }"#,
                "MD5?",
            ),
            // A fallback stays beside what the calls pass.
            (
                r#"private void hash(String n) {
                    if (n == null) n = "SHA-1";
                    MessageDigest.getInstance(n);
                }
                void a() { hash("MD5"); }"#,
                "SHA-1 MD5",
            ),
            (
                r#"void hash(String n) {
                    if (n == null) n = "SHA-1";
                    MessageDigest.getInstance(n);
                }
                void a() { hash("MD5"); }"#,
                "SHA-1? MD5?",
            ),
            // With no call here, something else calls it.
            (
                "private void hash(String n) { MessageDigest.getInstance(n); }",
                "unknown",
            ),
            (
                r#"private Seal(String n) {
                    if (n == null) n = "SHA-1";
                    MessageDigest.getInstance(n);
                }"#,
                "SHA-1?",
            ),
            // So it does in a class with no name.
            (
                r#"Object a = new Object() {
                    void hash(String n) {
                        if (n == null) n = "SHA-1";
                        MessageDigest.getInstance(n);
                    }
                    void b() { hash("MD5"); }
                };"#,
                "SHA-1?",
            ),
        ]);
    }

    #[test]
    fn a_call_that_passes_what_cannot_be_read_leaves_the_names_of_the_others() {
        for unread in [
            r#"hash("");"#,
            r#"hash("SHA\u002d1");"#,
            "hash(\"\"\"\n SHA-1\"\"\");",
            &format!("hash(\"{}\");", "x".repeat(500)),
            // Assigned again after the call.
            r#"String x = "SHA-1"; while (go()) { hash(x); x = "SHA-256"; }"#,
        ] {
            let members = format!(
                r#"private void hash(String n) {{ MessageDigest.getInstance(n); }}
                void a() {{ hash("MD5"); }}
                void b() {{ {unread} }}
                void c() {{ hash("SHA-384"); }}"#
            );
            assert_eq!(seal(&members), "MD5? SHA-384?", "{unread}");
        }
        check(&[
            (
                r#"enum Kind { OLD("MD5"), NONE("");
                    private final String n;
                    Kind(String n) { this.n = n; }
                    void a() { MessageDigest.getInstance(n); }
                }"#,
                "MD5?",
            ),
            // Through another method, and in a branch.
            (
                r#"private void hash(String n) { MessageDigest.getInstance(n); }
                private void pass(boolean b, String m) { hash(b ? m : "SHA-1"); }
                void a() { pass(true, ""); pass(false, "MD5"); }"#,
                "MD5? SHA-1?",
            ),
            (
                r#"static String or(String n) { return n == null ? "SHA-1" : n; }
                void a() { MessageDigest.getInstance(or("")); }"#,
                "SHA-1?",
            ),
            // One the call is given itself still hides the others.
            (
                r#"void a(boolean b) { MessageDigest.getInstance(b ? "MD5" : ""); }"#,
                "unknown",
            ),
        ]);
    }

    #[test]
    fn a_call_from_its_own_code_is_not_what_starts_a_method() {
        let with = |more: &str| {
            seal(&format!(
                r#"private void hash(String n) {{
                    if (n == null) n = "SHA-1";
                    MessageDigest.getInstance(n);
                    hash(n);
                }}
                static class Kind {{
                    private Kind(String n) {{
                        if (n == null) n = "SHA-1";
                        MessageDigest.getInstance(n);
                        new Kind(n);
                    }}
                }}
                {more}"#
            ))
        };
        assert_eq!(with(""), "SHA-1? SHA-1?");
        assert_eq!(
            with(r#"void a() { hash("MD5"); new Kind("MD5"); }"#),
            "SHA-1 MD5 SHA-1 MD5"
        );
    }

    #[test]
    fn an_object_that_can_be_an_inherited_field_can_be_of_the_type() {
        let seal_with = |members: &str, base: &str| {
            let members = format!(
                r#"Odd s;
                private void hash(String n) {{ MessageDigest.getInstance(n); }}
                void a() {{ hash("MD5"); }}
                {members}"#
            );
            seal_in("", "", &members, &format!("class Odd {{ }}\n{base}"))
        };
        for (members, base) in [
            (
                r#"class In extends Base { void b() { s.hash("SHA-1"); } }"#,
                "class Base { Seal s; }",
            ),
            (
                r#"class In extends Base { void b() { (s).hash("SHA-1"); } }"#,
                "class Base { Seal s; }",
            ),
            (
                "class In extends Base { java.util.function.Consumer<String> c = s::hash; }",
                "class Base { Seal s; }",
            ),
            (
                r#"class In implements Base { void b() { s.hash("SHA-1"); } }"#,
                "interface Base { Seal s = new Seal(); }",
            ),
            (
                r#"void b(Odd s) { new Base() { void c() { s.hash("SHA-1"); } }; }"#,
                "class Base { Seal s; }",
            ),
        ] {
            assert_eq!(seal_with(members, base), "MD5?", "{members}");
        }
        // The one by scope, where nothing else has the name.
        for (members, base) in [
            (r#"void b() { s.hash("SHA-1"); }"#, "class Base { Seal s; }"),
            (
                r#"class In extends Base { void b() { s.hash("SHA-1"); } }"#,
                "class Base { Seal t; }",
            ),
            (
                r#"class In extends Base { void b(Odd s) { s.hash("SHA-1"); } }"#,
                "class Base { Seal s; }",
            ),
        ] {
            assert_eq!(seal_with(members, base), "MD5", "{members}");
        }
    }

    #[test]
    fn an_object_that_a_type_outside_the_tree_may_declare_can_be_of_the_type() {
        let seal_with = |imports: &str, members: &str| {
            let members = format!(
                r#"Odd s;
                private void hash(String n) {{ MessageDigest.getInstance(n); }}
                void a() {{ hash("MD5"); }}
                {members}"#
            );
            seal_in(
                imports,
                "",
                &members,
                "class Odd { }\nclass Mid extends Dock { }",
            )
        };
        let star = "import static org.harborline.docks.Dock.*;";
        // `Dock` is not in the tree.
        for (imports, members) in [
            (
                "",
                r#"class In extends Dock { void b() { q.hash("SHA-1"); } }"#,
            ),
            (
                "",
                r#"class In implements Dock { void b() { (q).hash("SHA-1"); } }"#,
            ),
            (
                "",
                "class In extends Dock { java.util.function.Consumer<String> c = q::hash; }",
            ),
            (
                "",
                r#"void b() { new Dock() { void c() { q.hash("SHA-1"); } }; }"#,
            ),
            (
                "",
                r#"class In extends Mid { void b() { q.hash("SHA-1"); } }"#,
            ),
            (
                "import org.harborline.piers.Pier;",
                r#"class In extends Pier { void b() { q.hash("SHA-1"); } }"#,
            ),
            // It would hide the one by scope.
            (
                "",
                r#"class In extends Dock { void b() { s.hash("SHA-1"); } }"#,
            ),
            (star, r#"void b() { q.hash("SHA-1"); }"#),
            (
                "import static org.harborline.docks.Mid.*;",
                r#"void b() { q.hash("SHA-1"); }"#,
            ),
        ] {
            assert_eq!(seal_with(imports, members), "MD5?", "{imports} {members}");
        }
        // The one imported is meant, not that of the package.
        let near = file(
            "import org.harborline.piers.Pier;",
            "",
            r#"private void hash(String n) { MessageDigest.getInstance(n); }
            void a() { hash("MD5"); }
            class In extends Pier { void b() { q.hash("SHA-1"); } }"#,
            "",
        );
        let pier = "package org.harborline.docks;\nclass Pier { }\n";
        assert_eq!(read(&[("Seal.java", &near), ("Pier.java", pier)]), "MD5?");
        // Nothing outside the tree can give these another meaning.
        for (imports, members) in [
            ("", r#"void b() { q.hash("SHA-1"); }"#),
            (
                "",
                r#"class In extends Dock { void b(Odd s) { s.hash("SHA-1"); } }"#,
            ),
            (
                "",
                r#"class In extends Dock { Odd s; void b() { s.hash("SHA-1"); } }"#,
            ),
            (star, r#"void b() { s.hash("SHA-1"); }"#),
        ] {
            assert_eq!(seal_with(imports, members), "MD5", "{imports} {members}");
        }
    }

    #[test]
    fn a_call_on_the_super_of_a_type_runs_what_that_type_inherits() {
        let base = (
            "Base.java",
            "package org.harborline.docks;\nclass Base { void hash(String n) { } }",
        );
        for call in [
            r#"void a() { Seal.super.hash("SHA-1"); }"#,
            r#"class In { void a() { Seal.super.hash("SHA-1"); } }"#,
        ] {
            let members = format!(
                r#"void hash(String n) {{ MessageDigest.getInstance(n); }}
                void b() {{ hash("MD5"); }}
                {call}"#
            );
            let seal = file("", "extends Base", &members, "");
            assert_eq!(read(&[("Seal.java", &seal), base]), "MD5?", "{call}");
        }
        // Also one that is `private` in a class of the file.
        for call in [
            r#"void b() { In.super.hash("SHA-1"); }"#,
            r#"class Deep { void b() { In.super.hash("SHA-1"); } }"#,
            "class Deep { java.util.function.Consumer<String> c = In.super::hash; }",
        ] {
            let members = format!(
                r#"static class Up {{
                    private void hash(String n) {{ MessageDigest.getInstance(n); }}
                    void a() {{ hash("MD5"); }}
                }}
                static class In extends Up {{ {call} }}"#
            );
            assert_eq!(seal(&members), "MD5?", "{call}");
        }
        // An interface that the class implements runs its own.
        assert_eq!(
            seal_in(
                "",
                "implements Kind",
                r#"void a() { Kind.super.hash("SHA-1"); }"#,
                "interface Kind { default void hash(String n) { MessageDigest.getInstance(n); } }",
            ),
            "SHA-1?"
        );
    }

    #[test]
    fn what_the_super_of_a_type_returns_is_not_what_the_type_returns() {
        let base = (
            "Base.java",
            "package org.harborline.docks;\nclass Base { String pick() { return \"SHA-1\"; } }",
        );
        let members = r#"final String pick() { return "MD5"; }
            class In { void a() { MessageDigest.getInstance(Seal.super.pick()); } }
            void b() { MessageDigest.getInstance(Seal.super.pick()); }
            void c() { MessageDigest.getInstance(pick()); }"#;
        let seal = file("", "extends Base", members, "");
        assert_eq!(read(&[("Seal.java", &seal), base]), "unknown unknown MD5");
    }

    #[test]
    fn names_come_in_the_order_of_the_file() {
        check(&[(
            r#"void a() { hash("MD5"); }
            private void hash(String n) {
                if (n == null) n = "SHA-1";
                MessageDigest.getInstance(n);
            }
            void b() { hash("SHA-256"); }"#,
            "MD5 SHA-1 SHA-256",
        )]);
    }

    #[test]
    fn a_parameter_set_before_the_read_holds_nothing_a_call_passes() {
        check(&[(
            r#"private void hash(String n) { n = "SHA-256"; MessageDigest.getInstance(n); }
            void a() { hash("MD5"); }"#,
            "SHA-256",
        )]);
    }

    #[test]
    fn a_use_that_is_not_read_makes_the_names_of_a_private_method_defaults() {
        for (unread, expected) in [
            ("void b() { new Seal().hash(\"SHA-1\"); }", "MD5?"),
            ("void b(Seal s) { s.hash(\"SHA-1\"); }", "MD5?"),
            ("void b() { ((Seal) null).hash(\"SHA-1\"); }", "MD5?"),
            (
                "void b() { var s = new Seal(); s.hash(\"SHA-1\"); }",
                "MD5?",
            ),
            ("Seal s; void b() { s.hash(\"SHA-1\"); }", "MD5?"),
            ("Seal s; void b() { this.s.hash(\"SHA-1\"); }", "MD5?"),
            ("Seal b() { b().hash(\"SHA-1\"); return this; }", "MD5?"),
            ("void b() { Seal.this.hash(\"SHA-1\"); }", "MD5?"),
            ("class In { void b() { hash(\"SHA-1\"); } }", "MD5?"),
            (
                "Object b = new Object() { void b() { hash(\"SHA-1\"); } };",
                "MD5?",
            ),
            (
                "static class In extends Seal { void b() { super.hash(\"SHA-1\"); } }",
                "MD5?",
            ),
            (
                "java.util.function.Consumer<String> b = this::hash;",
                "MD5?",
            ),
            (
                "java.util.function.BiConsumer<Seal, String> b = Seal::hash;",
                "MD5?",
            ),
            (
                "class In { java.util.function.Consumer<String> b = Seal.this::hash; }",
                "MD5?",
            ),
            // On a variable, also in parentheses.
            (
                "void b(Seal s) { java.util.function.Consumer<String> c = s::hash; }",
                "MD5?",
            ),
            (
                "void b(Seal s) { java.util.function.Consumer<String> c = (s)::hash; }",
                "MD5?",
            ),
            ("void b(Seal s) { (s).hash(\"SHA-1\"); }", "MD5?"),
            ("void b() { Seal s = this; ((s)).hash(\"SHA-1\"); }", "MD5?"),
            (
                "java.util.function.Consumer<Seal> b = s -> s.hash(\"SHA-1\");",
                "MD5?",
            ),
            // None of these can run it.
            ("void b(Other s) { (s).hash(\"SHA-1\"); }", "MD5"),
            (
                "void b(Other s) { java.util.function.Consumer<String> c = s::hash; }",
                "MD5",
            ),
            ("void b() { super.hash(\"SHA-1\"); }", "MD5"),
            ("void b(Other s) { s.hash(\"SHA-1\"); }", "MD5"),
            ("void b() { new Other().hash(\"SHA-1\"); }", "MD5"),
            ("void b() { Other.hash(\"SHA-1\"); }", "MD5"),
            ("void b() { \"\".hash(\"SHA-1\"); }", "MD5"),
            ("void b(Object o) { ((Other) o).hash(\"SHA-1\"); }", "MD5"),
            (
                "java.util.function.Consumer<String> b = new Other()::hash;",
                "MD5",
            ),
            (
                "java.util.function.Consumer<String> b = Other::hash;",
                "MD5",
            ),
            ("void b() { hash(\"SHA-1\", 2); }", "MD5"),
            // A lambda sits in the class itself.
            ("Runnable b = () -> hash(\"SHA-1\");", "MD5 SHA-1"),
        ] {
            let members = format!(
                "private void hash(String n) {{ MessageDigest.getInstance(n); }}\n\
                 void a() {{ hash(\"MD5\"); }}\n{unread}"
            );
            assert_eq!(seal(&members), expected, "{unread}");
        }
    }

    #[test]
    fn a_name_a_nested_class_may_inherit_is_not_taken_for_one_of_the_file() {
        // `Deep` can have a field or a class that this file does not show.
        let deep = |code: &str| format!("Object b(Dock o) {{ return o.new Deep() {{ {code} }}; }}");
        let hash = r#"private void hash(String n) { MessageDigest.getInstance(n); }
            void a() { hash("MD5"); }"#;
        let kind = r#"static class Kind {
                private Kind(String n) { MessageDigest.getInstance(n); }
            }
            Object a() { return new Kind("MD5"); }"#;
        for (members, more, expected) in [
            (hash, deep(r#"void b() { q.hash("SHA-1"); }"#), "MD5?"),
            (kind, deep(r#"Object c = new Kind("SHA-1");"#), "MD5?"),
        ] {
            assert_eq!(seal(&format!("{members}\n{more}")), expected, "{more}");
        }
        // `Pier` has both, in another file.
        let pier = "package org.harborline.docks;\n\
                    class Pier { Seal q; static class Kind { Kind(String n) { } } }\n";
        for (members, more) in [
            (hash, r#"void b() { q.hash("SHA-1"); }"#),
            (kind, r#"Object c = new Kind("SHA-1");"#),
        ] {
            let nested = format!("{members}\nstatic class In extends Pier {{ {more} }}");
            let near = file("", "", &nested, "");
            assert_eq!(
                read(&[("Seal.java", &near), ("Pier.java", pier)]),
                "MD5?",
                "{more}"
            );
        }
    }

    #[test]
    fn a_method_may_have_the_name_of_the_library_method_it_calls() {
        // The call it holds is one on `MessageDigest`, and not of its own.
        check(&[
            (
                r#"private MessageDigest getInstance(String n) {
                    return MessageDigest.getInstance(n);
                }
                void a() { getInstance("MD5"); }"#,
                "MD5",
            ),
            // One on what a library's call gives is not either.
            (
                r#"private void update(String n) { MessageDigest.getInstance(n); }
                void a() { update("MD5"); MessageDigest.getInstance("SHA-256").update("SHA-1"); }"#,
                "MD5 SHA-256",
            ),
        ]);
    }

    #[test]
    fn a_method_with_another_form_that_fits_is_not_read() {
        check(&[
            (
                r#"private void hash(String n) { MessageDigest.getInstance(n); }
                private void hash(Object n) { }
                void a() { hash("MD5"); }"#,
                "unknown",
            ),
            (
                r#"private void hash(String n) { MessageDigest.getInstance(n); }
                private void hash(Object... n) { }
                void a() { hash("MD5"); }"#,
                "unknown",
            ),
            (
                r#"private void hash(String... n) { MessageDigest.getInstance(n[0]); }
                void a() { hash("MD5"); }"#,
                "unknown",
            ),
            // Another number of parameters is another method.
            (
                r#"private void hash(String n) { MessageDigest.getInstance(n); }
                private void hash(String n, int i) { MessageDigest.getInstance(n); }
                void a() { hash("MD5"); hash("SHA-1", 1); }"#,
                "MD5 SHA-1",
            ),
        ]);
    }

    #[test]
    fn a_constructor_holds_what_this_super_and_new_pass() {
        check(&[
            // Every constructor call is read.
            (
                r#"private final String n;
                private Seal(String n) { this.n = n; }
                private Seal() { this("SHA-1"); }
                static Object a() { new Seal(); return new Seal("MD5"); }
                void b() { MessageDigest.getInstance(n); }"#,
                "SHA-1 MD5",
            ),
            (
                r#"Seal(String n) { MessageDigest.getInstance(n); }
                static Object a() { return new Seal("MD5"); }"#,
                "MD5?",
            ),
            // The call of an anonymous class runs it too.
            (
                r#"private Seal(String n) { MessageDigest.getInstance(n); }
                static Object a() { return new Seal("MD5") { }; }"#,
                "MD5",
            ),
            (
                r#"private Seal(String n) { MessageDigest.getInstance(n); }
                static Object a() { return new Seal("MD5"); }
                java.util.function.Function<String, Seal> b = Seal::new;"#,
                "MD5?",
            ),
            // On an object, the class may be another of that name.
            (
                r#"class In { private In(String n) { MessageDigest.getInstance(n); } }
                Object a() { return new In("MD5"); }
                Object b(Seal s) { return s.new In("SHA-1"); }"#,
                "MD5?",
            ),
            // An array is not made by a constructor.
            (
                r#"private Seal(String n) { MessageDigest.getInstance(n); }
                static Object a() { return new Seal("MD5"); }
                java.util.function.IntFunction<Seal[]> b = Seal[]::new;"#,
                "MD5",
            ),
            (
                r#"private Seal(String n) { MessageDigest.getInstance(n); }
                private Seal(Object n) { }
                static Object a() { return new Seal("MD5"); }"#,
                "unknown",
            ),
            (
                r#"private Seal(String n) { MessageDigest.getInstance(n); }
                private Seal(int i, Object... n) { }
                static Object a() { return new Seal("MD5"); }"#,
                "unknown",
            ),
            // `super(…)` runs the one of the class it extends.
            (
                r#"static class Base {
                    private Base(String n) { MessageDigest.getInstance(n); }
                }
                static class Sub extends Base { Sub() { super("MD5"); } }
                static class Other extends Object { Other(String n) { } }
                static class Last extends Other { Last() { super("SHA-1"); } }"#,
                "MD5",
            ),
        ]);
    }

    #[test]
    fn an_enum_constant_passes_its_arguments_to_the_constructor() {
        let read = |constants: &str, more: &str| {
            seal(&format!(
                "enum Kind {{ {constants};\n private final String n;\n\
                 Kind(String n) {{ this.n = n; }}\n {more}\n\
                 void a() {{ MessageDigest.getInstance(n); }} }}"
            ))
        };
        assert_eq!(read(r#"OLD("MD5"), NEW("SHA-256") { }"#, ""), "MD5 SHA-256");
        assert_eq!(
            read(r#"OLD("MD5"), PLAIN"#, r#"Kind() { this("SHA-1"); }"#),
            "MD5 SHA-1"
        );
        assert_eq!(read(r#"OLD("MD5"), SET(System.getenv("N"))"#, ""), "MD5?");
    }

    #[test]
    fn a_record_has_a_constructor_for_its_components_too() {
        let read = |header: &str, constructor: &str| {
            seal(&format!(
                "record Kind({header}) {{ {constructor} {{ this(1); MessageDigest.getInstance(n); }} }}\n\
                 Object a() {{ return new Kind(\"MD5\"); }}"
            ))
        };
        assert_eq!(read("int size", "Kind(String n)"), "unknown");
        assert_eq!(read("Object... all", "Kind(String n)"), "unknown");
        assert_eq!(read("String n", "Kind(String n)"), "MD5?");
        assert_eq!(read("int size, int more", "Kind(String n)"), "MD5?");
    }

    #[test]
    fn a_class_that_extends_another_reads_a_parameter_declared_string() {
        for (parameter, header, expected) in [
            ("String n", "extends Dock", "MD5"),
            ("java.lang.String n", "extends Dock", "MD5"),
            ("final String n", "extends Dock", "MD5"),
            // A method that `Dock` may have could take a `String`.
            ("Object n", "extends Dock", "unknown"),
            ("CharSequence n", "extends Dock", "unknown"),
            ("CharSequence n", "implements Dock", "MD5"),
            ("CharSequence n", "", "MD5"),
        ] {
            let members = format!(
                "private void hash({parameter}) {{ MessageDigest.getInstance((String) n); }}\n\
                 void a() {{ hash(\"MD5\"); }}"
            );
            assert_eq!(
                seal_in("", header, &members, ""),
                expected,
                "{parameter} {header}"
            );
        }
    }

    #[test]
    fn a_supertype_with_a_method_that_could_take_the_call_hides_its_own() {
        let members = r#"private void hash(String n) { MessageDigest.getInstance(n); }
            void a() { hash("MD5"); }"#;
        // What is read with the supertype in the same file, where two methods
        // of one name and number are told apart no further, and in another.
        for (method, here, there) in [
            ("void hash(Object n) { }", "unknown", "unknown"),
            ("static void hash(Object n) { }", "unknown", "unknown"),
            ("void hash(String n[]) { }", "unknown", "unknown"),
            ("void hash(Object... n) { }", "unknown", "unknown"),
            ("void hash(int i, Object... n) { }", "unknown", "unknown"),
            // One with the same types is replaced, and one of another name
            // or number, or a `private` one, cannot take the call.
            ("void hash(String n) { }", "unknown", "MD5"),
            ("private void hash(Object n) { }", "unknown", "MD5"),
            ("void hash(Object n, int i) { }", "MD5", "MD5"),
            ("void other(Object n) { }", "MD5", "MD5"),
        ] {
            let base = format!("class Dock {{ {method} }}");
            assert_eq!(
                seal_in("", "extends Dock", members, &base),
                here,
                "{method}"
            );
            let near = file("", "extends Dock", members, "");
            let far = format!("package org.harborline.docks;\n{base}\n");
            assert_eq!(
                read(&[("Seal.java", &near), ("Dock.java", &far)]),
                there,
                "{method} in another file"
            );
        }
        // Among many others, whatever their order.
        for at in [0, 20, 40] {
            let mut methods: Vec<String> = (0..40)
                .map(|at| format!("void m{at}(int i) {{ }}"))
                .collect();
            methods.insert(at, "void hash(Object n) { }".to_owned());
            let far = format!(
                "package org.harborline.docks;\nclass Dock {{ {} }}\n",
                methods.concat()
            );
            let near = file("", "extends Dock", members, "");
            let files = [("Seal.java", near.as_str()), ("Dock.java", &far)];
            assert_eq!(read(&files), "unknown", "{at}");
        }
        // An interface, further up, over a class that extends nothing.
        let far = "package org.harborline.docks;\ninterface Dock extends Pier { }\n\
                   interface Pier { default void hash(Object n) { } }\n";
        for (header, expected) in [("implements Dock", "unknown"), ("", "MD5")] {
            let near = file("", header, members, "");
            assert_eq!(
                read(&[("Seal.java", &near), ("Dock.java", far)]),
                expected,
                "{header}"
            );
        }
    }

    #[test]
    fn a_chain_of_supertypes_too_long_to_follow_may_hold_anything() {
        let hash = r#"private void hash(String n) { MessageDigest.getInstance(n); }
            void a() { hash("MD5"); }"#;
        let nested = format!(
            "{hash}\nstatic class In extends Dock1 {{ void b() {{ q.hash(\"SHA-1\"); }} }}"
        );
        for (steps, own, field) in [(64, "MD5", "MD5"), (65, "unknown", "MD5?")] {
            let chain = repeated(1..steps, |at| {
                format!("class Dock{at} extends Dock{} {{ }}\n", at + 1)
            });
            let chain = format!("{chain}class Dock{steps} {{ }}\n");
            assert_eq!(seal_in("", "extends Dock1", hash, &chain), own, "{steps}");
            assert_eq!(seal_in("", "", &nested, &chain), field, "{steps}");
        }
    }

    #[test]
    fn a_method_read_for_what_one_call_returns_takes_what_that_call_passes() {
        check(&[
            (
                r#"static String or(String n) { return n == null ? "SHA-1" : n; }
                void a() { MessageDigest.getInstance(or("MD5")); }
                void b() { MessageDigest.getInstance(or("SHA-256")); }"#,
                "SHA-1 MD5 SHA-1 SHA-256",
            ),
            (
                r#"static String same(String n) { return n; }
                void a(String m) { MessageDigest.getInstance(same(m)); same("MD5"); }"#,
                "unknown",
            ),
            // One call as the argument of another.
            (
                r#"static String same(String n) { return n; }
                void a() { MessageDigest.getInstance(same(same("MD5"))); }"#,
                "MD5",
            ),
            // Through a local, only what that call passes.
            (
                r#"static String same(String n) { String m = n; return m; }
                void a() { MessageDigest.getInstance(same("MD5")); same("SHA-1"); }"#,
                "MD5",
            ),
            // The parameter of a method around it holds what its calls pass.
            (
                r#"private void a(String n) {
                    class In {
                        String same(int i) { return n; }
                        private String last(int i) { return n; }
                        void b() { MessageDigest.getInstance(last(1)); }
                    }
                }
                void c() { a("MD5"); }"#,
                "MD5",
            ),
            // It may have been called by another call of the one read.
            (
                r#"private static void a(String n, int i) {
                    class In {
                        private String last(String m) { Seal.a(m, 1); return n; }
                        void b() { MessageDigest.getInstance(last("MD5")); }
                        void c() { last("SHA-1"); }
                    }
                }
                void c() { a("SHA-256", 0); }"#,
                "MD5 SHA-1 SHA-256",
            ),
            // On a class that the call's own class inherits.
            (
                r#"static class Base {
                    static class Kind { static String same(String n) { return n; } }
                }
                static class Sub extends Base {
                    void a() { MessageDigest.getInstance(Kind.same("MD5")); }
                }"#,
                "MD5",
            ),
            // A field may hold what another call passed.
            (
                r#"private String kept;
                private String keep(String n) { String was = kept; kept = n; return was; }
                void a() { MessageDigest.getInstance(keep("MD5")); keep("SHA-1"); }"#,
                "MD5 SHA-1",
            ),
            (
                r#"private String kept;
                private String keep(String n) { kept = n; return kept; }
                void a() { MessageDigest.getInstance(keep("MD5")); keep("SHA-1"); }"#,
                "MD5 SHA-1",
            ),
        ]);
        // The call may mean the method of the interface.
        let members = r#"private String same(String n) { return n; }
            void a() { MessageDigest.getInstance(same("MD5")); }"#;
        for (method, expected) in [
            ("String same(Object n)", "unknown"),
            ("String same(int i, int j)", "MD5"),
        ] {
            let dock = format!("interface Dock {{ {method}; }}");
            let near = file("", "implements Dock", members, "");
            let far = format!("package org.harborline.docks;\n{dock}\n");
            assert_eq!(
                read(&[("Seal.java", &near), ("Dock.java", &far)]),
                expected,
                "{method}"
            );
        }
    }

    #[test]
    fn a_method_read_for_many_calls_keeps_what_it_gives_without_their_names() {
        // Read once for each of ten calls, its names would pass the limit.
        let calls = "b ? same(m) : ".repeat(10);
        let members = format!(
            r#"static String same(String n) {{
                String t = "MD5";
                if (n == null) t = "SHA-1";
                if (n == "") t = "SHA-224";
                if (n == "a") t = "SHA-256";
                if (n == "b") t = "SHA-384";
                return t;
            }}
            void a(boolean b, String m) {{ MessageDigest.getInstance({calls}"MD5"); }}"#
        );
        assert_eq!(seal(&members), "MD5 SHA-1 SHA-224 SHA-256 SHA-384");
    }

    #[test]
    fn a_call_in_a_file_that_does_not_parse_leaves_only_defaults() {
        check(&[(
            r#"private void hash(String n) { MessageDigest.getInstance(n); }
            void a() { hash("MD5"); }
            void b() { int = ; }"#,
            "MD5?",
        )]);
    }

    #[test]
    fn a_curve_a_key_and_a_protocol_are_read_from_what_a_call_passes() {
        let imports = "import java.security.spec.*;\nimport javax.crypto.spec.*;\n\
                       import javax.net.ssl.*;";
        for (members, expected) in [
            (
                r#"private void a(String c) { new ECGenParameterSpec(c); }
                void b() { a("secp256r1"); }"#,
                "EC-secp256r1",
            ),
            (
                r#"private void a(byte[] k, String n) { new SecretKeySpec(k, n); }
                void b(byte[] k) { a(k, "AES"); }"#,
                "AES",
            ),
            (
                r#"void a(String p) { SSLContext.getInstance(p); }
                void b() { a("TLSv1.2"); }"#,
                "TLS 1.2?",
            ),
        ] {
            assert_eq!(seal_in(imports, "", members, ""), expected, "{members}");
        }
    }

    #[test]
    fn a_key_size_is_not_read_from_what_a_call_passes() {
        check(&[(
            r#"private void a(int size) {
                KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
                g.initialize(size);
            }
            void b() { a(1024); }"#,
            "RSA",
        )]);
    }

    /// What `part` gives for each of `range`, joined.
    fn repeated(range: Range<usize>, part: impl Fn(usize) -> String) -> String {
        range.map(part).collect::<Vec<_>>().concat()
    }

    /// A method called `calls` times, with a fallback of its own.
    fn called(calls: usize, name: impl Fn(usize) -> String) -> String {
        let calls = repeated(0..calls, |call| format!("hash({});\n", name(call)));
        format!(
            "private void hash(String n) {{\n if (n == null) n = \"SHA-1\";\n\
             MessageDigest.getInstance(n);\n}}\nvoid a() {{\n{calls}}}"
        )
    }

    #[test]
    fn calls_that_pass_more_than_is_read_leave_what_the_method_shows() {
        let same = |_| "\"MD5\"".to_owned();
        // The name itself, its fallback and what 62 calls pass make 64.
        assert_eq!(seal(&called(62, same)), "SHA-1 MD5");
        assert_eq!(seal(&called(63, same)), "SHA-1?");
        assert_eq!(seal(&called(65, same)), "SHA-1?");
        // Eight names are the most of one call.
        let sizes = |call| format!("\"SHA-512/{}\"", 224 + call);
        let eight = seal(&called(7, sizes));
        assert_eq!(eight.split(' ').count(), 8, "{eight}");
        assert_eq!(seal(&called(8, sizes)), "SHA-1?");
    }

    #[test]
    fn a_name_goes_through_eight_steps_and_no_more() {
        let chain = |methods: usize| {
            let passing = repeated(1..methods, |at| {
                format!("private void m{at}(String n) {{ m{}(n); }}\n", at - 1)
            });
            seal(&format!(
                "private void m0(String n) {{ MessageDigest.getInstance(n); }}\n{passing}\
                 void a() {{ m{}(\"MD5\"); }}",
                methods - 1
            ))
        };
        assert_eq!(chain(8), "MD5");
        assert_eq!(chain(9), "unknown");
    }

    #[test]
    fn the_last_parameter_java_allows_is_read() {
        let call = |count: usize| {
            let parameters = repeated(1..count, |at| format!("int p{at}, "));
            seal(&format!(
                "private void hash({parameters}String n) {{ MessageDigest.getInstance(n); }}\n\
                 void a() {{ hash({}\"MD5\"); }}",
                "0, ".repeat(count - 1)
            ))
        };
        assert_eq!(call(255), "MD5");
        assert_eq!(call(256), "unknown");
    }
}
