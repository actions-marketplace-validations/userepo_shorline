//! Whether what a method of an enum returns, or what a field of it holds,
//! can depend on which constant it is read from.
//!
//! A method such as `return old ? "MD5" : "SHA-256";` has two results, and
//! only one of them is right for `Suite.NEW`. The same goes for a field that
//! a constructor sets to one of the two. Which one it is is not worked out:
//! it is enough to know that the constant decides.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use tree_sitter::Node;

use super::asks::{held_by_new, is_question, parts_of_call};
use super::callers::{argument_count, formal_parameters};
use super::enums::Step;
use super::flow::{Flow, LIST_HELPERS, Role, Trace, Written, children, deciding, type_of};
use super::kinds::Origin;
use super::{
    Method, MethodIndex, Resolved, TypeIndex, VariableIndex, VariableKind, arity, has_modifiers,
    is_on_this, is_type_declaration, qualified_name, supertypes, text,
};
use crate::analyzer::{MAX_VALUE_HOPS, MAX_VALUE_NODES, argument, last_type_name};
use crate::declarations::BodyIndex;

/// The methods of every constant that are there to tell it from the others.
const TELLING_METHODS: [&str; 4] = ["compareTo", "equals", "name", "ordinal"];

/// Those that tell it from the others as well.
const NAMING_METHODS: [&str; 2] = ["hashCode", "toString"];

/// The methods of every enum that give the same for each of its constants.
/// `getClass` does not where these have bodies, and what such an enum gives
/// is not read for one of them.
const SHARED_METHODS: [&str; 4] = ["getClass", "getDeclaringClass", "valueOf", "values"];

/// What is known of the methods of enums so far.
#[derive(Debug, Default)]
pub(super) struct Known<'tree> {
    /// All methods, by their type and their name.
    methods: OnceCell<HashMap<(TypeIndex, String), Vec<MethodIndex>>>,
    /// All types, by their name.
    types: OnceCell<HashMap<String, Vec<TypeIndex>>>,
    /// What each type of the file passes on to those that extend it, by its
    /// name.
    passed_on: OnceCell<HashMap<String, Vec<PassedOn<'tree>>>>,
    imported: OnceCell<Imported>,
    /// What each class with no name has, by its body.
    unnamed: RefCell<HashMap<BodyIndex, Rc<PassedOn<'tree>>>>,
    members: RefCell<HashMap<BodyIndex, Rc<Members<'tree>>>>,
    /// The code of each member, by its node id.
    flows: RefCell<HashMap<usize, Rc<Flow<'tree>>>>,
    /// What tells how each method picks what it returns, by the node id of
    /// its body and what that is there for.
    clues: RefCell<HashMap<(usize, Role), Rc<Clues>>>,
    /// How many methods are being looked into for what they do with their
    /// parameters, each for a call in the one before.
    depth: Cell<usize>,
    /// Whether each looks at the constant, by the node id of its body.
    looking: RefCell<HashMap<usize, bool>>,
}

/// What an enum declares after its constants.
#[derive(Debug)]
struct Members<'tree> {
    /// In the order of the file.
    all: Vec<Node<'tree>>,
    /// Whether the enum implements an interface.
    has_interface: bool,
    /// The names of those that it does.
    interfaces: Vec<String>,
    /// The calls in them of methods of the enum on the same constant, by the
    /// name of the method.
    calls: OnceCell<HashMap<String, Vec<Node<'tree>>>>,
}

/// What a type that the file declares passes on to those that extend it.
#[derive(Debug)]
pub(super) struct PassedOn<'tree> {
    /// Where its declaration starts.
    place: usize,
    pub(super) is_interface: bool,
    /// The names of its methods.
    pub(super) methods: HashSet<String>,
    /// Whether one of them can replace one that it has from another type.
    pub(super) can_replace: bool,
    /// The names of its fields.
    fields: HashSet<String>,
    /// What each part of a record is declared as, by its name.
    pub(super) parts: HashMap<String, Written<'tree>>,
    /// The names of the types that it extends or implements.
    pub(super) above: Vec<String>,
}

/// A type around some code, or that of the code itself.
#[derive(Debug, Clone, Copy)]
pub(super) enum Around {
    Type(TypeIndex),
    /// A class with no name, by its body.
    Unnamed(BodyIndex),
}

/// What the file imports with `import static`, and the methods that it
/// declares outside any class.
#[derive(Debug, Default)]
pub(super) struct Imported {
    /// The types that it imports each name from; `None` for one that another
    /// file declares.
    by_name: HashMap<String, Vec<Option<TypeIndex>>>,
    /// The types of the file that it imports all of, with a `*`.
    whole: Vec<Option<TypeIndex>>,
    /// The names of the methods outside any class, as a Java 25 file can have
    /// them. They come before all that is imported.
    pub(super) outside: HashSet<String>,
}

impl Imported {
    /// The types that `name` can come from. One that is imported by its name
    /// comes before all that a `*` brings in. `None` when they are more than
    /// are looked at.
    pub(super) fn types_with(&self, name: &str) -> Option<&[Option<TypeIndex>]> {
        let types = self.by_name.get(name).unwrap_or(&self.whole);
        (types.len() <= MAX_VALUE_NODES).then_some(types)
    }
}

/// What a call may run.
#[derive(Debug, Default)]
struct Called {
    /// Methods of the file.
    seen: Vec<MethodIndex>,
    /// Whether it may be a method on the same constant that is not looked
    /// into.
    is_unseen: bool,
}

/// What a name that a member gives depends on, apart from what the methods
/// that the member calls do.
#[derive(Debug, Default)]
struct Clues {
    /// Whether that alone shows that it looks at the constant.
    looks: bool,
    /// The other methods of the enum that it calls, and what for.
    calls: Vec<(MethodIndex, Role)>,
    /// The parameters of the member that it uses, and what for.
    passed: Vec<(usize, Role)>,
}

/// Which of the names that a member gives is asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Asked<'tree> {
    /// All that it returns, as something that is there for the role.
    Returned(Role),
    /// What this expression holds where it stands, as something that is
    /// there for the role.
    Held(Node<'tree>, Role),
    /// Whether this code runs.
    Run(Node<'tree>),
}

impl<'tree> Resolved<'tree> {
    /// Whether what `method` of an enum returns depends on which constant it
    /// is called on.
    ///
    /// It is taken to when the method uses `this` by itself, or a method that
    /// tells the constants apart, as `ordinal()` does, whatever it does with
    /// it. What it throws, and what it passes to a call that stands alone,
    /// such as one that writes a log, do not count.
    ///
    /// It also does when a condition that decides what it returns uses a
    /// field of the constant. A field that is only compared with `null`, or
    /// asked whether it is empty, does not count: either name can then be the
    /// one. An index or a key that something is looked up at counts as a
    /// condition does. So does what another method of the enum gives, when
    /// that looks at the constant. Here only the code that the
    /// result depends on counts: what is returned, the locals in it, and the
    /// conditions, loops and jumps that decide what runs.
    pub(crate) fn looks_at_constant(&self, method: &Method<'tree>, source: &[u8]) -> bool {
        let Some(body) = method.body else {
            return false;
        };
        if let Some(known) = self.picks.looking.borrow().get(&body.id()) {
            return *known;
        }
        let looks = uses_constant(body, source)
            || self.looks(self.clues(method.home, body, Role::Plain, source), source);
        self.picks.looking.borrow_mut().insert(body.id(), looks);
        looks
    }

    /// The same for `value`, which a member of the enum with the body `home`
    /// gives a field. `steps` are the constructors that making the constant
    /// runs.
    ///
    /// What the constant passes to the first of them comes from it, as a
    /// field does. What a method that sets the field is passed, and whether
    /// it is called, is up to the calls of it in the enum.
    pub(super) fn is_given_by_look(
        &self,
        home: BodyIndex,
        steps: &[Step<'tree>],
        value: Node<'tree>,
        source: &[u8],
    ) -> bool {
        let mut pending = vec![Asked::Held(value, Role::Plain)];
        let mut seen = HashSet::new();
        while let Some(asked) = pending.pop() {
            let (Asked::Held(code, _) | Asked::Run(code)) = asked else {
                continue;
            };
            let Some(member) = self.members(home, source).at(code) else {
                continue;
            };
            if !seen.insert(asked) {
                continue;
            }
            let clues = self.find_clues(home, member, asked, source);
            let passed = clues.passed.clone();
            // More code than is followed is taken to look, too.
            if seen.len() > MAX_VALUE_NODES || self.looks(Rc::new(clues), source) {
                return true;
            }
            let calls = match member.kind() {
                "constructor_declaration" => {
                    let step = steps
                        .iter()
                        .position(|step| self.is_declared_by(step, member));
                    if step == Some(0) {
                        if passed.iter().any(|(_, role)| *role == Role::Condition) {
                            return true;
                        }
                        continue;
                    }
                    let step = step.and_then(|step| steps.get(step));
                    step.map(|step| step.caller).into_iter().collect()
                }
                "method_declaration" => match self.own_calls(home, member, source) {
                    Some(calls) => calls,
                    None => return true,
                },
                _ => Vec::new(),
            };
            for call in calls {
                pending.push(Asked::Run(call));
                let arguments = call.child_by_field_name("arguments");
                pending.extend(passed.iter().filter_map(|(position, role)| {
                    Some(Asked::Held(argument(arguments?, *position)?, *role))
                }));
            }
        }
        false
    }

    /// The calls in the enum with the body `home` that may run `method`, a
    /// method of it, on the same constant. `None` when there are some and it
    /// takes a variable number of arguments.
    fn own_calls(
        &self,
        home: BodyIndex,
        method: Node<'tree>,
        source: &[u8],
    ) -> Option<Vec<Node<'tree>>> {
        let members = self.members(home, source);
        let name = method.child_by_field_name("name")?;
        let Some(calls) = members.calls(source).get(&text(name, source)) else {
            return Some(Vec::new());
        };
        let count = arity(method.child_by_field_name("parameters")?)?;
        let passes = |call: &&Node<'_>| {
            let arguments = call.child_by_field_name("arguments");
            arguments.is_some_and(|arguments| argument_count(arguments) == count)
        };
        Some(calls.iter().filter(passes).copied().collect())
    }

    /// Whether `clues`, or those of a method that they lead to, show that
    /// the constant is looked at.
    fn looks(&self, clues: Rc<Clues>, source: &[u8]) -> bool {
        let mut called = HashSet::new();
        let mut pending = vec![clues];
        while let Some(clues) = pending.pop() {
            if clues.looks {
                return true;
            }
            for (index, role) in &clues.calls {
                // One that calls too many others is taken to look, too.
                if called.len() > MAX_VALUE_NODES {
                    return true;
                }
                if called.insert((*index, *role))
                    && let Some(helper) = self.names.methods.get(index.0)
                    && let Some(body) = helper.body
                {
                    pending.push(self.clues(helper.home, body, *role, source));
                }
            }
        }
        false
    }

    /// What tells how the method of the type with the body `home` that has
    /// the code `body` picks what it returns, when that is there for `role`.
    fn clues(&self, home: BodyIndex, body: Node<'tree>, role: Role, source: &[u8]) -> Rc<Clues> {
        let key = (body.id(), role);
        if let Some(known) = self.picks.clues.borrow().get(&key) {
            return Rc::clone(known);
        }
        let member = body.parent().unwrap_or(body);
        let clues = Rc::new(self.find_clues(home, member, Asked::Returned(role), source));
        let mut known = self.picks.clues.borrow_mut();
        known.insert(key, Rc::clone(&clues));
        clues
    }

    /// What `asked` depends on in `member`, one of the enum with the body
    /// `home`.
    fn find_clues(
        &self,
        home: BodyIndex,
        member: Node<'tree>,
        asked: Asked<'tree>,
        source: &[u8],
    ) -> Clues {
        let mut clues = Clues::default();
        let flow = self.flow(member, source);
        let names = Named {
            resolved: self,
            owner: self.owner_of(home),
            flow: &flow,
            lambda: None,
        };
        let mut trace = Trace::new(&flow);
        match asked {
            Asked::Returned(role) => trace.add_returns(role),
            Asked::Held(value, role) => {
                trace.reach(value);
                trace.add([value], role);
            }
            Asked::Run(code) => trace.reach(code),
        }
        while let Some((node, role)) = trace.next_part() {
            if is_aside(node) {
                continue;
            }
            // A field of the constant, by its name.
            let mut field = None;
            match node.kind() {
                "this" => clues.looks = true,
                "array_access" => {
                    trace.add(node.child_by_field_name("array"), role);
                    trace.add(node.child_by_field_name("index"), Role::Condition);
                }
                "identifier" => {
                    let local = flow.local(node, source);
                    if let Some(position) = local.and_then(|local| flow.parameter(local))
                        && !clues.passed.contains(&(position, role))
                    {
                        clues.passed.push((position, role));
                    }
                    if let Some(local) = local {
                        trace.follow(local, role);
                    }
                    if local.is_none_or(|local| flow.may_be_field(local)) {
                        field = Some(text(node, source));
                    }
                }
                "field_access" => {
                    let last = node.child_by_field_name("field");
                    if is_on_this(node) {
                        field = last.map(|last| text(last, source));
                    } else {
                        // The last part is a name only after a dot, or `this`.
                        let last = last.filter(|last| last.kind() == "this");
                        let object = node.child_by_field_name("object");
                        trace.add(object.into_iter().chain(last), role);
                    }
                }
                "method_invocation" => {
                    let called = self.called_by(home, node, source);
                    for (part, role) in self.call_parts(node, &called, role, &names, source) {
                        trace.add([part], role);
                    }
                    self.add_call(home, node, called, role, &mut clues, source);
                }
                "binary_expression" => {
                    let sides = ["left", "right"].map(|side| node.child_by_field_name(side));
                    let role = if is_question(node, &names, source) {
                        Role::Fallback
                    } else {
                        role
                    };
                    trace.add(sides.into_iter().flatten(), role);
                }
                // What an object is made with can decide what it gives.
                "object_creation_expression" if role == Role::Fallback => {
                    let held = held_by_new(node, &names, source);
                    let mut parts = children(node);
                    parts.retain(|part| part.kind() != "argument_list");
                    parts.extend(passed_by(node));
                    parts.retain(|part| Some(*part) != held);
                    trace.add(parts, Role::Condition);
                    trace.add(held, role);
                }
                // What an array is made with decides whether it is empty.
                "dimensions_expr" if role == Role::Fallback => {
                    trace.add(children(node), Role::Condition);
                }
                _ => {
                    let conditions = deciding(node, source);
                    let mut walker = node.walk();
                    let parts = node.named_children(&mut walker);
                    trace.add(parts.filter(|part| !conditions.contains(part)), role);
                    trace.add(conditions, Role::Condition);
                }
            }
            if field.is_some_and(|name| self.is_own_field(home, &name)) {
                clues.look_with(role);
            }
            if clues.looks {
                break;
            }
        }
        // More code than is followed is taken to look, too.
        clues.looks |= trace.is_cut();
        clues
    }

    /// The code of `member`.
    fn flow(&self, member: Node<'tree>, source: &[u8]) -> Rc<Flow<'tree>> {
        let mut known = self.picks.flows.borrow_mut();
        let flow = known.entry(member.id()).or_insert_with(|| {
            let all = &self.names.variables;
            let before = |place| all.partition_point(|one| one.declared.start_byte() < place);
            let within = before(member.start_byte())..before(member.end_byte());
            let variables = all.get(within).unwrap_or_default();
            let has_own_helpers = !self.types_named(LIST_HELPERS).is_empty();
            Rc::new(Flow::of(member, variables, has_own_helpers, source))
        });
        Rc::clone(flow)
    }

    /// The members of the enum with the body `home`.
    fn members(&self, home: BodyIndex, source: &[u8]) -> Rc<Members<'tree>> {
        let mut known = self.picks.members.borrow_mut();
        let members = known.entry(home).or_insert_with(|| {
            let constant = self.constants(home).first();
            let body = constant.and_then(Node::parent);
            Rc::new(Members::of(body, source))
        });
        Rc::clone(members)
    }

    /// Adds to `clues` what `call`, which stands for `role` in a method of the
    /// enum with the body `home` and may run `called`, tells by itself.
    fn add_call(
        &self,
        home: BodyIndex,
        call: Node<'tree>,
        called: Called,
        role: Role,
        clues: &mut Clues,
        source: &[u8],
    ) {
        if !is_on_constant(call) {
            return;
        }
        let name = name_of(call, source);
        let mut telling = TELLING_METHODS.iter().chain(&NAMING_METHODS);
        clues.looks |= telling.any(|telling| *telling == name);
        if called.is_unseen {
            clues.look_with(role);
        }
        let own = self.owner_of(home);
        for index in called.seen {
            let method = self.names.methods.get(index.0);
            if method.map(|method| method.owner) != own {
                continue;
            }
            // More than are followed.
            clues.looks |= clues.calls.len() > MAX_VALUE_NODES;
            if clues.looks {
                break;
            }
            if !clues.calls.contains(&(index, role)) {
                clues.calls.push((index, role));
            }
        }
    }

    /// What each part of `call`, which stands for `role` and may run `called`,
    /// is there for: what it is called on, unless that is the constant, and
    /// its arguments.
    ///
    /// Where the file shows the method, each argument is there for what the
    /// method does with it. One that it does nothing with is left out.
    fn call_parts(
        &self,
        call: Node<'tree>,
        called: &Called,
        role: Role,
        names: &Named<'_, 'tree>,
        source: &[u8],
    ) -> Vec<(Node<'tree>, Role)> {
        let passed = passed_by(call);
        let mut parts = Vec::new();
        if called.seen.is_empty() || called.is_unseen {
            let object = call.child_by_field_name("object");
            let object = object.filter(|_| !is_on_constant(call));
            parts = parts_of_call(call, object, role, names, source);
        }
        if passed.is_empty() {
            return parts;
        }
        for index in &called.seen {
            match self.uses_of_parameters(*index, role, source) {
                Some(clues) => {
                    let used = clues.passed.iter();
                    parts.extend(
                        used.filter_map(|(position, role)| Some((*passed.get(*position)?, *role))),
                    );
                }
                None => parts.extend(passed.iter().map(|part| (*part, Role::Condition))),
            }
        }
        parts
    }

    /// What tells what `method` does with its parameters, when what it
    /// returns is there for `role`. `None` when it has no body, or that is not
    /// followed.
    fn uses_of_parameters(
        &self,
        method: MethodIndex,
        role: Role,
        source: &[u8],
    ) -> Option<Rc<Clues>> {
        let method = self.names.methods.get(method.0)?;
        let body = method.body?;
        // This ends for one that calls itself, too.
        let depth = self.picks.depth.get();
        if depth >= MAX_VALUE_HOPS {
            return None;
        }
        self.picks.depth.set(depth.saturating_add(1));
        let clues = self.clues(method.home, body, role, source);
        self.picks.depth.set(depth);
        Some(clues).filter(|clues| !clues.looks)
    }

    /// What `call`, in a method of the type with the body `home`, may run, as
    /// far as the file shows it.
    ///
    /// Java takes the innermost type around the call that has a method of the
    /// name, also from a type above it, and picks among its methods by what is
    /// passed. Here the number of arguments picks, and a type that another
    /// file declares is taken to have no method that a type around the enum
    /// has too.
    fn called_by(&self, home: BodyIndex, call: Node<'tree>, source: &[u8]) -> Called {
        let name = name_of(call, source);
        let count = passed_by(call).len();
        let with_count = |methods: &[MethodIndex]| {
            let methods = methods.iter().copied();
            let takes = |index: &MethodIndex| {
                let method = self.names.methods.get(index.0);
                method.is_some_and(|method| method.arity == count)
            };
            methods.filter(takes).collect::<Vec<_>>()
        };
        let seen = |methods| Called {
            seen: with_count(methods),
            is_unseen: false,
        };
        let object = call.child_by_field_name("object");
        if !is_on_constant(call) {
            // `Seal.find(text)`, for a type of the file.
            let ty = object.filter(|object| object.kind() == "identifier");
            let ty = ty.and_then(|ty| self.type_named(&text(ty, source)));
            return match ty.map(|ty| self.origin_of(ty, &name, count, source)) {
                Some(Origin::File(from)) => seen(self.methods_of(from, &name)),
                _ => Called::default(),
            };
        }
        let members = self.members(home, source);
        let own = self.methods_named(home, &name);
        let owner = self.owner_of(home);
        let is_unseen = owner.map_or_else(
            || self.names.variadic.contains(&name),
            |owner| self.is_variadic_in(owner, &name),
        );
        if is_above(call) {
            return Called {
                seen: Vec::new(),
                is_unseen: true,
            };
        }
        let is_own = !own.is_empty();
        let own = with_count(own);
        if !own.is_empty() || is_unseen || is_own && members.has_interface {
            // One with no parameters is the one that a call without arguments
            // runs. Where some are passed, their types can tell another.
            let is_unseen = if own.is_empty() {
                is_unseen || members.has_interface
            } else {
                is_unseen && count > 0
            };
            return Called {
                seen: own,
                is_unseen,
            };
        }
        if SHARED_METHODS.contains(&&*name) {
            return Called::default();
        }
        if object.is_none() && !self.is_inherited(&members.interfaces, &name, source) {
            match self.origin_around(owner, &name, count, source) {
                Origin::File(from) => return seen(self.methods_of(from, &name)),
                Origin::Unknown => return Called::default(),
                Origin::Elsewhere | Origin::Changed
                    if self.imported(source).by_name.contains_key(&name) =>
                {
                    return Called::default();
                }
                Origin::Elsewhere | Origin::Changed => {}
            }
        }
        Called {
            seen: Vec::new(),
            is_unseen: members.has_interface,
        }
    }

    /// Whether each constant of the enum with the body `home` has a field
    /// `name` of its own.
    fn is_own_field(&self, home: BodyIndex, name: &str) -> bool {
        self.field_in(home, name).is_some_and(|field| {
            let kind = self.declared(field).map(|declared| declared.kind);
            kind == Some(VariableKind::Field) && !self.is_static(field)
        })
    }

    /// Whether a type has a method called `name` from one of `interfaces`, or
    /// from one that these extend, as far as the file declares them. Where
    /// they are more than are followed, it is taken to.
    fn is_inherited(&self, interfaces: &[String], name: &str, source: &[u8]) -> bool {
        self.is_passed_on(vec![interfaces], source, |ty| ty.methods.contains(name))
    }

    /// Whether `ty` has a field called `name` from a type that it extends or
    /// implements, as far as the file declares them. Where they are more than
    /// are followed, it is taken to.
    fn has_from_above(&self, ty: TypeIndex, name: &str, source: &[u8]) -> bool {
        let above = self.passed_on_by(ty, source).map(|ty| &*ty.above);
        let above = above.filter(|above| !above.is_empty());
        self.is_passed_on(above.into_iter().collect(), source, |ty| {
            ty.fields.contains(name)
        })
    }

    /// Whether `ty` extends or implements a type.
    pub(super) fn has_types_above(&self, ty: TypeIndex, source: &[u8]) -> bool {
        let known = self.passed_on_by(ty, source);
        known.is_none_or(|known| !known.above.is_empty())
    }

    /// Whether one of the types called as each of `above` says, or one that
    /// these extend or implement, passes on what `has` looks for.
    pub(super) fn is_passed_on(
        &self,
        above: Vec<&[String]>,
        source: &[u8],
        has: impl Fn(&PassedOn<'tree>) -> bool,
    ) -> bool {
        let known = self.passed_on(source);
        let mut pending = above;
        let mut seen = HashSet::new();
        while let Some(names) = pending.pop() {
            for name in names {
                if !seen.insert(name) {
                    continue;
                }
                for declared in known.get(name).into_iter().flatten() {
                    if has(declared) || pending.len() > MAX_VALUE_NODES {
                        return true;
                    }
                    pending.push(&declared.above);
                }
                if seen.len() > MAX_VALUE_NODES {
                    return true;
                }
            }
        }
        false
    }

    pub(super) fn passed_on(&self, source: &[u8]) -> &HashMap<String, Vec<PassedOn<'tree>>> {
        self.picks.passed_on.get_or_init(|| {
            let mut known: HashMap<_, Vec<_>> = HashMap::new();
            let mut pending: Vec<_> = self.names.root.into_iter().collect();
            while let Some(node) = pending.pop() {
                if is_type_declaration(node.kind())
                    && let Some(name) = node.child_by_field_name("name")
                {
                    let named = known.entry(text(name, source));
                    let body = node.child_by_field_name("body");
                    named.or_default().push(PassedOn::of(node, body, source));
                }
                pending.extend(children(node));
            }
            // They are looked for by that.
            for named in known.values_mut() {
                named.sort_unstable_by_key(|declared: &PassedOn<'_>| declared.place);
            }
            known
        })
    }

    /// What `ty` passes on.
    pub(super) fn passed_on_by(&self, ty: TypeIndex, source: &[u8]) -> Option<&PassedOn<'tree>> {
        let ty = self.names.types.get(ty.0)?;
        let named = self.passed_on(source).get(&ty.name)?;
        let found = named.binary_search_by_key(&ty.place, |declared| declared.place);
        named.get(found.ok()?)
    }

    /// Whether `ty` extends or implements `other`, also by way of other types.
    pub(super) fn is_under(&self, ty: TypeIndex, other: TypeIndex, source: &[u8]) -> bool {
        let known = |ty| self.passed_on_by(ty, source);
        known(ty).zip(known(other)).is_some_and(|(ty, other)| {
            self.is_passed_on(vec![&ty.above], source, |above| above.place == other.place)
        })
    }

    /// `owner`, and the types around it from the inside out.
    pub(super) fn around(&self, owner: Option<TypeIndex>) -> impl Iterator<Item = Around> {
        std::iter::successors(owner.map(Around::Type), |inner| {
            let body = match inner {
                Around::Type(ty) => self.names.types.get(ty.0)?.around?,
                Around::Unnamed(body) => self.names.unnamed.get(body)?.around?,
            };
            let (_, ty) = self.names.bodies.get(body.0)?;
            Some(ty.map_or(Around::Unnamed(body), Around::Type))
        })
    }

    /// Whether the class with no name that has the body `body` has what `has`
    /// looks for: of its own, or from a type of the file.
    pub(super) fn is_in_unnamed(
        &self,
        body: BodyIndex,
        source: &[u8],
        has: impl Fn(&PassedOn<'tree>) -> bool,
    ) -> bool {
        let Some(class) = self.names.unnamed.get(&body) else {
            return true;
        };
        let mut known = self.picks.unnamed.borrow_mut();
        let own = known
            .entry(body)
            .or_insert_with(|| Rc::new(PassedOn::of(class.made, Some(class.body), source)));
        let own = Rc::clone(own);
        drop(known);
        has(&own) || self.is_passed_on(vec![&own.above], source, has)
    }

    /// The field that `name` means in `owner`: one of that type or of one
    /// around it, one that the file imports from a type of its own, or
    /// `Type.NAME`.
    pub(super) fn field_named(
        &self,
        owner: Option<TypeIndex>,
        name: Node<'tree>,
        source: &[u8],
    ) -> Option<VariableIndex> {
        let field_of = |ty: TypeIndex, field: Node<'_>| {
            let key = (ty, text(field, source));
            self.names.fields.get(&key).copied()
        };
        if is_on_this(name) {
            return field_of(owner?, name.child_by_field_name("field")?);
        }
        if name.kind() == "identifier" {
            return self.field_around(owner, name, source);
        }
        let object = name.child_by_field_name("object")?;
        let ty = self.type_named(&text(object, source))?;
        field_of(ty, name.child_by_field_name("field")?)
    }

    /// The field that the plain name `name` means in `owner`.
    fn field_around(
        &self,
        owner: Option<TypeIndex>,
        name: Node<'tree>,
        source: &[u8],
    ) -> Option<VariableIndex> {
        let word = text(name, source);
        let field_of = |ty: TypeIndex| self.names.fields.get(&(ty, word.clone())).copied();
        // Java takes what a type has from another before what is around it.
        // Which one that is is not worked out.
        let has = |ty| field_of(ty).is_some() || self.has_from_above(ty, &word, source);
        for around in self.around(owner) {
            match around {
                Around::Type(ty) if has(ty) => return field_of(ty),
                Around::Unnamed(body)
                    if self.is_in_unnamed(body, source, |ty| ty.fields.contains(&word)) =>
                {
                    return None;
                }
                Around::Type(_) | Around::Unnamed(_) => {}
            }
        }
        let types = self.imported(source).types_with(&word)?;
        let mut types = types.iter().filter(|ty| ty.is_none_or(has));
        let only = types.next().filter(|_| types.next().is_none())?;
        field_of((*only)?).filter(|field| self.is_static(*field))
    }

    /// What the constant that `name` means in `owner` is declared with, and
    /// the type that has it.
    fn constant_named(
        &self,
        owner: Option<TypeIndex>,
        name: Node<'tree>,
        source: &[u8],
    ) -> Option<(Node<'tree>, Option<TypeIndex>)> {
        let declared = self.declared(self.field_named(owner, name, source)?)?;
        let is_constant = declared.kind == VariableKind::Constant;
        let value = declared.initializer.filter(|_| is_constant)?;
        Some((value, declared.owner))
    }

    /// What the file imports with `import static`, and what is outside any
    /// class.
    pub(super) fn imported(&self, source: &[u8]) -> &Imported {
        self.picks.imported.get_or_init(|| {
            let mut imported = Imported::default();
            let mut package = String::new();
            for part in self.names.root.into_iter().flat_map(children) {
                let is_name = |name: &Node<'_>| name.kind().ends_with("identifier");
                let path = children(part).into_iter().find(is_name);
                let path = path.map_or_else(String::new, |path| qualified_name(path, source));
                let mut walker = part.walk();
                let mut has = |kind| part.children(&mut walker).any(|part| part.kind() == kind);
                match part.kind() {
                    "package_declaration" => package = path + ".",
                    "method_declaration" => {
                        imported.outside.insert(name_of(part, source));
                    }
                    "import_declaration" if !has("static") => {}
                    "import_declaration" if has("asterisk") => {
                        let ty = self.type_at(&path, &package);
                        imported.whole.extend(ty.map(Some));
                    }
                    "import_declaration" => {
                        if let Some((ty, name)) = path.rsplit_once('.') {
                            let from = imported.by_name.entry(name.to_owned());
                            from.or_default().push(self.type_at(ty, &package));
                        }
                    }
                    _ => {}
                }
            }
            imported
        })
    }

    /// The type of the file with the full name `path`. `package` is what the
    /// names of its types start with.
    fn type_at(&self, path: &str, package: &str) -> Option<TypeIndex> {
        let mut names = path.strip_prefix(package)?.split('.');
        let mut tops = self.types_named(names.next()?).iter();
        let is_top = |ty: &&TypeIndex| {
            let ty = self.names.types.get(ty.0);
            ty.is_some_and(|ty| ty.parent.is_none() && ty.around.is_none())
        };
        let top = tops.find(is_top).copied()?;
        names.try_fold(top, |ty, name| {
            *self.names.members.get(&(ty, name.to_owned()))?
        })
    }

    /// The methods called `name` of the type with the body `home`.
    fn methods_named(&self, home: BodyIndex, name: &str) -> &[MethodIndex] {
        self.owner_of(home)
            .map_or(&[], |owner| self.methods_of(owner, name))
    }

    /// The type called `name`, where the file declares one such type.
    pub(super) fn type_named(&self, name: &str) -> Option<TypeIndex> {
        match self.types_named(name) {
            [only] => Some(*only),
            _ => None,
        }
    }

    /// The types of the file called `name`.
    pub(super) fn types_named(&self, name: &str) -> &[TypeIndex] {
        let types = self.picks.types.get_or_init(|| {
            let mut types: HashMap<_, Vec<_>> = HashMap::new();
            for (index, ty) in self.names.types.iter().enumerate() {
                let named = types.entry(ty.name.clone());
                named.or_default().push(TypeIndex(index));
            }
            types
        });
        types.get(name).map_or(&[], Vec::as_slice)
    }

    /// Whether `ty` declares a method called `name` that takes a variable
    /// number of arguments.
    pub(super) fn is_variadic_in(&self, ty: TypeIndex, name: &str) -> bool {
        self.names.variadic_in.contains(&(ty, name.to_owned()))
    }

    /// The methods called `name` that `ty` declares, without one that takes
    /// a variable number of arguments.
    pub(super) fn methods_of(&self, ty: TypeIndex, name: &str) -> &[MethodIndex] {
        let methods = self.picks.methods.get_or_init(|| {
            let mut methods: HashMap<_, Vec<_>> = HashMap::new();
            for (index, method) in self.names.methods.iter().enumerate() {
                let named = methods.entry((method.owner, method.name.clone()));
                named.or_default().push(MethodIndex(index));
            }
            methods
        });
        let named = methods.get(&(ty, name.to_owned()));
        named.map_or(&[], Vec::as_slice)
    }
}

/// What the names in a member of the type `owner` hold, for the code `flow` of
/// that member.
#[derive(Debug, Clone, Copy)]
pub(super) struct Named<'known, 'tree> {
    pub(super) resolved: &'known Resolved<'tree>,
    pub(super) owner: Option<TypeIndex>,
    pub(super) flow: &'known Flow<'tree>,
    /// A lambda that is passed nothing of a type of the file.
    pub(super) lambda: Option<Node<'tree>>,
}

impl<'tree> Named<'_, 'tree> {
    /// Every value that `name`, a local or a constant of the file, can hold,
    /// with what the names in them mean; `None` when that is not known.
    pub(super) fn values_of(
        &self,
        name: Node<'tree>,
        source: &[u8],
    ) -> Option<(Vec<Node<'tree>>, Self)> {
        if let Some(local) = self.flow.local(name, source) {
            return Some((self.flow.values(local)?, *self));
        }
        let (value, owner) = self.resolved.constant_named(self.owner, name, source)?;
        Some((vec![value], Self { owner, ..*self }))
    }
}

/// Whether `body`, the code of a method of an enum, uses the constant that it
/// runs on other than to read its fields. What does not pick what the method
/// returns is left out, as [`is_aside`] tells it.
fn uses_constant(body: Node<'_>, source: &[u8]) -> bool {
    let mut pending = vec![body];
    while let Some(node) = pending.pop() {
        if is_aside(node) {
            continue;
        }
        let object = node.child_by_field_name("object");
        let is_own = object.is_none() || is_on_this(node);
        let tells = node.kind() == "method_invocation"
            && is_own
            && node
                .child_by_field_name("name")
                .is_some_and(|name| TELLING_METHODS.contains(&text(name, source).as_str()));
        if tells || node.kind() == "this" {
            return true;
        }
        // `this` in `this.text` only names the field.
        let mut walker = node.walk();
        let parts = node.named_children(&mut walker);
        pending.extend(parts.filter(|part| !is_own || Some(*part) != object));
    }
    false
}

/// Whether `node` is code that does not pick what its method returns: what
/// it throws, or a call that stands alone, with what that is passed.
fn is_aside(node: Node<'_>) -> bool {
    match node.kind() {
        "throw_statement" | "assert_statement" => true,
        "expression_statement" => {
            let mut walker = node.walk();
            node.named_children(&mut walker)
                .any(|child| child.kind() == "method_invocation")
        }
        _ => false,
    }
}

/// The name of the method that `call` calls.
pub(super) fn name_of(call: Node<'_>, source: &[u8]) -> String {
    let name = call.child_by_field_name("name");
    name.map_or_else(String::new, |name| text(name, source))
}

/// What `call`, or a `new`, passes, in order.
pub(super) fn passed_by(call: Node<'_>) -> Vec<Node<'_>> {
    let arguments = call.child_by_field_name("arguments");
    let mut passed = arguments.map_or_else(Vec::new, children);
    passed.retain(|part| !part.is_extra());
    passed
}

/// Whether `call` is made on the constant that its method runs on, as far as
/// it shows: by the name alone, on `this`, or on `super`.
fn is_on_constant(call: Node<'_>) -> bool {
    let object = call.child_by_field_name("object");
    object.is_none_or(|object| object.kind() == "super") || is_on_this(call) || is_above(call)
}

/// Whether `call` runs a method of an interface that its enum has, as
/// `Berth.super.berth()` does.
fn is_above(call: Node<'_>) -> bool {
    let object = call.child_by_field_name("object");
    children(call)
        .into_iter()
        .any(|part| part.kind() == "super" && Some(part) != object)
}

/// The names of the types that `node` lists, as after `implements`.
fn types_in(node: Option<Node<'_>>, source: &[u8]) -> Vec<String> {
    let lists = node.into_iter().flat_map(children);
    let types = lists
        .filter(|list| list.kind() == "type_list")
        .flat_map(children);
    let plain = types.filter_map(|ty| match ty.kind() {
        "generic_type" => ty.named_child(0),
        _ => Some(ty),
    });
    plain
        .filter_map(last_type_name)
        .map(|name| text(name, source))
        .collect()
}

impl<'tree> PassedOn<'tree> {
    /// What the type that `node` declares does, with the members in `body`.
    /// Nothing extends a class with no name: for one, it is what the code in
    /// it can use.
    fn of(node: Node<'tree>, body: Option<Node<'tree>>, source: &[u8]) -> Self {
        let is_interface = node.kind() == "interface_declaration";
        let is_named = is_type_declaration(node.kind());
        let mut methods = HashSet::new();
        let mut can_replace = false;
        let mut fields = HashSet::new();
        let mut pending = body.map_or_else(Vec::new, children);
        while let Some(part) = pending.pop() {
            if is_named && has_modifiers(part, &["private"]) {
                continue;
            }
            match part.kind() {
                // Where the methods of an enum are.
                "enum_body_declarations" => pending.extend(children(part)),
                // Those of a constant alone.
                "enum_constant" => can_replace |= part.child_by_field_name("body").is_some(),
                "method_declaration" => {
                    let is_static = has_modifiers(part, &["static"]);
                    can_replace |= !is_static;
                    // That of an interface is not passed on.
                    if !(is_interface && is_static) {
                        methods.insert(name_of(part, source));
                    }
                }
                "constant_declaration" | "field_declaration" => {
                    let mut walker = part.walk();
                    let declared = part.children_by_field_name("declarator", &mut walker);
                    let names =
                        declared.filter_map(|declared| declared.child_by_field_name("name"));
                    fields.extend(names.map(|name| text(name, source)));
                }
                _ => {}
            }
        }
        let parts = node
            .child_by_field_name("parameters")
            .into_iter()
            .flat_map(formal_parameters)
            .filter_map(|part| {
                let name = part.child_by_field_name("name")?;
                Some((text(name, source), type_of(part, part)?))
            });
        let parts: HashMap<_, _> = parts.collect();
        let above = supertypes(node, source).into_iter();
        let above: Vec<_> = above
            .filter_map(|mut names| names.pop())
            .map(String::from)
            .collect();
        // Each part of a record is a method, too.
        can_replace |= !parts.is_empty() && !above.is_empty();
        Self {
            place: node.start_byte(),
            is_interface,
            methods,
            can_replace,
            fields,
            parts,
            above,
        }
    }
}

impl Clues {
    /// Notes that something of the constant, such as a field, is there for
    /// `role`.
    fn look_with(&mut self, role: Role) {
        self.looks |= role == Role::Condition;
    }
}

impl<'tree> Members<'tree> {
    /// Those in `body`, that of an enum.
    fn of(body: Option<Node<'tree>>, source: &[u8]) -> Self {
        let mut all = Vec::new();
        if let Some(body) = body {
            let mut walker = body.walk();
            for part in body.named_children(&mut walker) {
                if part.kind() == "enum_body_declarations" {
                    let mut walker = part.walk();
                    all.extend(part.named_children(&mut walker));
                }
            }
        }
        let declared = body.and_then(|body| body.parent());
        let interfaces = declared.and_then(|declared| declared.child_by_field_name("interfaces"));
        Self {
            has_interface: interfaces.is_some(),
            interfaces: types_in(interfaces, source),
            all,
            calls: OnceCell::new(),
        }
    }

    /// The member that `code`, a part of one, is in.
    fn at(&self, code: Node<'_>) -> Option<Node<'tree>> {
        let place = code.start_byte();
        let after = self
            .all
            .partition_point(|member| member.start_byte() <= place);
        self.all.get(after.checked_sub(1)?).copied()
    }

    fn calls(&self, source: &[u8]) -> &HashMap<String, Vec<Node<'tree>>> {
        self.calls.get_or_init(|| {
            let mut calls: HashMap<_, Vec<_>> = HashMap::new();
            let mut pending = self.all.clone();
            while let Some(node) = pending.pop() {
                if node.kind() == "method_invocation"
                    && (node.child_by_field_name("object").is_none() || is_on_this(node))
                    && let Some(name) = node.child_by_field_name("name")
                {
                    calls.entry(text(name, source)).or_default().push(node);
                }
                let mut walker = node.walk();
                pending.extend(node.named_children(&mut walker));
            }
            calls
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use crate::analyzer::MAX_VALUE_NODES;
    use crate::search::tests::read;

    /// What `Kind.B.digest()` and `kind.digest()` read, for a parameter
    /// `kind`, in that order. `rest` is what comes after `String digest() {`
    /// in the enum, and can end with the start of another method.
    fn digests(rest: &str) -> String {
        let file = format!(
            "package org.harborline.docks;\nimport java.security.*;\nimport java.util.*;\n\
             interface Berth {{ default int berth() {{ return hashCode() & 1; }} }}\n\
             class Seal {{\nstatic boolean pier(int i) {{ return i == 0; }}\n\
             static boolean bare(String s) {{ return s == null; }}\n\
             static boolean dry() {{ return name().isEmpty(); }} static String name() {{ return \"\"; }}\n\
             static final String HULL = \"\";\n\
             static boolean wide(int i) {{ return deep(i); }}\n\
             static boolean deep(Object o) {{ return o == null; }}\n\
             static boolean deep(int... i) {{ return i[0] == 0; }}\n\
             enum Kind implements Berth {{ A(\"0\", \"MD5\"), B(\"1\", \"SHA-1\");\n\
             private static final String[] ALL = {{ \"MD5\", \"SHA-1\" }};\n\
             private static final Map<Integer, String> MAP = Map.of(0, \"MD5\", 1, \"SHA-1\");\n\
             static int count; final int at; final String t; final String[] own = {{ \"A\" }};\n\
             Kind(String s, String t) {{ this.at = Integer.parseInt(s); this.t = t; }}\n\
             static String find(int i) {{ return i == 0 ? null : \"\"; }}\n\
             String digest() {{ {rest} }} }}\n\
             void a() {{ MessageDigest.getInstance(Kind.B.digest()); }}\n\
             void b(Kind kind) {{ MessageDigest.getInstance(kind.digest()); }}\n}}\n"
        );
        read(&[("Seal.java", &file)])
    }

    #[test]
    fn a_method_that_picks_by_a_field_is_read_only_for_any_constant() {
        for rest in [
            "return at == 0 ? \"MD5\" : \"SHA-1\";",
            "if (this.at == 0) return \"MD5\"; return \"SHA-1\";",
            "switch (at) { case 0: return \"MD5\"; default: return \"SHA-1\"; }",
            "while (at < 1) { return \"MD5\"; } return \"SHA-1\";",
            "if (t.equals(\"MD5\")) return \"MD5\"; return \"SHA-1\";",
            "return t.trim().length() == 3 ? \"MD5\" : \"SHA-1\";",
            "return Kind.find(at) == null ? \"MD5\" : \"SHA-1\";",
            "return find(at) == null ? \"MD5\" : \"SHA-1\";",
            "return A.at == at ? \"MD5\" : \"SHA-1\";",
            "return Kind.this.t.length() == 3 ? \"MD5\" : \"SHA-1\";",
            // By way of a local.
            "boolean old = at == 0; return old ? \"MD5\" : \"SHA-1\";",
            "for (String s : own) { if (s.length() == 1) return \"MD5\"; } return \"SHA-1\";",
            "for (String s : own) { return \"MD5\"; } return \"SHA-1\";",
            "boolean old = false; for (String s : own) { old = true; }\n\
             return old ? \"MD5\" : \"SHA-1\";",
            "int n = 0; for (String s : own) { n++; } return n == 0 ? \"MD5\" : \"SHA-1\";",
            "int i; i = at; if (count > 0 || i == 0) return \"MD5\"; return \"SHA-1\";",
            // Whether a text can be read as a number is up to the text.
            "try { Integer.parseInt(t); return \"MD5\"; }\n\
             catch (NumberFormatException e) { return \"SHA-1\"; }",
            // By way of what decides which value a local has at the end.
            "String s = \"MD5\"; if (at == 0) s = \"SHA-1\"; return s;",
            "String s = \"MD5\"; for (int i = 0; i < 2; i++) { if (i == at) break; s = \"SHA-1\"; }\n\
             return s;",
            "int n = 0; if (at == 0) n++; return n == 0 ? \"MD5\" : \"SHA-1\";",
            "String s = at == 0 ? null : \"\"; return s == null ? \"MD5\" : \"SHA-1\";",
            "List<String> all = new ArrayList<>(); if (at == 0) all.add(\"\");\n\
             return all.isEmpty() ? \"MD5\" : \"SHA-1\";",
            "List<String> all = new ArrayList<>(); if (at == 0) Collections.addAll(all, \"\");\n\
             return all.isEmpty() ? \"MD5\" : \"SHA-1\";",
            "StringBuilder all = new StringBuilder(); all.append(at).append(\"\");\n\
             return all.length() == 1 ? \"MD5\" : \"SHA-1\";",
            "String[] all = new String[1]; if (at == 0) all[0] = \"\";\n\
             for (String s : all) { if (s == null) return \"MD5\"; } return \"SHA-1\";",
            "try (java.io.StringReader all = at == 0 ? null : new java.io.StringReader(\"\")) {\n\
             return all == null ? \"MD5\" : \"SHA-1\"; }",
            // And of other methods.
            "return old() ? \"MD5\" : \"SHA-1\"; } boolean old() { return at == 0;",
            "boolean old = old(); return old ? \"MD5\" : \"SHA-1\"; }\n\
             boolean old() { return isOld(); } boolean isOld() { return this.at == 0;",
        ] {
            assert_eq!(digests(rest), "unknown MD5 SHA-1", "{rest}");
        }
    }

    #[test]
    fn a_method_that_picks_in_a_roundabout_way_is_read_only_for_any_constant() {
        for rest in [
            // By a condition within a `switch`, or by what `&&` leaves out.
            "Object o = count; switch (o) { case Integer n when at == 0: return \"MD5\";\n\
             default: return \"SHA-1\"; }",
            "Object o = count; String s;\n\
             switch (o) { case Integer n when at == 0 -> s = \"MD5\"; default -> s = \"SHA-1\"; }\n\
             return s;",
            "String s = \"MD5\"; boolean b = at == 0 && (s = \"SHA-1\") != null; return s;",
            "String s = \"MD5\"; boolean b = count == 0 && at == 0 && (s = \"SHA-1\") != null;\n\
             return s;",
            "String s = \"MD5\"; boolean b = at == 1 || (s = \"SHA-1\") != null; return s;",
            // By what a call puts in a list, wherever the call stands.
            "List<String> all = new ArrayList<>(); if (all.add(at == 0 ? \"a\" : \"b\")) { count++; }\n\
             return all.contains(\"a\") ? \"MD5\" : \"SHA-1\";",
            "List<String> all = new ArrayList<>(); boolean b = at == 0 && all.add(\"\");\n\
             return all.isEmpty() ? \"MD5\" : \"SHA-1\";",
            "List<Integer> all = new ArrayList<>(); if (Collections.addAll(all, at)) { count++; }\n\
             return all.contains(0) ? \"MD5\" : \"SHA-1\";",
            "StringBuilder all = new StringBuilder(); int n = all.append(at).append(\"\").length();\n\
             return all.charAt(0) == 0 ? \"MD5\" : \"SHA-1\";",
            "StringBuilder all = new StringBuilder(); int n = (all.append(\"\")).append(at).length();\n\
             return all.charAt(0) == 0 ? \"MD5\" : \"SHA-1\";",
            // By which element is changed.
            "boolean[] all = new boolean[2]; all[at] = true;\n\
             for (boolean b : all) { if (b) return \"MD5\"; } return \"SHA-1\";",
            "int[] all = new int[2]; all[at]++;\n\
             for (int n : all) { if (n == 0) return \"MD5\"; } return \"SHA-1\";",
            "int[][] all = new int[2][2]; all[at][0] = 1;\n\
             for (int[] n : all) { if (n.length == 0) return \"MD5\"; } return \"SHA-1\";",
            "var all = new int[2]; Arrays.fill(all, at);\n\
             return all.length == 0 ? \"MD5\" : \"SHA-1\";",
            "int[] own = new int[2]; var all = count > 0 ? own : null; Arrays.fill(all, at);\n\
             return all.length == 0 ? \"MD5\" : \"SHA-1\";",
            "String all[] = { \"\" }; Arrays.fill(all, t);\n\
             return all.length == 0 ? \"MD5\" : \"SHA-1\";",
            // A local of the same name is in scope elsewhere.
            "for (int at = 0; at < 2; at++) { count++; } return at == 0 ? \"MD5\" : \"SHA-1\";",
            "{ int at = 5; count += at; } if (at == 0) return \"MD5\"; return \"SHA-1\";",
            "new Object() { void a() { int at = 1; count += at; } }.a();\n\
             return at == 0 ? \"MD5\" : \"SHA-1\";",
            "Object o = count; if (o instanceof Integer at && at > 5) { count++; }\n\
             return at == 0 ? \"MD5\" : \"SHA-1\";",
            "int n = at; new Object() { void a() { int n = 1; count += n; } }.a();\n\
             return n == 0 ? \"MD5\" : \"SHA-1\";",
            // By way of a key or an index, or of what a method does with it.
            "return MAP.get(at) == null ? \"MD5\" : \"SHA-1\";",
            "return ALL[at] == null ? \"MD5\" : \"SHA-1\";",
            "return MAP.getOrDefault(at, \"\").isEmpty() ? \"MD5\" : \"SHA-1\";",
            "return own[0].equals(\"A\") ? \"MD5\" : \"SHA-1\";",
            "return pick(at) ? \"MD5\" : \"SHA-1\"; }\n\
             static boolean pick(int i) { return ALL[i].length() == 3;",
            "return pick(at) ? \"MD5\" : \"SHA-1\"; } static boolean pick(int i) { return i == 0;",
            "return Kind.pick(at) == null ? \"MD5\" : \"SHA-1\"; }\n\
             static String pick(int i) { return i == 0 ? null : \"\";",
            "return pick(t, at) ? \"MD5\" : \"SHA-1\"; }\n\
             static boolean pick(String s, int i) { return s == null || i == 0;",
            // One that calls itself, or that has a long way to go.
            "return pick(at) ? \"MD5\" : \"SHA-1\"; }\n\
             static boolean pick(int i) { return i > 5 ? pick(i - 1) : i == 0;",
            // One of a class around the enum, and one that is not shown.
            "return Seal.pier(at) ? \"MD5\" : \"SHA-1\";",
            "return pier(at) ? \"MD5\" : \"SHA-1\";",
            "return wide(at) ? \"MD5\" : \"SHA-1\";",
            "return Seal.deep(at) ? \"MD5\" : \"SHA-1\";",
            // Two types of one name are not told apart.
            "return Quay.old(at) ? \"MD5\" : \"SHA-1\"; }\n\
             static class Quay { static boolean old(int i) { return count > 0; } }\n\
             static class Far { static class Quay { static boolean old(int i) { return i == 0; } } }\n\
             void a() {",
            "return Far.pier(at) ? \"MD5\" : \"SHA-1\";",
            "return Far.pier(at) == null ? \"MD5\" : \"SHA-1\";",
            // One of two that take as many arguments.
            "return pick(t) ? \"MD5\" : \"SHA-1\"; } static boolean pick(Object o) { return o == null; }\n\
             static boolean pick(String s) { return s.length() == 3;",
            // What asks for more than whether a text is empty.
            "return t.length() == 1 ? \"MD5\" : \"SHA-1\";",
            "return t.length() > 1 ? \"MD5\" : \"SHA-1\";",
            "return 1 < t.length() ? \"MD5\" : \"SHA-1\";",
            "return length() == 0 ? \"MD5\" : \"SHA-1\"; } int length() { return at;",
            "return this.length() == 0 ? \"MD5\" : \"SHA-1\"; } int length() { return at;",
            "return isEmpty() ? \"MD5\" : \"SHA-1\"; } boolean isEmpty() { return at == 0;",
            "return at + \"\" == t ? \"MD5\" : \"SHA-1\";",
            "return t.notEmpty(count) ? \"MD5\" : \"SHA-1\";",
            "return (\"\" + at).equals(\"0\") ? \"MD5\" : \"SHA-1\";",
            "return Objects.equals(t, A.t) ? \"MD5\" : \"SHA-1\";",
            "String[] all = { \"\" }; Arrays.fill(all, t); return all[0].isEmpty() ? \"MD5\" : \"SHA-1\";",
            "String[] all = new String[2]; all[at] = \"\";\n\
             return all[0] == null ? \"MD5\" : \"SHA-1\";",
            // A method with a variable number of parameters is not looked into.
            "return old(1) ? \"MD5\" : \"SHA-1\"; } boolean old(int... n) { return at == 0;",
            "return old(1) ? \"MD5\" : \"SHA-1\"; } boolean old() { return count > 0; }\n\
             boolean old(int... n) { return at == 0;",
            // Nor is one of an interface that this one hides.
            "return berth() > 0 ? \"MD5\" : \"SHA-1\"; }\n\
             public int berth() { return Berth.super.berth();",
        ] {
            assert_eq!(digests(rest), "unknown MD5 SHA-1", "{rest}");
        }
    }

    #[test]
    fn a_method_that_uses_the_constant_itself_is_read_only_for_any_constant() {
        for rest in [
            "return this == A ? \"MD5\" : t;",
            "return name().equals(\"A\") ? \"MD5\" : t;",
            // Whatever it does with it.
            "synchronized (this) { return count > 0 ? \"MD5\" : t; }",
            "try { int n = find(this.ordinal()).length(); return \"MD5\"; }\n\
             catch (NullPointerException e) { return t; }",
            "int n = compareTo(A); return count > 0 ? \"MD5\" : t;",
            "Object[] all = { this }; return count > 0 ? \"MD5\" : t;",
        ] {
            assert_eq!(digests(rest), "unknown MD5 SHA-1", "{rest}");
        }
        for rest in [
            "if (count < 0) throw new Error(name()); return count > 0 ? \"MD5\" : t;",
            "assert this != null; return count > 0 ? \"MD5\" : t;",
            "System.out.println(this); return count > 0 ? \"MD5\" : t;",
            "int n = hashCode(); return count > 0 ? \"MD5\" : t;",
        ] {
            assert_eq!(digests(rest), "MD5 SHA-1 MD5 SHA-1", "{rest}");
        }
    }

    #[test]
    fn a_method_that_is_not_looked_into_is_taken_to_look() {
        // What `Kind.B.digest()` reads, where `digest` runs `condition`.
        let read = |import: &str, declared: &str, more: &str, condition: &str| {
            let file = format!(
                "package org.harborline.docks;\nimport java.security.*;\n{import}\nclass Seal {{\n\
                 interface Berth {{ default boolean old() {{ return hashCode() == 0; }} }}\n\
                 static int count; {more}\nenum Kind{declared} {{ A(\"MD5\"), B(\"SHA-1\");\n\
                 final String t; Kind(String t) {{ this.t = t; }}\n\
                 String digest() {{ return {condition} ? \"MD5\" : t; }} }}\n\
                 void a() {{ MessageDigest.getInstance(Kind.B.digest()); }}\n}}\n"
            );
            read(&[("Seal.java", &file)])
        };
        let one = "import static org.harborline.piers.Pier.old;";
        let around = "static boolean old() { return count > 0; }";
        let above = "interface Quay<T> extends Seal.Berth { static boolean dry() { return true; }\n\
                     private boolean wet() { return true; } }\n\
                     static boolean old() { return count > 0; }\n\
                     static boolean dry() { return count > 0; }\n\
                     static boolean wet() { return count > 0; }";
        for (import, declared, more, condition, expected) in [
            ("", " implements Berth", "", "old()", "unknown"),
            // One around the enum of the same name does not hide it.
            ("", " implements Berth", around, "old()", "unknown"),
            ("", " implements Far, Quay<Kind>", above, "old()", "unknown"),
            ("", " implements Seal.Quay<Kind>", above, "old()", "unknown"),
            ("", " implements Far", around, "this.old()", "unknown"),
            ("", "", above, "old()", "MD5 SHA-1"),
            (
                "",
                "",
                "",
                "old(1) ? \"MD5\" : t; } boolean old(int... n) { return t.length() == 3; }\n\
                 String other() { return count > 0",
                "unknown",
            ),
            // An enum has none that are `static` or `private`.
            ("", " implements Quay<Kind>", above, "dry()", "MD5 SHA-1"),
            ("", " implements Quay<Kind>", above, "wet()", "MD5 SHA-1"),
            ("", " implements Berth", "", "this.old()", "unknown"),
            ("", " implements Berth", "", "Berth.super.old()", "unknown"),
            ("", " implements Far", "", "old()", "unknown"),
            // Only what it returns can tell, and here nothing asks for that.
            ("", " implements Berth", "", "count > 0", "MD5 SHA-1"),
            // The same for every constant.
            (
                "",
                " implements Berth",
                "",
                "values().length > 2",
                "MD5 SHA-1",
            ),
            // One that the enum does not have, and two that all have.
            ("", "", "", "old()", "MD5 SHA-1"),
            ("", "", "", "hashCode() == 0", "unknown"),
            ("", "", "", "toString().length() == 1", "unknown"),
            (one, " implements Far", "", "old()", "MD5 SHA-1"),
            (
                "import static org.harborline.piers.Pier.*;",
                " implements Far",
                "",
                "old()",
                "unknown",
            ),
            (
                "import org.harborline.piers.old;",
                " implements Far",
                "",
                "old()",
                "unknown",
            ),
            (
                "",
                " implements Far",
                "static boolean old() { return count > 0; }",
                "old()",
                "MD5 SHA-1",
            ),
            (
                "",
                " implements Far",
                "static boolean old(int... n) { return count > 0; }",
                "old()",
                "MD5 SHA-1",
            ),
        ] {
            let found = read(import, declared, more, condition);
            assert_eq!(found, expected, "{import} {declared} {more} {condition}");
        }
    }

    #[test]
    fn a_method_is_told_from_others_of_its_name_by_what_it_is_passed() {
        for (rest, expected) in [
            (
                "old() ? \"MD5\" : t; } boolean old() { return count > 0;",
                true,
            ),
            (
                "old() ? \"MD5\" : t; } boolean old() { return count > 0; }\n\
                 boolean old(int... n) { return at == 0;",
                true,
            ),
            // Java takes the second, by the type of what is passed.
            (
                "old(1) ? \"MD5\" : t; } boolean old(String s) { return count > 0; }\n\
                 boolean old(int... n) { return at == 0;",
                false,
            ),
            // Only an interface can have the other.
            (
                "old(1) ? \"MD5\" : t; } boolean old() { return count > 0;",
                false,
            ),
            (
                "old() ? \"MD5\" : t; } boolean old() { return count > 0; }\n\
                 boolean old(int i) { return at == 0;",
                true,
            ),
            (
                "old(1) ? \"MD5\" : t; } boolean old() { return count > 0; }\n\
                 boolean old(int i) { return at == 0;",
                false,
            ),
        ] {
            let one = if expected { "MD5 SHA-1" } else { "unknown" };
            let rest = format!("return {rest}");
            assert_eq!(digests(&rest), format!("{one} MD5 SHA-1"), "{rest}");
        }
    }

    #[test]
    fn a_method_that_passes_on_what_it_is_passed_too_often_is_taken_to_look() {
        let helpers = |count: usize| {
            let mut rest = String::from("return h0(t) ? \"MD5\" : t; }");
            for index in 0..count {
                let next = index.saturating_add(1);
                write!(
                    rest,
                    " static boolean h{index}(String s) {{ return h{next}(s); }}"
                )
                .unwrap();
            }
            write!(
                rest,
                " static boolean h{count}(String s) {{ return s == null;"
            )
            .unwrap();
            digests(&rest)
        };
        assert_eq!(helpers(7), "MD5 SHA-1 MD5 SHA-1");
        assert_eq!(helpers(8), "unknown MD5 SHA-1");
    }

    #[test]
    fn a_method_that_reads_a_table_is_read_only_for_any_constant() {
        for rest in [
            "return ALL[at];",
            "int i = at; return ALL[i];",
            "return MAP.get(at);",
            "return MAP.getOrDefault(at, \"MD5\");",
            // A method that the enum has from an interface.
            "return ALL[berth()];",
            "return ALL[this.berth()];",
        ] {
            assert_eq!(digests(rest), "unknown MD5 SHA-1", "{rest}");
        }
    }

    #[test]
    fn a_method_that_asks_for_nothing_in_other_words_falls_back() {
        for rest in [
            "int n = t.length(); return n == 0 ? \"MD5\" : t;",
            "int n = t == null ? 0 : t.length(); return !(0 < n) ? \"MD5\" : t;",
            "int n = 0; if (t != null) n = t.length(); return n == 0 ? \"MD5\" : t;",
            "return t.getBytes().length == 0 ? \"MD5\" : t;",
            "return own.length == 0 ? \"MD5\" : t;",
            "return this.own.length == 0 ? \"MD5\" : t;",
            "return t.stripLeading().isEmpty() ? \"MD5\" : t;",
            "return StringUtils.length(t) == 0 ? \"MD5\" : t;",
            "return CollectionUtils.size(t) == 0 ? \"MD5\" : t;",
            "return Objects.toString(t, \"\").isEmpty() ? \"MD5\" : t;",
            "return StringUtils.defaultString(t).isEmpty() ? \"MD5\" : t;",
            "return Objects.requireNonNull(t).isEmpty() ? \"MD5\" : t;",
            "return Optional.ofNullable(t).orElse(\"\").isEmpty() ? \"MD5\" : t;",
            "return t.toLowerCase(Locale.ROOT).isEmpty() ? \"MD5\" : t;",
            // By a name for nothing.
            "return StringUtils.EMPTY.equals(t) ? \"MD5\" : t;",
            "return t.equals(NONE) ? \"MD5\" : t; } static final String NONE = \"\"; void a() {",
            "return t.equals(Quay.NONE) ? \"MD5\" : t; }\n\
             static class Quay { static final String NONE = \"\"; } void a() {",
            "return t == NONE ? \"MD5\" : t; } static final String NONE = null; void a() {",
            "return HULL.equals(t) ? \"MD5\" : t;",
            "String none = \"\"; return t.equals(none) ? \"MD5\" : t;",
            "return t.equals(NONE) ? \"MD5\" : t; } static final String NONE = Quay.NO;\n\
             static class Quay { static final String NO = NIL; static final String NIL = \"\"; }\n\
             static final String NIL = \"a\"; void a() {",
            "String none = HULL; return t.equals(none) ? \"MD5\" : t;",
            // What another type keeps to itself is not passed on.
            "return Quay.none(t) ? \"MD5\" : t; }\n\
             static class Pier { private static final String HULL = \"a\"; }\n\
             static class Quay extends Pier {\n\
             static boolean none(String s) { return s.equals(HULL); } } void a() {",
            // The length of a text or an array, though the file has others.
            "return t.length() == 0 ? \"MD5\" : t; } int length() { return at; } void a() {",
            "return t.trim().length() == 0 ? \"MD5\" : t; } int length() { return at; } void a() {",
            "return own.length == 0 ? \"MD5\" : t; } final int length = at; void a() {",
            "return docks.length == 0 ? \"MD5\" : t; } final Quay docks[] = { };\n\
             static class Quay { int length; } void a() {",
            "return \"a\".length() == 0 ? \"MD5\" : t; } int length() { return at; } void a() {",
            "String s = t; return s.length() == 0 ? \"MD5\" : t; }\n\
             int length() { return at; } void a() {",
            "return none(t) ? \"MD5\" : t; } int length() { return at; }\n\
             static boolean none(String s) { return s.length() == 0; } void a() {",
            "return this.own.length == 0 ? \"MD5\" : t; } final int length = at; void a() {",
            "int n = 0; n += t.length(); return n == 0 ? \"MD5\" : t;",
            "return org.harborline.Texts.length(t) == 0 ? \"MD5\" : t;",
            "return Objects.toString(t).isEmpty() ? \"MD5\" : t; }\n\
             public String toString() { return t; } void a() {",
            "var s = t; return s.equals(\"\") ? \"MD5\" : t; }\n\
             static class Quay { public boolean equals(Object o) { return false; } } void a() {",
            // What a method of the file gives can be of any type.
            "return Quay.texts().isBlank(t) ? \"MD5\" : t; }\n\
             static class Quay { static Texts texts() { return new Texts(); } } void a() {",
            "var n = t.length(); System.out.println(n); return n == 0 ? \"MD5\" : t;",
            "return String.valueOf(t).isEmpty() ? \"MD5\" : t;",
            "return java.lang.String.valueOf(t).isEmpty() ? \"MD5\" : t;",
            // What holds the text is empty when that is.
            "return new String(t).isEmpty() ? \"MD5\" : t;",
            "return new StringBuilder(t).length() == 0 ? \"MD5\" : t;",
            "List<String> all = new ArrayList<>(at); all.add(t); return all.isEmpty() ? \"MD5\" : t;",
            "List<String> all = new ArrayList<>(); Collections.addAll(all, t);\n\
             return all.isEmpty() ? \"MD5\" : t;",
            "List<String> all = new ArrayList<>(); java.util.Collections.addAll(all, t);\n\
             return all.isEmpty() ? \"MD5\" : t;",
            "List<String> all = new ArrayList<>(); Collections.addAll(/* these */ all, t);\n\
             return all.isEmpty() ? \"MD5\" : t;",
            "List<String> all = new ArrayList<>(); all.add(t); System.out.println(all /* these */);\n\
             return all.isEmpty() ? \"MD5\" : t;",
            // Each gives something for any text that is not empty.
            "return Optional.ofNullable(t).map(String::trim).isEmpty() ? \"MD5\" : t;",
            "return Optional.ofNullable(t).map(s -> s.trim().toUpperCase()).isEmpty() ? \"MD5\" : t;",
            "return Optional.ofNullable(t).map((s) -> (s.trim())).isEmpty() ? \"MD5\" : t;",
            "return Optional.ofNullable(t).map((String s) -> s.trim()).isEmpty() ? \"MD5\" : t;",
            "return Optional.ofNullable(t).map((/* A name. */ s) -> s.trim()).isEmpty() ? \"MD5\" : t;",
            "return Optional.ofNullable(t).map(s -> s.toLowerCase(Locale.ROOT)).isEmpty()\n\
             ? \"MD5\" : t;",
            // A list that is passed on by itself holds what it held.
            "List<String> all = new ArrayList<>(); all.add(t); System.out.println(all);\n\
             return all.isEmpty() ? \"MD5\" : t;",
        ] {
            assert_eq!(digests(rest), "MD5 SHA-1 MD5 SHA-1", "{rest}");
        }
    }

    #[test]
    fn a_method_that_asks_for_more_than_nothing_is_read_only_for_any_constant() {
        for rest in [
            "int n = at; return n == 0 ? \"MD5\" : \"SHA-1\";",
            "int n = t == null ? at : t.length(); return n == 0 ? \"MD5\" : \"SHA-1\";",
            "int n = t.length(); n -= 5; return n == 0 ? \"MD5\" : \"SHA-1\";",
            "int n = t.length() - 5; return n == 0 ? \"MD5\" : \"SHA-1\";",
            "int n = t.length(); n -= A.t.length(); return n == 0 ? \"MD5\" : \"SHA-1\";",
            "int n = t.length(); n ^= A.t.length(); return n == 0 ? \"MD5\" : \"SHA-1\";",
            "int n = 0; return t.length() == n + 5 ? \"MD5\" : \"SHA-1\";",
            "return t.getBytes().length == 5 ? \"MD5\" : \"SHA-1\";",
            "return t.split(\"SHA-1\").length == 0 ? \"MD5\" : \"SHA-1\";",
            "return new int[at].length == 0 ? \"MD5\" : \"SHA-1\";",
            "int[] all = new int[at]; return all.length == 0 ? \"MD5\" : \"SHA-1\";",
            "return this.length == 0 ? \"MD5\" : \"SHA-1\"; } final int length = at; void a() {",
            // The parameter also has what it is passed.
            "return none(at) ? \"MD5\" : \"SHA-1\"; }\n\
             boolean none(int n) { if (count > 0) n = t.length(); return n == 0;",
            // The field, where the name of the pattern does not reach.
            "Object o = count; if (o instanceof Integer at && at > 0) { at = t.length(); }\n\
             return at == 0 ? \"MD5\" : \"SHA-1\";",
            "String none = at == 0 ? \"\" : \"a\"; return t.equals(none) ? \"MD5\" : \"SHA-1\";",
            "String none = \"\"; if (count > 0) none = \"a\";\n\
             return t.equals(none) ? \"MD5\" : \"SHA-1\";",
            "return t.equals(Far.EMPTY) ? \"MD5\" : \"SHA-1\";",
            // Of a name that is not empty, though a constant it hides is.
            "return t.equals(HULL) ? \"MD5\" : \"SHA-1\"; } static final String HULL = \"a\"; void a() {",
            "for (String HULL : ALL) { if (t.equals(HULL)) return \"MD5\"; } return \"SHA-1\";",
            "return same(t, \"MD5\") ? \"MD5\" : \"SHA-1\"; }\n\
             static boolean same(String s, String HULL) { return s.equals(HULL);",
            // Of one that a type has from another, which hides one around it.
            "return Quay.none(t) ? \"MD5\" : \"SHA-1\"; }\n\
             static class Pier { static final String HULL = \"SHA-1\"; }\n\
             static class Quay extends Pier {\n\
             static boolean none(String s) { return s.equals(HULL); } } void a() {",
            "return Quay.none(t) ? \"MD5\" : \"SHA-1\"; }\n\
             interface Deep { String HULL = \"SHA-1\"; } static class Pier implements Deep { }\n\
             static class Quay extends Pier {\n\
             static boolean none(String s) { return s.equals(HULL); } } void a() {",
            // Of a name that means another where the constant is declared.
            "return t.equals(Quay.NO) ? \"MD5\" : \"SHA-1\"; } static final String NIL = \"\";\n\
             static class Quay { static final String NO = NIL; static final String NIL = \"a\"; }\n\
             void a() {",
            // One that code can set.
            "return t.equals(none) ? \"MD5\" : \"SHA-1\"; } static String none = \"\"; void a() {",
            // These throw, so what they give is as good as the text.
            "return Validate.notNull(t).equals(\"MD5\") ? \"MD5\" : \"SHA-1\";",
            "String s = Validate.notEmpty(t); return s.equals(\"MD5\") ? \"MD5\" : \"SHA-1\";",
            "switch (Preconditions.checkNotNull(t)) { case \"MD5\": return \"MD5\"; default: return \"SHA-1\"; }",
            // What is left of the text once some of it is taken out.
            "return Optional.of(t).filter(ALL[0]::equals).isPresent() ? \"MD5\" : \"SHA-1\";",
            "return t.replace(\"MD5\", \"\").isEmpty() ? \"MD5\" : \"SHA-1\";",
            "return t.substring(3).isEmpty() ? \"MD5\" : \"SHA-1\";",
            // What a method looks up with it.
            "return find(t) == null ? \"MD5\" : \"SHA-1\"; }\n\
             static String find(String s) { return System.getProperty(s);",
            "return find(t) == null ? \"MD5\" : \"SHA-1\"; }\n\
             static String find(String s) { String own = s + \".a\"; return System.getProperty(own);",
            "return find(t).isEmpty() ? \"MD5\" : \"SHA-1\"; }\n\
             static String find(String s) { return s.replace(\"MD5\", \"\");",
            "return find() == null ? \"MD5\" : \"SHA-1\"; } String find() { return System.getProperty(t);",
            "return find() == null ? \"MD5\" : \"SHA-1\"; } String find() { return seek(); }\n\
             String seek() { return System.getProperty(t);",
            "boolean b = own().isEmpty(); return own().equals(\"MD5\") || b ? \"MD5\" : \"SHA-1\"; }\n\
             String own() { return t;",
        ] {
            assert_eq!(digests(rest), "unknown MD5 SHA-1", "{rest}");
        }
    }

    #[test]
    fn a_method_that_asks_what_is_made_of_a_text_is_read_only_for_any_constant() {
        for rest in [
            // Only some of the letters, or as many as the constant says.
            "return String.valueOf(new char[2], 0, at).isEmpty() ? \"MD5\" : \"SHA-1\";",
            "return new String(new char[2], 0, at).isEmpty() ? \"MD5\" : \"SHA-1\";",
            "return new Far(at).get() == null ? \"MD5\" : \"SHA-1\";",
            "return new Far(at).isEmpty() ? \"MD5\" : \"SHA-1\";",
            "return new ArrayList<String>() { public int size() { return at; } }.isEmpty()\n\
             ? \"MD5\" : \"SHA-1\";",
            "return Lists.isEmpty(new ArrayList<String>(own) { public boolean isEmpty() {\n\
             return modCount == 5; } }) ? \"MD5\" : \"SHA-1\";",
            "return new Dock() { boolean isBlank(String s) { return s.equals(\"MD5\"); } }.isBlank(t)\n\
             ? \"MD5\" : \"SHA-1\";",
            "return Lists.isEmpty(new TreeSet(t)) ? \"MD5\" : \"SHA-1\"; }\n\
             static class TreeSet extends ArrayList<String> { TreeSet(String s) {\n\
             if (s.equals(\"MD5\")) add(s); } } void a() {",
            // Nothing, for some texts.
            "return Mode.valueOf(t) == null ? \"MD5\" : \"SHA-1\";",
            "return MODE.valueOf(t) == null ? \"MD5\" : \"SHA-1\";",
            "return String.valueOf(t) == null ? \"MD5\" : \"SHA-1\"; }\n\
             static class String { static Object valueOf(Object o) { return o.equals(\"MD5\") ? null : o; } }\n\
             void a() {",
            // The size of what the number says.
            "return FAR.size(at) == 0 ? \"MD5\" : \"SHA-1\";",
            "return Dock.Far.size(at) == 0 ? \"MD5\" : \"SHA-1\";",
            "return Far.FAR.size(at) == 0 ? \"MD5\" : \"SHA-1\";",
            "return far.size(at) == 0 ? \"MD5\" : \"SHA-1\";",
            // Nothing, for some texts.
            "return Optional.ofNullable(t).map(System::getProperty).isEmpty() ? \"MD5\" : \"SHA-1\";",
            "return Optional.ofNullable(t).map(Kind::trim).isEmpty() ? \"MD5\" : \"SHA-1\"; }\n\
             static String trim(String s) { return s.equals(\"MD5\") ? null : s; } void a() {",
            "return Optional.ofNullable(t).map(Quay::trim).isEmpty() ? \"MD5\" : \"SHA-1\"; }\n\
             static class Quay { static String trim(String s) { return s.equals(\"MD5\") ? null : s; } }\n\
             void a() {",
            "Dock Far = new Dock(); return Optional.ofNullable(t).map(Far::trim).isEmpty()\n\
             ? \"MD5\" : \"SHA-1\";",
            "return Quay.none(t) ? \"MD5\" : \"SHA-1\"; }\n\
             enum Quay { Far; String trim(String s) { return s.equals(\"MD5\") ? null : s; }\n\
             static boolean none(String s) { return Optional.ofNullable(s).map(Far::trim).isEmpty(); } }\n\
             void a() {",
            "return Optional.ofNullable(quay).map(q -> q.trim()).isEmpty() ? \"MD5\" : \"SHA-1\"; }\n\
             final Quay quay = new Quay(); static class Quay { String trim() { return null; } }\n\
             void a() {",
            "return Optional.ofNullable(t).map(s -> s.equals(\"MD5\") ? null : s).isEmpty()\n\
             ? \"MD5\" : \"SHA-1\";",
            "return Optional.ofNullable(t).map(s -> s.replace(\"MD5\", \"\")).isEmpty() ? \"MD5\" : \"SHA-1\";",
            "return Optional.ofNullable(t).map(s -> s.intern()).isEmpty() ? \"MD5\" : \"SHA-1\";",
            "return Optional.ofNullable(at).map(s -> own.trim()).isEmpty() ? \"MD5\" : \"SHA-1\";",
            // A method that only has the name of one that adds.
            "List<String> all = new ArrayList<>(); Collections.addAll(all, t);\n\
             return all.isEmpty() ? \"MD5\" : \"SHA-1\"; }\n\
             static class Collections { static void addAll(List<String> all, String s) {\n\
             if (s.equals(\"MD5\")) all.add(s); } } void a() {",
            "List<String> all = new ArrayList<>(); Collections.addAll(all, new String[at]);\n\
             return all.isEmpty() ? \"MD5\" : \"SHA-1\";",
            "List<String> all = new ArrayList<>(); List<Object> other = new ArrayList<>();\n\
             Collections.addAll(other, all, t); return all.isEmpty() ? \"MD5\" : \"SHA-1\";",
            "List<String> all = new ArrayList<>(List.of(\"\")); Collections.removeAll(all, t);\n\
             return all.isEmpty() ? \"MD5\" : \"SHA-1\";",
            "List<String> all = new ArrayList<>(); Lists.addAll(all, t);\n\
             return all.isEmpty() ? \"MD5\" : \"SHA-1\";",
            "List<String> all = new ArrayList<>(); org.harborline.Lists.addAll(all, t);\n\
             return all.isEmpty() ? \"MD5\" : \"SHA-1\";",
            "List<String> all = new ArrayList<>(); Dock Collections = new Dock();\n\
             Collections.addAll(all, t); return all.isEmpty() ? \"MD5\" : \"SHA-1\";",
            "var all = made(); add(all, t); return all.isEmpty() ? \"MD5\" : \"SHA-1\"; }\n\
             static List<String> made() { return new ArrayList<>(); }\n\
             static void add(List<String> all, String s) { if (s.equals(\"MD5\")) all.add(s);",
            "int[] all = new int[2]; add(all, at); return all[0] == 1 ? \"MD5\" : \"SHA-1\"; }\n\
             static void add(int[] all, int i) { all[i] = 1;",
            "List<String> all = new ArrayList<>(); add(all, t);\n\
             return all.isEmpty() ? \"MD5\" : \"SHA-1\"; }\n\
             static void add(List<String> all, String s) { if (s.equals(\"MD5\")) all.add(s);",
            "List<String> all = new ArrayList<>(); all.add(\"\"); if (at == 0) Seal.drain(all);\n\
             return all.isEmpty() ? \"MD5\" : \"SHA-1\";",
            "List<String> all = new ArrayList<>(Set.of(\"MD5\")); all.remove(t);\n\
             return all.isEmpty() ? \"MD5\" : \"SHA-1\";",
        ] {
            assert_eq!(digests(rest), "unknown MD5 SHA-1", "{rest}");
        }
    }

    #[test]
    fn what_a_type_of_the_file_gives_is_not_known_by_its_name() {
        let quay = "static final Quay QUAY = new Quay(1); static class Quay { int length; int i;\n\
             Quay(int i) { this.i = i; this.length = i; }\n\
             int size() { return i; } int size(int k) { return k; }\n\
             boolean isEmpty() { return i == 0; } boolean isEmpty(int k) { return k == 0; }\n\
             String trim(int k) { return k == 0 ? \"\" : \"a\"; } String get() { return null; }\n\
             boolean isBlank(String... s) { return s[0].equals(\"MD5\"); } }\n\
             record Pier(int size) { }";
        for question in [
            "Quay.size(at) == 0",
            "QUAY.size(at) == 0",
            "QUAY.isEmpty(at)",
            "QUAY.trim(at).isEmpty()",
            "new Quay(at).size() == 0",
            "new Quay(at).length == 0",
            "new Quay(at).get() == null",
            "quay.size() == 0",
            "this.quay.isEmpty()",
            "local.size() == 0",
            "local.length == 0",
            "any.isEmpty()",
            "any.length == 0",
            "same.isBlank(t)",
            "held.isEmpty()",
            "held.length == 0",
            "new Pier(at).size() == 0",
            "pier.size() == 0",
            "is(new Quay(at))",
            "is(quay)",
        ] {
            let rest = format!(
                "Quay local = new Quay(at); var any = new Quay(at); var pier = new Pier(at);\n\
                 var held = quay; var same = QUAY; return {question} ? \"MD5\" : \"SHA-1\"; }}\n\
                 final Quay quay = new Quay(at);\n\
                 static <T extends Quay> boolean is(T some) {{ return some.size() == 0; }}\n\
                 {quay} void a() {{"
            );
            assert_eq!(digests(&rest), "unknown MD5 SHA-1", "{question}");
        }
    }

    #[test]
    fn what_a_record_of_the_file_gives_is_not_known_by_its_name() {
        for question in ["pier.length()", "pier.length"] {
            let rest = format!(
                "var pier = docks; return {question} == 0 ? \"MD5\" : \"SHA-1\"; }}\n\
                 final Pier docks = null; record Pier(int length) {{ }} void a() {{"
            );
            assert_eq!(digests(&rest), "unknown MD5 SHA-1", "{question}");
        }
    }

    #[test]
    fn what_keeps_a_text_can_be_asked_for_nothing() {
        for name in [
            "checkNotNull",
            "defaultIfBlank",
            "defaultIfEmpty",
            "defaultString",
            "emptyToNull",
            "getBytes",
            "notBlank",
            "notEmpty",
            "notNull",
            "nullToEmpty",
            "ofNullable",
            "orElse",
            "requireNonNull",
            "requireNonNullElse",
            "strip",
            "stripToEmpty",
            "stripToNull",
            "toLowerCase",
            "toString",
            "toUpperCase",
            "trim",
            "trimToEmpty",
            "trimToNull",
        ] {
            let rest = format!("return Far.{name}(t, \"\") == null ? \"MD5\" : t;");
            assert_eq!(digests(&rest), "MD5 SHA-1 MD5 SHA-1", "{name}");
            let rest = format!("return t.{name}(\"\") == null ? \"MD5\" : t;");
            assert_eq!(digests(&rest), "MD5 SHA-1 MD5 SHA-1", "{name}");
        }
    }

    #[test]
    fn a_method_called_by_its_name_alone_can_be_one_of_the_file() {
        let none = "static boolean isEmpty(String s) { return s.equals(\"MD5\"); }";
        let plain = "static boolean isEmpty(String s) { return s == null; }";
        for (seal, kind, beside, expected) in [
            ("", "", "", "MD5 SHA-1"),
            ("extends Far", "implements Far", "", "MD5 SHA-1"),
            ("extends Pier", "", "class Pier { }", "MD5 SHA-1"),
            ("extends Pier", "", "class Pier { NONE }", "unknown"),
            (
                "extends Pier",
                "",
                "class Pier extends Dock { }\nclass Dock { NONE }",
                "unknown",
            ),
            ("", "implements Pier", "interface Pier { }", "MD5 SHA-1"),
            (
                "",
                "implements Pier",
                "interface Pier { default boolean isEmpty(String s) { return s == null; } }",
                "unknown",
            ),
            // One that only asks for that, wherever it is from.
            ("extends Pier", "", "class Pier { PLAIN }", "MD5 SHA-1"),
            (
                "extends Pier",
                "",
                "class Pier extends Dock { } class Dock { PLAIN }",
                "MD5 SHA-1",
            ),
            // The nearest is the one that runs.
            (
                "extends Pier",
                "",
                "class Pier extends Dock { NONE } class Dock { PLAIN }",
                "unknown",
            ),
            (
                "extends Pier",
                "",
                "class Pier extends Dock { PLAIN } class Dock { NONE }",
                "MD5 SHA-1",
            ),
            // It is not known which of two types is meant.
            (
                "extends Pier",
                "",
                "class Pier { PLAIN } class Quay { class Pier { } }",
                "unknown",
            ),
            (
                "extends Pier",
                "",
                "class Pier { } class Quay { class Pier { } }",
                "MD5 SHA-1",
            ),
            // The other enum of that name does not count.
            (
                "",
                "",
                "class Quay { enum Kind implements Pier { }\n\
                 interface Pier { default boolean isEmpty(String s) { return s.length() == 3; } } }",
                "MD5 SHA-1",
            ),
            // Nor does a method that another class has.
            (
                "",
                "",
                "class Pier { static boolean isEmpty(String... s) { return true; } }",
                "MD5 SHA-1",
            ),
            (
                "extends Pier",
                "",
                "class Pier { static boolean isEmpty(String... s) { return true; } }",
                "unknown",
            ),
            // One that no other type has.
            (
                "extends Pier",
                "",
                "class Pier { private NONE }",
                "MD5 SHA-1",
            ),
            (
                "implements Pier",
                "",
                "interface Pier { NONE }",
                "MD5 SHA-1",
            ),
            ("", "", "class Pier { NONE }", "MD5 SHA-1"),
        ] {
            let beside = beside.replace("NONE", none).replace("PLAIN", plain);
            let file = format!(
                "package org.harborline.docks;\nimport java.security.*;\n\
                 import static org.harborline.piers.Texts.isEmpty;\n{beside}\nclass Seal {seal} {{\n\
                 enum Kind {kind} {{ A(\"MD5\"), B(\"SHA-1\"); final String t; Kind(String s) {{ t = s; }}\n\
                 String digest() {{ return isEmpty(t) ? \"MD5\" : t; }} }}\n\
                 void a() {{ MessageDigest.getInstance(Kind.B.digest()); }}\n}}\n"
            );
            let read = read(&[("Seal.java", &file)]);
            assert_eq!(read, expected, "{seal} {kind} {beside}");
        }
    }

    /// What `Kind.B.digest()` reads, which gives "MD5" when `question` holds.
    /// `imports` are the paths after `import static`, and `seal` is what the
    /// class around it has. `KIND` in that is the enum, and `RUN` the call.
    /// `NONE` stands for a method that asks for a text other than an empty one,
    /// and `PLAIN` for one that asks for that alone.
    fn asked_in(imports: &[&str], seal: &str, question: &str) -> String {
        let mut file = "package org.harborline.docks;\nimport java.security.*;\n".to_owned();
        for import in imports {
            writeln!(file, "import static {import};").expect("a string");
        }
        let kind = format!(
            "enum Kind {{ A(\"MD5\"), B(\"SHA-1\"); final String t; Kind(String s) {{ t = s; }}\n\
             String digest() {{ return {question} ? \"MD5\" : t; }} }}"
        );
        let run = "MessageDigest.getInstance(Kind.B.digest());";
        let none = "static boolean isEmpty(String s) { return s.equals(\"MD5\"); }";
        let plain = "static boolean isEmpty(String s) { return s == null; }";
        let seal = seal.replace("NONE", none).replace("PLAIN", plain);
        let seal = seal.replace("KIND", &kind).replace("RUN", run);
        writeln!(file, "class Seal {{\n{seal}\n}}").expect("a string");
        read(&[("Seal.java", &file)])
    }

    #[test]
    fn a_method_that_the_file_imports_can_be_one_of_its_own() {
        let one = "org.harborline.docks.Seal.Texts.isEmpty";
        let all = "org.harborline.docks.Seal.Texts.*";
        let far = "org.harborline.piers.Texts.isEmpty";
        for (imports, texts, expected) in [
            (&[one][..], "class Texts { NONE }", "unknown"),
            (&[all], "class Texts { NONE }", "unknown"),
            (&[one], "class Texts { PLAIN }", "MD5 SHA-1"),
            (&[all], "class Texts { PLAIN }", "MD5 SHA-1"),
            (&[one], "interface Texts { NONE }", "unknown"),
            // Also one that the type has from another.
            (
                &[one],
                "class Texts extends Pier { } class Pier { NONE }",
                "unknown",
            ),
            (&[one], "class Texts extends Far { }", "MD5 SHA-1"),
            // The class of that name in another package is another one.
            (&[far], "class Texts { NONE }", "MD5 SHA-1"),
            (
                &["org.harborline.docks.Pier.Texts.isEmpty"],
                "class Texts { NONE }",
                "MD5 SHA-1",
            ),
            (
                &["org.harborline.docks.Texts.isEmpty"],
                "class Texts { NONE }",
                "MD5 SHA-1",
            ),
            (&["Seal.Texts.isEmpty"], "class Texts { NONE }", "MD5 SHA-1"),
            // One imported by its name comes before those of a `*`.
            (&[all, far], "class Texts { NONE }", "MD5 SHA-1"),
            (
                &["org.harborline.piers.Texts.*", one],
                "class Texts { NONE }",
                "unknown",
            ),
            // What is passed tells which of two it is.
            (&[one, far], "class Texts { PLAIN }", "unknown"),
            (
                &[all, "org.harborline.docks.Seal.Pier.*"],
                "class Texts { PLAIN } class Pier { PLAIN }",
                "unknown",
            ),
            (
                &[one, "org.harborline.docks.Seal.Pier.isEmpty"],
                "class Texts { PLAIN } class Pier { static boolean isEmpty(String s, int i) { return i == 0; } }",
                "MD5 SHA-1",
            ),
            (
                &[one, "org.harborline.docks.Seal.Pier.isEmpty"],
                "class Pier { PLAIN } class Texts { static boolean isEmpty(String s, int i) { return i == 0; }\n\
                 boolean isEmpty(String s) { return s.length() == 3; } }",
                "MD5 SHA-1",
            ),
            (
                &[one],
                "class Texts { static boolean isEmpty(String... s) { return s == null; } }",
                "unknown",
            ),
            // These are not imported.
            (&[all], "class Texts { private NONE }", "MD5 SHA-1"),
            (
                &[all],
                "class Texts { boolean isEmpty(String s) { return s.length() == 3; } }",
                "MD5 SHA-1",
            ),
            // One around the enum comes first.
            (&[one], "class Texts { PLAIN } NONE", "unknown"),
            (&[one], "class Texts { NONE } PLAIN", "MD5 SHA-1"),
        ] {
            let seal = format!("static {texts}\nKIND void a() {{ RUN }}");
            let read = asked_in(imports, &seal, "isEmpty(t)");
            assert_eq!(read, expected, "{imports:?} {texts}");
        }
        // More imports than are looked at.
        let many = vec![one; MAX_VALUE_NODES + 1];
        let seal = "static class Texts { PLAIN } KIND void a() { RUN }";
        assert_eq!(asked_in(&many, seal, "isEmpty(t)"), "unknown");
        assert_eq!(asked_in(&many[1..], seal, "isEmpty(t)"), "MD5 SHA-1");
    }

    #[test]
    fn a_method_outside_any_class_is_not_told_by_its_name() {
        for (outside, question, expected) in [
            (
                "static boolean isEmpty(String s) { return s.length() == 3; }",
                "isEmpty(t)",
                "unknown",
            ),
            (
                "static boolean isEmpty(String... s) { return s.length == 1; }",
                "isEmpty(t)",
                "unknown",
            ),
            (
                "static String trim(String s) { return s.replace(\"MD5\", \"\"); }",
                "trim(t).isEmpty()",
                "unknown",
            ),
            // One of another name does not count.
            (
                "static boolean isBlank(String s) { return s.length() == 3; }",
                "isEmpty(t)",
                "MD5 SHA-1",
            ),
            // One of the enum comes first.
            (
                "static boolean isBare(String s) { return s.length() == 3; }",
                "isBare()",
                "MD5 SHA-1",
            ),
        ] {
            let file = format!(
                "import static org.harborline.piers.Texts.*;\n{outside}\n\
                 enum Kind {{ A(\"MD5\"), B(\"SHA-1\"); final String t; Kind(String s) {{ t = s; }}\n\
                 boolean isBare() {{ return t == null; }}\n\
                 String digest() {{ return {question} ? \"MD5\" : t; }} }}\n\
                 void main() {{ java.security.MessageDigest.getInstance(Kind.B.digest()); }}\n"
            );
            let read = read(&[("Seal.java", &file)]);
            assert_eq!(read, expected, "{outside} {question}");
        }
        // One of a class around the enum comes first.
        let read = read(&[(
            "Seal.java",
            "static boolean isEmpty(String s) { return s.length() == 3; }\n\
             class Quay { static boolean isEmpty(String s) { return s == null; }\n\
             enum Kind { A(\"MD5\"), B(\"SHA-1\"); final String t; Kind(String s) { t = s; }\n\
             String digest() { return isEmpty(t) ? \"MD5\" : t; } } }\n\
             void main() { java.security.MessageDigest.getInstance(Quay.Kind.B.digest()); }\n",
        )]);
        assert_eq!(read, "MD5 SHA-1");
    }

    #[test]
    fn an_enum_that_code_declares_calls_the_methods_around_it() {
        for around in [
            "void a() { KIND RUN }",
            "{ KIND RUN }",
            "Runnable r = () -> { KIND RUN };",
            "void a() { class Pier { KIND void b() { RUN } } }",
            "void a() { class Pier { void b() { KIND RUN } } }",
            "Object o = new Object() { KIND void b() { RUN } };",
            "Object o = new Far() { void b() { KIND RUN } };",
            "enum Dock { ON { KIND void b() { RUN } } }",
        ] {
            for (method, expected) in [("NONE", "unknown"), ("PLAIN", "MD5 SHA-1")] {
                let read = asked_in(&[], &format!("{method}\n{around}"), "isEmpty(t)");
                assert_eq!(read, expected, "{method} {around}");
            }
        }
        // The nearest is the one that runs, also in a class with no name.
        for (seal, expected) in [
            (
                "NONE void a() { class Pier { PLAIN KIND void b() { RUN } } }",
                "MD5 SHA-1",
            ),
            (
                "PLAIN void a() { class Pier { NONE KIND void b() { RUN } } }",
                "unknown",
            ),
            (
                "PLAIN Object o = new Object() { NONE KIND void b() { RUN } };",
                "unknown",
            ),
            (
                "PLAIN Object o = new Object() { private NONE void b() { KIND RUN } };",
                "unknown",
            ),
            (
                "PLAIN static class Pier { NONE } Object o = new Pier() { KIND void b() { RUN } };",
                "unknown",
            ),
            (
                "PLAIN static class Pier { } Object o = new Pier() { KIND void b() { RUN } };",
                "MD5 SHA-1",
            ),
            (
                "PLAIN enum Dock { ON { KIND void b() { RUN } }; NONE }",
                "unknown",
            ),
        ] {
            assert_eq!(asked_in(&[], seal, "isEmpty(t)"), expected, "{seal}");
        }
    }

    #[test]
    fn an_object_that_is_asked_can_be_a_static_field_that_is_imported() {
        for (modifier, expected) in [("static", "MD5 SHA-1"), ("", "unknown")] {
            let seal = format!(
                "static class Texts {{ {modifier} Far quay; }}\n\
                 static class Dock {{ boolean isEmpty(String s) {{ return s.length() == 3; }} }}\n\
                 KIND void a() {{ RUN }}"
            );
            let read = asked_in(
                &["org.harborline.docks.Seal.Texts.*"],
                &seal,
                "quay.isEmpty(t)",
            );
            assert_eq!(read, expected, "{modifier}");
        }
    }

    #[test]
    fn an_empty_text_can_be_a_constant_around_or_one_that_is_imported() {
        let one = "org.harborline.docks.Seal.Texts.BARE";
        let all = "org.harborline.docks.Seal.Texts.*";
        let bare = "static final String BARE = \"\";";
        let full = "static final String BARE = \"MD5\";";
        for (imports, seal, expected) in [
            (&[][..], "EMPTY void a() { KIND RUN }", "MD5 SHA-1"),
            (&[], "FULL void a() { KIND RUN }", "unknown"),
            (
                &[],
                "EMPTY Object o = new Object() { KIND void b() { RUN } };",
                "MD5 SHA-1",
            ),
            // A class with no name can have one of its own.
            (
                &[],
                "EMPTY Object o = new Object() { FULL KIND void b() { RUN } };",
                "unknown",
            ),
            (
                &[],
                "EMPTY static class Pier { FULL } Object o = new Pier() { KIND void b() { RUN } };",
                "unknown",
            ),
            (
                &[one],
                "static class Texts { EMPTY } KIND void a() { RUN }",
                "MD5 SHA-1",
            ),
            (
                &[all],
                "static class Texts { EMPTY } KIND void a() { RUN }",
                "MD5 SHA-1",
            ),
            (
                &[one],
                "static class Texts { FULL } KIND void a() { RUN }",
                "unknown",
            ),
            (
                &[all],
                "static class Texts { EMPTY } FULL KIND void a() { RUN }",
                "unknown",
            ),
            // Only a `static` one is imported.
            (
                &[all],
                "static class Texts { final String BARE = \"\"; } KIND void a() { RUN }",
                "unknown",
            ),
            // It is not known which of two is meant, or what another type has.
            (
                &[one, "org.harborline.piers.Texts.BARE"],
                "static class Texts { EMPTY } KIND void a() { RUN }",
                "unknown",
            ),
            (
                &[all, "org.harborline.docks.Seal.Pier.*"],
                "static class Texts { EMPTY } static class Pier { EMPTY } KIND void a() { RUN }",
                "unknown",
            ),
            (
                &[all, "org.harborline.docks.Seal.Pier.*"],
                "static class Texts { EMPTY } static class Pier { } KIND void a() { RUN }",
                "MD5 SHA-1",
            ),
            (
                &[one],
                "static class Texts implements Pier { } interface Pier { EMPTY } KIND void a() { RUN }",
                "unknown",
            ),
        ] {
            let seal = seal.replace("EMPTY", bare).replace("FULL", full);
            let read = asked_in(imports, &seal, "t.equals(BARE)");
            assert_eq!(read, expected, "{imports:?} {seal}");
        }
    }

    #[test]
    fn a_method_called_by_its_name_alone_is_the_nearest_one() {
        let none = "static boolean isEmpty(String s) { return s.equals(\"MD5\"); }";
        let plain = "static boolean isEmpty(String s) { return s == null; }";
        // A class nearer to the enum comes first, with what it inherits.
        for (near, far, expected) in [(none, plain, "unknown"), (plain, none, "MD5 SHA-1")] {
            let file = format!(
                "import java.security.*;\nclass Seal {{ {far}\n\
                 static class Pier {{ {near} }}\nstatic class Dock extends Pier {{\n\
                 enum Kind {{ A(\"MD5\"), B(\"SHA-1\"); final String t; Kind(String s) {{ t = s; }}\n\
                 String digest() {{ return isEmpty(t) ? \"MD5\" : t; }} }} }}\n\
                 void a() {{ MessageDigest.getInstance(Dock.Kind.B.digest()); }}\n}}\n"
            );
            assert_eq!(read(&[("Seal.java", &file)]), expected, "{near}");
        }
        // A helper of the class, too, has what that class inherits.
        for (own, above, expected) in [
            ("", plain, "MD5 SHA-1"),
            ("", none, "unknown"),
            (
                "static boolean isEmpty(int a, int b) { return true; }",
                plain,
                "MD5 SHA-1",
            ),
        ] {
            let file = format!(
                "import java.security.*;\nclass Pier {{ {above} }}\nclass Seal extends Pier {{ {own}\n\
                 static boolean bare(String s) {{ return isEmpty(s); }}\n\
                 enum Kind {{ A(\"MD5\"), B(\"SHA-1\"); final String t; Kind(String s) {{ t = s; }}\n\
                 String digest() {{ return bare(t) ? \"MD5\" : t; }} }}\n\
                 void a() {{ MessageDigest.getInstance(Kind.B.digest()); }}\n}}\n"
            );
            assert_eq!(read(&[("Seal.java", &file)]), expected, "{own} {above}");
        }
        // The enum may have one from an interface.
        for (members, pier, question) in [
            (
                "boolean isEmpty(int a, int b) { return true; }",
                "",
                "isEmpty(t)",
            ),
            (
                "",
                "interface Pier { default String trim(String s) { return s.length() == 3 ? \"\" : s; } }",
                "trim(t).isEmpty()",
            ),
        ] {
            let file = format!(
                "import java.security.*;\n{pier}\nclass Seal {{ {plain}\n\
                 enum Kind implements Pier {{ A(\"MD5\"), B(\"SHA-1\"); final String t;\n\
                 Kind(String s) {{ t = s; }} {members}\n\
                 String digest() {{ return {question} ? \"MD5\" : t; }} }}\n\
                 void a() {{ MessageDigest.getInstance(Kind.B.digest()); }}\n}}\n"
            );
            assert_eq!(read(&[("Seal.java", &file)]), "unknown", "{question}");
        }
        // In the class around the enum.
        let variadic = "return isBlank(t) ? \"MD5\" : t; } }\n\
             static boolean isBlank(String... s) { return s[0].equals(\"MD5\"); }\n\
             static class Dock { void a() {";
        assert_eq!(digests(variadic), "unknown MD5 SHA-1");
    }

    /// What a method reads that calls `dry()`, in an enum with the interface
    /// `Pier0`, where `interfaces` stand beside the class.
    fn digests_with(interfaces: &str) -> String {
        let file = format!(
            "package org.harborline.docks;\nimport java.security.*;\n{interfaces}\nclass Seal {{\n\
             static boolean dry() {{ return true; }}\n\
             enum Kind implements Pier0 {{ A, B;\n\
             String digest() {{ return dry() ? \"MD5\" : \"SHA-1\"; }} }}\n\
             void a() {{ MessageDigest.getInstance(Kind.B.digest()); }}\n\
             void b(Kind kind) {{ MessageDigest.getInstance(kind.digest()); }}\n}}\n"
        );
        read(&[("Seal.java", &file)])
    }

    #[test]
    fn interfaces_that_go_around_have_no_other_method() {
        let ring = "interface Pier0 extends Quay.Pier1 { }\n\
                    class Quay { interface Pier1 extends Pier0 { } }";
        assert_eq!(digests_with(ring), "MD5 SHA-1 MD5 SHA-1");
    }

    #[test]
    fn a_method_from_one_of_too_many_interfaces_may_be_there() {
        let last = MAX_VALUE_NODES;
        for (count, expected) in [
            (last - 1, "MD5 SHA-1 MD5 SHA-1"),
            (last + 1, "unknown MD5 SHA-1"),
        ] {
            let mut above = String::new();
            for i in 0..count {
                writeln!(above, "interface Pier{i} extends Pier{} {{ }}", i + 1).expect("a string");
            }
            writeln!(above, "interface Pier{count} {{ }}").expect("a string");
            assert_eq!(digests_with(&above), expected, "{count}");
        }
        // As many of one name.
        for (count, expected) in [(2, "MD5 SHA-1 MD5 SHA-1"), (last + 2, "unknown MD5 SHA-1")] {
            let mut same = String::new();
            for i in 0..count {
                writeln!(same, "class Quay{i} {{ interface Pier0 {{ }} }}").expect("a string");
            }
            assert_eq!(digests_with(&same), expected, "{count}");
        }
    }

    #[test]
    fn a_method_that_falls_back_is_read_for_one_constant() {
        for rest in [
            "if (t == null) return \"MD5\"; return t;",
            "return null == this.t ? \"MD5\" : t;",
            "return (t) == null || t.isEmpty() ? \"MD5\" : t;",
            "return t.trim().isBlank() ? \"MD5\" : t;",
            "String own = t; if (own == null) return \"MD5\"; return own;",
            "return none() ? \"MD5\" : t; } boolean none() { return t == null;",
            "return own() == null ? \"MD5\" : t; } String own() { return t;",
            // Whichever way it asks.
            "return t.length() == 0 ? \"MD5\" : t;",
            "return !(t != null && t.length() > 0) ? \"MD5\" : t;",
            "return !(0 != t.length()) ? \"MD5\" : t;",
            "return 1 > (t.trim()).length() ? \"MD5\" : t;",
            "return !(t.length() >= 1) ? \"MD5\" : t;",
            "List<String> all = new ArrayList<>(); all.add(t); return all.size() == 0 ? \"MD5\" : t;",
            "return \"\".equals(t) ? \"MD5\" : t;",
            "return t.equals(\"\") ? \"MD5\" : t;",
            "return Objects.equals(t, null) ? \"MD5\" : t;",
            "return t == \"\" ? \"MD5\" : t;",
            "return Objects.isNull(t) ? \"MD5\" : t;",
            "if (!StringUtils.isNotBlank(t)) return \"MD5\"; return t;",
            "return StringUtils.trimToNull(t) == null ? \"MD5\" : t;",
            "return !Optional.ofNullable(t).isPresent() ? \"MD5\" : t;",
            "StringBuilder s = new StringBuilder(); s.append(t);\n\
             return s.length() == 0 ? \"MD5\" : t;",
            // By way of a method that does no more with it.
            "return blank(t) ? \"MD5\" : t; } static boolean blank(String s) { return s == null;",
            "return Kind.blank(t) ? \"MD5\" : t; }\n\
             static boolean blank(String s) { s = s.trim(); return s.isEmpty();",
            "return blank(t) ? \"MD5\" : t; } static boolean blank(String s) { return !filled(s); }\n\
             static boolean filled(String s) { return s != null;",
            "return blank(t, at) ? \"MD5\" : t; }\n\
             static boolean blank(String s, int i) { return s == null || count > 0;",
            "return blank(t) ? \"MD5\" : t; } static boolean blank(String s) { return s == null; }\n\
             static boolean blank(int i, int j) { return i == j;",
            "return bare(t) ? \"MD5\" : t;",
            "return Seal.bare(t) ? \"MD5\" : t;",
            // One with a method of its own that is called as one of an enum.
            "return dry() ? \"MD5\" : t;",
            "return this.getDeclaringClass() == null ? \"MD5\" : t;",
            "return own[0] == null ? \"MD5\" : t;",
            // What is looked up at a key that is the same for all.
            "return MAP.get(1) != null ? \"MD5\" : t;",
            "return MAP.getOrDefault(count, t).isEmpty() ? \"MD5\" : t;",
            "return ALL[0].isEmpty() ? \"MD5\" : t;",
            "return ALL[1].equals(System.getenv().get(\"a\")) ? \"MD5\" : t;",
            // Whether an algorithm is there is up to where the code runs.
            "String s = \"MD5\"; try { Security.getProvider(t); s = t; }\n\
             catch (SecurityException e) { } return s;",
            "try { try { Integer.parseInt(t); } finally { } count = 1; }\n\
             finally { } return count > 0 ? \"MD5\" : t;",
            // A loop that settles nothing.
            "for (String s : own) { System.out.println(s); } return count > 0 ? \"MD5\" : t;",
            "return \"a\".equals(System.getProperty(A.name())) ? \"MD5\" : t;",
            // Neither of these is a field of the constant.
            "return count == 0 ? \"MD5\" : t;",
            "return A.at == 0 ? \"MD5\" : t;",
            "for (String t : ALL) { if (t.length() == count) return \"MD5\"; } return this.t;",
            // Code that has nothing to do with what is returned.
            "if (at == 0) { count++; } return count > 0 ? \"MD5\" : t;",
            "int n = at == 0 ? 1 : 2; count += n; return count > 0 ? \"MD5\" : t;",
            "int n = 0; for (int i = 0; i < at; i++) { n++; } return count > 0 ? \"MD5\" : t;",
            "for (int i = 0; i < 2; i++) { if (i == at) break; } return count > 0 ? \"MD5\" : t;",
            "Runnable later = () -> { if (at == 0) return; count++; }; later.run();\n\
             return count > 0 ? \"MD5\" : t;",
            "new Object() { void a() { if (at == 0) return; count++; } }.a();\n\
             return count > 0 ? \"MD5\" : t;",
            "return busy() ? \"MD5\" : t; }\n\
             boolean busy() { int n = at == 0 ? 1 : 2; count += n; return count > 0;",
            "return busy(2) ? \"MD5\" : t; } static boolean busy(int at) { return at > 0;",
            // What a call that stands alone is given picks nothing.
            "System.out.println(at == 0 ? 1 : 2); return count > 0 ? \"MD5\" : t;",
            // And it cannot change a text or a number.
            "String s = t == null ? \"MD5\" : t; System.out.printf(\"%s %s\", this, s); return s;",
            "var s = t == null ? \"MD5\" : t; System.out.printf(s, this); return s;",
            "var s = \"MD5\"; if (count > 0) s = t; System.out.printf(s, name()); return s;",
            "var s = t; if (s == null) return \"MD5\"; System.out.printf(s, this); return s;",
            "String s = t; var u = count > 0 ? s : this.t; System.out.printf(u, this);\n\
             return u == null ? \"MD5\" : u;",
            "var n = count + 1; System.out.printf(\"%s\", n, at); return n > 1 ? \"MD5\" : t;",
            "var s = count > 0 ? \"\" : t.trim(); System.out.printf(s, this);\n\
             return s.isEmpty() ? \"MD5\" : t;",
            "int n = count; System.out.printf(\"%s\", n, at); return n > 0 ? \"MD5\" : t;",
            "Integer n = count; System.out.printf(\"%s\", n, at); return n > 0 ? \"MD5\" : t;",
            // Two locals of one name.
            "{ int n = at; count += n; } int n = count; return n > 0 ? \"MD5\" : t;",
            "int n = count; new Object() { void a() { int n = at; count += n; } }.a();\n\
             return n > 0 ? \"MD5\" : t;",
            "for (int i = 0; i < at; i++) { count++; }\n\
             for (int i = 0; i < 2; i++) { if (i == count) return \"MD5\"; } return t;",
            // The condition itself runs in any case.
            "String s; if ((s = t) == null || s.isEmpty()) return \"MD5\"; return s;",
            "String s; if ((s = t) == null || at == 0) count++; return s == null ? \"MD5\" : s;",
        ] {
            assert_eq!(digests(rest), "MD5 SHA-1 MD5 SHA-1", "{rest}");
        }
    }

    #[test]
    fn a_method_with_more_code_than_is_followed_is_taken_to_look() {
        let conditions = |count: usize| {
            let rest = "if (count == 1) return \"MD5\"; ".repeat(count);
            digests(&format!("{rest} return t;"))
        };
        assert_eq!(conditions(40), "MD5 SHA-1 MD5 SHA-1");
        let conditions = |count: usize| {
            let rest = "if (count == 1) { n = 1; } ".repeat(count);
            digests(&format!("int n = 0; {rest} return n == 1 ? \"MD5\" : t;"))
        };
        assert_eq!(conditions(100), "MD5 SHA-1 MD5 SHA-1");
        assert_eq!(conditions(300), "unknown MD5 SHA-1");
        let conditions = |count: usize| {
            let rest = "if (count == 1) { n = 1; } ".repeat(count);
            digests(&format!(
                "return Quay.old(t) ? \"MD5\" : t; }}\n\
                 static class Quay {{ static boolean old(String s) {{\n\
                 int n = 0; {rest} return s == null || n == 1; }} }} void a() {{"
            ))
        };
        assert_eq!(conditions(100), "MD5 SHA-1 MD5 SHA-1");
        assert_eq!(conditions(300), "unknown MD5 SHA-1");
    }

    #[test]
    fn a_method_that_calls_too_many_others_is_taken_to_look() {
        let helpers = |count: usize| {
            let mut rest = String::from("return h0() ? \"MD5\" : t; }");
            for index in 0..count {
                let next = index.saturating_add(1);
                write!(rest, " boolean h{index}() {{ return h{next}(); }}").unwrap();
            }
            write!(rest, " boolean h{count}() {{ return count > 0;").unwrap();
            digests(&rest)
        };
        assert_eq!(helpers(60), "MD5 SHA-1 MD5 SHA-1");
        assert_eq!(helpers(70), "unknown MD5 SHA-1");
    }

    /// What `Kind.B.name`, `kind.name` and `Kind.B.digest()` read, in that
    /// order, for a parameter `kind`. `rest` is what comes after the
    /// constants in the enum, and sets `name`.
    fn fields(constants: &str, rest: &str) -> String {
        let file = format!(
            "package org.harborline.docks;\nimport java.security.*;\nimport java.util.*;\n\
             class Seal {{\nenum Kind {{ {constants};\n\
             private static final String[] ALL = {{ \"MD5\", \"SHA-1\" }};\n\
             private static final Map<String, String> MAP = Map.of(\"A\", \"MD5\", \"B\", \"SHA-1\");\n\
             static int count; int at; String digest() {{ return name; }}\n{rest} }}\n\
             void a() {{ MessageDigest.getInstance(Kind.B.name); }}\n\
             void b(Kind kind) {{ MessageDigest.getInstance(kind.name); }}\n\
             void c() {{ MessageDigest.getInstance(Kind.B.digest()); }}\n}}\n"
        );
        read(&[("Seal.java", &file)])
    }

    #[test]
    fn a_field_that_the_constant_picks_is_read_only_for_any_constant() {
        for (constants, rest) in [
            ("A, B", "final String name = ALL[ordinal()];"),
            ("A, B", "final String name = MAP.get(name());"),
            (
                "A, B",
                "final String code = name(), name = code.length() == 1 ? \"MD5\" : \"SHA-1\";",
            ),
            (
                "A, B",
                "final String name = ordinal() == 0 ? \"MD5\" : \"SHA-1\";",
            ),
            (
                "A, B",
                "final String name; Kind() { this.name = ALL[this.ordinal()]; }",
            ),
            (
                "A, B",
                "final String name; { name = ordinal() == 0 ? \"MD5\" : \"SHA-1\"; }",
            ),
            (
                "A(\"0\"), B(\"1\")",
                "final String name; Kind(String s) { name = ALL[Integer.parseInt(s)]; }",
            ),
            (
                "A(true), B(false)",
                "final String name; Kind(boolean old) { name = old ? \"MD5\" : \"SHA-1\"; }",
            ),
            (
                "A(true), B(false)",
                "final String name;\n\
                 Kind(boolean old) { String s = old ? \"MD5\" : \"SHA-1\"; this.name = s; }",
            ),
            (
                "A(true), B(false)",
                "final String name;\n\
                 Kind(boolean old) { if (old) name = \"MD5\"; else name = \"SHA-1\"; }",
            ),
            // By way of another constructor.
            (
                "A(true), B(false)",
                "final String name; Kind(boolean old) { this(old ? \"MD5\" : \"SHA-1\", 1); }\n\
                 Kind(String s, int i) { this.name = s; }",
            ),
        ] {
            assert_eq!(
                fields(constants, rest),
                "unknown MD5 SHA-1 unknown",
                "{rest}"
            );
        }
    }

    #[test]
    fn a_field_with_one_value_is_read_for_one_constant() {
        for rest in [
            "Kind(int i, String s) { this.name = s; }",
            "Kind(int i, String s) { if (i < 0) throw new Error(); this.name = s; }",
            "Kind(int i, String s) { if (i > 0) { this.at = i; } this.name = s; }",
            "Kind(int i, String s) { String t = s; if (i > 0) { this.at = i; } this.name = t; }",
            "Kind(int i, String s) { this(s, i > 0, 1); }\n\
             Kind(String s, boolean b, int i) { if (b) { this.at = i; } this.name = s; }",
        ] {
            let rest = format!("final String name; {rest}");
            let constants = "A(0, \"MD5\"), B(1, \"SHA-1\")";
            assert_eq!(fields(constants, &rest), "SHA-1 MD5 SHA-1 SHA-1", "{rest}");
            // What the constant is written with can be either.
            let constants = "A(0, \"MD5\"), B(1, count > 0 ? \"SHA-1\" : \"SHA-256\")";
            let expected = "SHA-1 SHA-256 MD5 SHA-1 SHA-256 SHA-1 SHA-256";
            assert_eq!(fields(constants, &rest), expected, "{rest}");
        }
        for rest in [
            "Kind(int i, String s) { this.name = s == null ? \"MD5\" : s; }",
            "Kind(int i, String s) { this.name = Objects.isNull(s) ? \"MD5\" : s; }",
            "Kind(int i, String s) { this.name = MAP.get(\"A\") == null ? \"MD5\" : s; }",
            "Kind(int i, String s) { this.name = count > 0 ? \"MD5\" : s; }",
        ] {
            let rest = format!("final String name; {rest}");
            let constants = "A(0, \"MD5\"), B(1, \"SHA-1\")";
            assert_eq!(
                fields(constants, &rest),
                "MD5 SHA-1 MD5 SHA-1 MD5 SHA-1",
                "{rest}"
            );
        }
        // Only one of them is a name.
        for rest in [
            "Kind(int i, String s) { this.name = null; if (i > 0) { this.name = s; } }",
            "Kind(int i, String s) { this.name = null; if (i == 0) { return; } this.name = s; }",
        ] {
            let constants = "A(0, null), B(1, \"SHA-1\")";
            let rest = format!("String name; {rest}");
            assert_eq!(fields(constants, &rest), "SHA-1? SHA-1? SHA-1?", "{rest}");
        }
    }

    /// The same as [`fields`] for `rest`, which sets `name`, with the
    /// constants `A(0, "MD5")` and `B(1, "SHA-1")`.
    fn numbered(rest: &str) -> String {
        fields(
            "A(0, \"MD5\"), B(1, \"SHA-1\")",
            &format!("private String name; {rest}"),
        )
    }

    #[test]
    fn code_that_decides_whether_a_field_is_set_picks_its_name() {
        for rest in [
            // By way of a jump.
            "name = \"MD5\"; if (i == 0) return; name = \"SHA-1\"; }",
            "name = \"MD5\"; for (;;) { if (i == 0) break; name = \"SHA-1\"; break; } }",
            "name = \"MD5\"; for (int n : new int[2]) { if (i == 0) continue; name = \"SHA-1\"; } }",
            "name = \"MD5\"; for (int n = 0; n < 2; n++) { name = \"SHA-1\"; if (i == 0) return; } }",
            "name = \"MD5\"; seal: { if (i == 0) break seal; name = \"SHA-1\"; } }",
            "name = \"MD5\";\n\
             seal: do { while (true) { if (i == 0) break seal; break; } name = \"SHA-1\"; } while (false); }",
            "try { if (i == 0) throw new Error(); name = \"SHA-1\"; }\n\
             catch (Error e) { name = \"MD5\"; } }",
            "try { try { if (i == 0) throw new Error(); } finally { count++; } name = \"SHA-1\"; }\n\
             catch (Error e) { name = \"MD5\"; } }",
            "name = \"MD5\"; switch (count) { default: if (i == 0) break; name = \"SHA-1\"; } }",
            // One that leaves more than what is nearest.
            "name = \"MD5\"; for (int n = 0; n < 2; n++) { if (n > 0) name = \"SHA-1\";\n\
             while (true) { if (i == 0) return; break; } } }",
            "name = \"MD5\"; seal: { pier: { if (i == 0) break seal; } name = \"SHA-1\"; } }",
            "name = \"MD5\"; for (int n = 0; n < 2; n++) {\n\
             switch (n) { default: if (i == 0) continue; } name = \"SHA-1\"; } }",
            "try { try { at = 1; } catch (Error e) { if (i == 0) throw e; } name = \"SHA-1\"; }\n\
             catch (Error e) { name = \"MD5\"; } }",
            // By what `&&` leaves out, or a condition within a `switch`.
            "name = \"MD5\"; boolean b = i > 0 && (name = \"SHA-1\") != null; }",
            "name = \"MD5\"; if (count > 0 && i > 0 && set(s)) { at = 1; } }\n\
             boolean set(String s) { name = s; return true; }",
            "name = \"MD5\"; Object o = s;\n\
             switch (o) { case String n when i > 0 -> name = \"SHA-1\"; default -> at = 1; } }",
            // In code that runs later, or in a class of its own.
            "name = \"MD5\"; Runnable later = () -> { if (i == 0) name = \"SHA-1\"; }; later.run(); }",
            "name = \"MD5\"; new Object() { void a() { if (i == 0) name = \"SHA-1\"; } }.a(); }",
            "this.at = i; name = \"MD5\"; } void a() { if (at == 0) name = \"SHA-1\"; }",
            // By way of another method.
            "set(i == 0 ? \"MD5\" : \"SHA-1\"); } void set(String name) { this.name = name; }",
            "name = \"MD5\"; if (i > 0) this.set(\"SHA-1\"); } void set(String s) { name = s; }",
            "name = \"MD5\"; if (i > 0) set(); } void set() { name = \"SHA-1\"; }",
            "set(i == 0); } void set(boolean old) { name = old ? \"MD5\" : \"SHA-1\"; }",
            "set(i); } void set(int i) { set(i == 0); }\n\
             void set(boolean old) { if (old) name = \"MD5\"; else name = \"SHA-1\"; }",
            "if (i == 0) set(\"\"); else set(); }\n\
             void set(String... all) { name = all.length > 0 ? \"MD5\" : \"SHA-1\"; }",
        ] {
            let rest = format!("Kind(int i, String s) {{ {rest}");
            let read = numbered(&rest);
            let one = [read.split(' ').next(), read.split(' ').next_back()];
            assert_eq!(one, [Some("unknown"); 2], "{read} from {rest}");
        }
    }

    #[test]
    fn code_that_has_nothing_to_do_with_a_field_does_not_hide_its_name() {
        for rest in [
            "at = i == 0 ? 128 : 160; name = s == null ? \"MD5\" : s; }",
            "if (i == 0) { at = 128; } else { at = 160; } name = s == null ? \"MD5\" : s; }",
            "if (i == 0) { at = 1; } name = \"MD5\"; if (count > 0) name = s; }",
            "if (i < 0) throw new Error(); name = count > 0 ? \"MD5\" : s; }",
            "name = count > 0 ? \"MD5\" : s; if (i == 0) return; at = 1; }",
            "for (int n = 0; n < 2; n++) { if (n == i) break; } name = count > 0 ? \"MD5\" : s; }",
            "while (at < i) { at++; } name = count > 0 ? \"MD5\" : s; }",
            "try { at = i; } catch (Error e) { if (i == 0) throw e; } name = count > 0 ? \"MD5\" : s; }",
            "try { at = Integer.parseInt(s); } catch (Error e) { at = 0; }\n\
             name = count > 0 ? \"MD5\" : s; }",
        ] {
            let rest = format!("Kind(int i, String s) {{ {rest}");
            let expected = "MD5 SHA-1 MD5 SHA-1 MD5 SHA-1";
            assert_eq!(numbered(&rest), expected, "{rest}");
        }
        for (rest, expected) in [
            (
                "name = s; } Kind with(String s) { this.name = s; return this; }",
                "SHA-1? MD5? SHA-1? SHA-1?",
            ),
            (
                "set(s); if (i > 0) { at = i; } } private void set(String s) { name = s; }",
                "SHA-1 MD5 SHA-1 SHA-1",
            ),
            // A condition itself runs in any case.
            (
                "if (set(s)) { at = i; } } private boolean set(String s) { name = s; return true; }",
                "SHA-1 MD5 SHA-1 SHA-1",
            ),
            (
                "at = set(s) ? i : 1; } private boolean set(String s) { name = s; return true; }",
                "SHA-1 MD5 SHA-1 SHA-1",
            ),
            (
                "boolean b = set(s) && i > 0; } private boolean set(String s) { name = s; return true; }",
                "SHA-1 MD5 SHA-1 SHA-1",
            ),
            (
                "switch (set(s)) { default: at = i; } } private int set(String s) { name = s; return 1; }",
                "SHA-1 MD5 SHA-1 SHA-1",
            ),
            (
                "set(s); } void set(String s) { name = s; }\n\
                 void pass(Kind other) { other.set(at == 0 ? \"MD5\" : \"SHA-1\"); }",
                "SHA-1? MD5? SHA-1? SHA-1?",
            ),
            (
                "set(s); set(i == 0 ? 1 : 2, 1); } private void set(String s) { name = s; }\n\
                 private void set(int i, int j) { at = i + j; }",
                "SHA-1 MD5 SHA-1 SHA-1",
            ),
        ] {
            let rest = format!("Kind(int i, String s) {{ {rest}");
            assert_eq!(numbered(&rest), expected, "{rest}");
        }
    }

    #[test]
    fn what_a_constructor_passes_on_counts_for_the_constants_that_run_it() {
        let rest = "final String name; Kind(boolean old) { this(old ? \"MD5\" : \"SHA-256\", 1); }\n\
                    Kind(String s, int i) { this.name = count > 0 ? \"MD2\" : s; }\n\
                    static void first() { MessageDigest.getInstance(A.name); }";
        assert_eq!(
            fields("A(true), B(\"SHA-1\", 1)", rest),
            "unknown MD2 SHA-1 MD2 MD5 SHA-256 SHA-1 MD2 SHA-1"
        );
    }

    #[test]
    fn a_field_whose_setter_is_called_too_often_is_taken_to_be_picked() {
        let called = |times: usize| {
            let calls = "set(); ".repeat(times);
            numbered(&format!(
                "Kind(int i, String s) {{ {calls} }}\n\
                 private void set() {{ name = count > 0 ? \"MD5\" : \"SHA-1\"; }}"
            ))
        };
        assert_eq!(called(60), "MD5 SHA-1 MD5 SHA-1 MD5 SHA-1");
        assert_eq!(called(70), "unknown MD5 SHA-1 unknown");
    }

    #[test]
    fn a_name_for_every_constant_written_out_is_one_for_any() {
        let read = |held: &str| {
            let file = format!(
                "package org.harborline.docks;\nimport java.security.*;\nclass Seal {{\n\
                 private static final String[] ALL = {{ \"MD5\", \"SHA-1\" }};\n\
                 enum Kind {{ A, B; final String name = ALL[ordinal()]; }}\n\
                 void a(boolean old) {{ Kind kind = {held};\n\
                 MessageDigest.getInstance(kind.name); }}\n}}\n"
            );
            read(&[("Seal.java", &file)])
        };
        assert_eq!(read("old ? Kind.A : Kind.B"), "MD5 SHA-1");
        assert_eq!(read("old ? Kind.A : Kind.A"), "unknown");
    }

    #[test]
    fn a_key_in_a_field_that_the_constant_picks_is_fixed() {
        let read = |key: &str| {
            let file = format!(
                "package org.harborline.docks;\nimport java.security.*;\nimport java.util.*;\n\
                 class Seal {{\nenum Berth {{ X, Y; String id() {{ return \"a\"; }} }}\n\
                 enum Kind {{ A, B; final Berth berth = ordinal() == 0 ? Berth.X : Berth.Y; }}\n\
                 static final Map<String, String> MAP = Map.of(\"a\", \"MD5\", \"b\", \"SHA-1\");\n\
                 void a(Kind kind) {{ MessageDigest.getInstance(MAP.get({key})); }}\n}}\n"
            );
            read(&[("Seal.java", &file)])
        };
        assert_eq!(read("Kind.B.berth.id()"), "unknown");
        assert_eq!(read("kind.berth.id()"), "MD5 SHA-1");
    }
}
