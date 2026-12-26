//! What the code of one method, constructor or other member depends on: the
//! conditions, loops and jumps that decide whether a piece of it runs, and
//! what it gives its locals.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use tree_sitter::Node;

use super::asks::COUNTING_METHODS;
use super::{Variable, text};
use crate::analyzer::{MAX_VALUE_NODES, unwrapped};

/// The most steps of one [`Trace`]. Each field that one constructor sets is
/// traced on its own, so without a limit a long one would take long for each.
/// A name that depends on a dozen conditions takes about a hundred.
const MAX_STEPS: usize = 1024;

/// The types of `java.lang` whose objects no call can change.
const FIXED_TYPES: [&str; 9] = [
    "Boolean",
    "Byte",
    "Character",
    "Double",
    "Float",
    "Integer",
    "Long",
    "Short",
    "String",
];

/// The methods that put what they are passed into what they are called on.
/// One that a list is passed to can do anything with it.
const ADDING_METHODS: [&str; 6] = ["add", "addAll", "append", "insert", "offer", "put"];

/// The type of Java whose `addAll` puts the rest of what it is passed into
/// the first.
pub(super) const LIST_HELPERS: &str = "Collections";

/// What a piece of code is for in the member it is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Role {
    /// Nothing that matters here.
    Plain,
    /// It decides what else runs, as a condition does.
    Condition,
    /// It is compared with `null`, or asked whether it is empty, as in code
    /// that falls back to another name.
    Fallback,
}

/// A statement or an expression that decides whether the code in it runs, by
/// its place among those of its member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ControlIndex(usize);

/// Which controls some code is in.
#[derive(Debug, Clone, Copy, Default)]
struct Place {
    /// The innermost one.
    around: Option<ControlIndex>,
    /// The innermost one that decides whether the code runs. The condition of
    /// an `if` is in it, and runs in any case.
    inside: Option<ControlIndex>,
}

#[derive(Debug)]
struct Control<'tree> {
    node: Node<'tree>,
    /// The parts of it that decide.
    deciding: Vec<Node<'tree>>,
    place: Place,
    /// What decides whether each jump that leaves this one runs, as `break`
    /// does. That decides what else in this one does.
    jumps: Vec<ControlIndex>,
}

/// Code that returns something, or gives a local a value.
#[derive(Debug, Clone, Copy)]
struct Given<'tree> {
    /// Where it starts.
    start: usize,
    /// The innermost control that decides whether it runs.
    inside: Option<ControlIndex>,
    /// What it returns or gives, where that is written out.
    value: Option<Node<'tree>>,
    /// Whether the value only picks what the local holds from then on, as an
    /// index does, or may do so in a call.
    is_picking: bool,
    /// Whether the local then holds something made of the value and of what it
    /// held, by [`is_mixing`].
    is_mixed_in: bool,
}

/// A type as it is written where something is declared.
#[derive(Debug, Clone, Copy)]
pub(super) struct Written<'tree> {
    pub(super) ty: Node<'tree>,
    /// How many pairs of brackets come after the name instead, as in
    /// `String names[]`. Each makes it an array of what it is without.
    pub(super) arrays: usize,
}

impl Written<'_> {
    /// Whether the type is that of what the name is given.
    pub(super) fn is_var(&self, source: &[u8]) -> bool {
        text(self.ty, source) == "var"
    }
}

/// A variable that the code of a member declares, a parameter too, by its
/// place among those.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct LocalIndex(usize);

#[derive(Debug)]
struct Local<'tree> {
    /// Where its name means it, but for the scope of another in that.
    scope: Range<usize>,
    /// The nearest one of the same name that starts before it and ends after
    /// it: what the name can mean where this one has ended.
    outer: Option<LocalIndex>,
    /// What it is declared as, where that is written.
    ty: Option<Written<'tree>>,
    /// What the code gives it.
    given: Vec<Given<'tree>>,
    /// Whether no call can change what it holds: a text or a number.
    is_fixed: bool,
    /// Whether a pattern declares it. Conditions decide where such a name
    /// can be used, which is not worked out.
    is_pattern: bool,
}

/// The code of one member.
#[derive(Debug, Default)]
pub(super) struct Flow<'tree> {
    /// In the order of the file, with one before those in it.
    controls: Vec<Control<'tree>>,
    /// What it returns, in the order of the file. What a lambda or a class
    /// in it returns is left out.
    returns: Vec<Given<'tree>>,
    locals: Vec<Local<'tree>>,
    /// The locals by name, those of one name in the order their scopes start.
    named: HashMap<String, Vec<LocalIndex>>,
    /// Those that are parameters of the member, in order, without one that
    /// takes a variable number of arguments.
    parameters: Vec<LocalIndex>,
    /// Whether the file declares a type called [`LIST_HELPERS`], which can do
    /// anything with a list.
    has_own_helpers: bool,
}

impl<'tree> Flow<'tree> {
    /// That of `member`, in which the file declares `variables`. A field that
    /// `member` itself declares counts as a local of it.
    pub(super) fn of(
        member: Node<'tree>,
        variables: &[Variable<'_>],
        has_own_helpers: bool,
        source: &[u8],
    ) -> Self {
        let mut flow = Self {
            has_own_helpers,
            ..Self::default()
        };
        for variable in variables {
            let index = LocalIndex(flow.locals.len());
            let named = flow.named.entry(variable.name.clone());
            named.or_default().push(index);
            flow.locals.push(Local {
                scope: variable.scope.clone(),
                outer: None,
                ty: None,
                given: Vec::new(),
                is_fixed: false,
                is_pattern: false,
            });
        }
        flow.nest_locals();
        flow.add_parameters(member, source);
        // The call that the last one is made on, which was noted with it.
        let mut noted = None;
        let mut pending = vec![(member, Place::default(), false)];
        while let Some((node, place, is_apart)) = pending.pop() {
            let is_apart = is_apart || matches!(node.kind(), "lambda_expression" | "class_body");
            let own = is_control(node).then_some(ControlIndex(flow.controls.len()));
            if own.is_some() {
                flow.controls.push(Control {
                    node,
                    deciding: deciding(node, source),
                    place,
                    jumps: Vec::new(),
                });
            }
            let is_noted = match node.kind() {
                "return_statement" => !is_apart,
                "method_invocation" => {
                    let mut before = path_of(node).skip(1);
                    let next = before.find(|part| part.kind() == node.kind());
                    std::mem::replace(&mut noted, next) != Some(node)
                }
                _ => true,
            };
            if is_noted {
                flow.note(node, place, source);
            }
            let parts = children(node).into_iter().rev();
            pending.extend(parts.map(|part| {
                let place = Place {
                    around: own.or(place.around),
                    inside: own.filter(|_| is_decided(node, part)).or(place.inside),
                };
                (part, place, is_apart)
            }));
        }
        flow
    }

    /// Puts the locals of each name in order, and notes which are in which.
    fn nest_locals(&mut self) {
        let Self { locals, named, .. } = self;
        for named in named.values_mut() {
            named.sort_by_key(|index| locals.get(index.0).map(|local| local.scope.start));
            let mut around: Vec<LocalIndex> = Vec::new();
            for index in named {
                let end = |index: LocalIndex| locals.get(index.0).map(|local| local.scope.end);
                let own = end(*index);
                while around.last().is_some_and(|last| end(*last) <= own) {
                    around.pop();
                }
                if let Some(local) = locals.get_mut(index.0) {
                    local.outer = around.last().copied();
                }
                around.push(*index);
            }
        }
    }

    /// Notes the parameters of `member`.
    fn add_parameters(&mut self, member: Node<'tree>, source: &[u8]) {
        let Some(parameters) = member.child_by_field_name("parameters") else {
            return;
        };
        let mut walker = parameters.walk();
        for parameter in parameters.named_children(&mut walker) {
            if let Some(name) = parameter.child_by_field_name("name")
                && let Some(index) = self.local(name, source)
            {
                self.parameters.push(index);
                let is_fixed = self.is_fixed(parameter, parameter, source);
                if let Some(local) = self.locals.get_mut(index.0) {
                    local.is_fixed = is_fixed;
                    local.ty = type_of(parameter, parameter);
                }
            }
        }
    }

    /// Notes what `node`, which stands at `place`, does itself.
    fn note(&mut self, node: Node<'tree>, place: Place, source: &[u8]) {
        let Place { around, inside } = place;
        let given = |value| Given {
            start: node.start_byte(),
            inside,
            value,
            is_picking: false,
            is_mixed_in: false,
        };
        let put_in = |value, is_picking| Given {
            is_picking,
            ..given(value)
        };
        match node.kind() {
            "local_variable_declaration" | "field_declaration" => {
                let mut walker = node.walk();
                for declared in node.children_by_field_name("declarator", &mut walker) {
                    let value = declared.child_by_field_name("value");
                    self.declare(node, declared, given(value), source);
                }
            }
            "resource" => {
                let value = node.child_by_field_name("value");
                self.declare(node, node, given(value), source);
            }
            // What it goes through decides whether the code in it runs, and
            // only that code can use the name.
            "enhanced_for_statement" => self.declare(node, node, given(None), source),
            "instanceof_expression" | "record_pattern_component" | "type_pattern" => {
                self.note_pattern(node, source);
            }
            "assignment_expression" | "update_expression" => {
                let changed = node.child_by_field_name("left");
                let Some(changed) = changed.or_else(|| first_child(node)) else {
                    return;
                };
                let name = path_of(changed).last();
                let index = name.and_then(|name| self.local(name, source));
                let right = given(node.child_by_field_name("right"));
                self.give(
                    index,
                    Given {
                        is_mixed_in: is_mixing(node),
                        ..right
                    },
                );
                // Which part of it is changed counts as well.
                for part in path_of(changed).filter_map(index_or_arguments) {
                    let is_picking = true;
                    self.give(index, put_in(Some(part), is_picking));
                }
            }
            // It may change what the names in it hold, as `names.add("MD5")`
            // does.
            "method_invocation" => {
                let name = path_of(node).last();
                for part in path_of(node) {
                    let Some(arguments) = index_or_arguments(part) else {
                        continue;
                    };
                    let method = part.child_by_field_name("name");
                    let is_adding = method.is_some_and(|method| {
                        ADDING_METHODS.contains(&text(method, source).as_str())
                    });
                    let mut walker = arguments.walk();
                    let passed = arguments.named_children(&mut walker);
                    let passed: Vec<_> = passed
                        .filter(|passed| !passed.is_extra())
                        .map(unwrapped)
                        .collect();
                    let is_alone = passed.len() == 1;
                    // What a local that is passed by itself holds is its own.
                    let beside = (!is_alone).then_some(arguments);
                    let called = name.map(|name| (name, Some(arguments), !is_adding));
                    let mut is_filled = self.fills_first(part, source);
                    let passed = passed
                        .into_iter()
                        .map(|name| (name, beside, !std::mem::replace(&mut is_filled, false)));
                    for (name, value, is_picking) in called.into_iter().chain(passed) {
                        let index = self.local(name, source);
                        let local = index.and_then(|index| self.locals.get(index.0));
                        if local.is_some_and(|local| !local.is_fixed) {
                            self.give(index, put_in(value, is_picking));
                        }
                    }
                }
            }
            "return_statement" => {
                self.returns.push(given(first_child(node)));
                // It ends the loops around it too, with all that is in them.
                let outermost = self.around(around).filter(|(_, node)| is_loop(node.kind()));
                let outermost = outermost.last().map(|(index, _)| index);
                self.add_jump(outermost, inside);
            }
            "break_statement" | "continue_statement" | "throw_statement" => {
                let left = self
                    .around(around)
                    .find(|(_, control)| is_left_by(*control, node, source))
                    .map(|(index, _)| index);
                self.add_jump(left, inside);
            }
            _ => {}
        }
    }

    /// Notes that `node`, a pattern, sets the name that it declares.
    fn note_pattern(&mut self, node: Node<'tree>, source: &[u8]) {
        let mut walker = node.walk();
        let names = node.named_children(&mut walker);
        for name in names.filter(|name| name.kind() == "identifier") {
            let index = self.local(name, source);
            if let Some(local) = index.and_then(|index| self.locals.get_mut(index.0))
                && local.scope.start == name.start_byte()
            {
                local.is_pattern = true;
            }
        }
    }

    /// Whether `call` puts the rest of what it is passed into the first, as
    /// `Collections.addAll(names, "MD5")` does.
    fn fills_first(&self, call: Node<'_>, source: &[u8]) -> bool {
        let part = |name| call.child_by_field_name(name);
        let is_adding = part("name").is_some_and(|name| text(name, source) == "addAll");
        let of = part("object").filter(|_| is_adding && !self.has_own_helpers);
        of.is_some_and(|of| match of.kind() {
            "identifier" => self.local(of, source).is_none() && text(of, source) == LIST_HELPERS,
            "field_access" => super::qualified_name(of, source) == "java.util.Collections",
            _ => false,
        })
    }

    /// Notes what the local that `declared`, a part of `declaration`, names
    /// is given there.
    fn declare(
        &mut self,
        declaration: Node<'tree>,
        declared: Node<'tree>,
        given: Given<'tree>,
        source: &[u8],
    ) {
        let name = declared.child_by_field_name("name");
        let index = name.and_then(|name| self.local(name, source));
        let is_fixed = self.is_fixed(declaration, declared, source);
        if let Some(local) = index.and_then(|index| self.locals.get_mut(index.0)) {
            local.is_fixed = is_fixed;
            local.ty = type_of(declaration, declared);
            local.given.extend(given.value.map(|_| given));
        }
    }

    /// Whether what `declared`, a part of `declaration`, names holds a text
    /// or a number, which no call can change.
    fn is_fixed(&self, declaration: Node<'_>, declared: Node<'_>, source: &[u8]) -> bool {
        let Some(ty) = declaration.child_by_field_name("type") else {
            return false;
        };
        if declared.child_by_field_name("dimensions").is_some() {
            return false;
        }
        match ty.kind() {
            "boolean_type" | "floating_point_type" | "integral_type" => true,
            "type_identifier" => {
                let name = text(ty, source);
                let value = declared.child_by_field_name("value");
                FIXED_TYPES.contains(&name.as_str())
                    || name == "var" && value.is_some_and(|value| self.is_text(value, source))
            }
            _ => false,
        }
    }

    /// Whether `value`, which a local declared with `var` is given, is taken
    /// for a text or a number. What `new` or a call makes is not, but for a
    /// length, and neither is a local that may hold something else. A field
    /// is: here it is most often a name.
    fn is_text(&self, value: Node<'_>, source: &[u8]) -> bool {
        let mut pending = vec![value];
        let mut is_text = true;
        while let Some(value) = pending.pop() {
            let value = unwrapped(value);
            is_text &= match value.kind() {
                "ternary_expression" => {
                    let sides = ["consequence", "alternative"];
                    pending.extend(
                        sides
                            .iter()
                            .filter_map(|side| value.child_by_field_name(side)),
                    );
                    true
                }
                // Whatever stands beside a text is one too.
                "string_literal" => return true,
                "identifier" => {
                    let local = self.local(value, source);
                    let local = local.and_then(|local| self.locals.get(local.0));
                    local.is_none_or(|local| local.is_fixed)
                }
                "binary_expression" | "false" | "field_access" | "true" | "unary_expression" => {
                    true
                }
                "method_invocation" => value
                    .child_by_field_name("name")
                    .is_some_and(|name| COUNTING_METHODS.contains(&text(name, source).as_str())),
                kind => kind.ends_with("_literal"),
            };
        }
        is_text
    }

    /// Notes what `local` is given.
    fn give(&mut self, local: Option<LocalIndex>, given: Given<'tree>) {
        if let Some(local) = local.and_then(|index| self.locals.get_mut(index.0)) {
            local.given.push(given);
        }
    }

    /// Notes that a jump that `inside` decides about leaves `left`.
    fn add_jump(&mut self, left: Option<ControlIndex>, inside: Option<ControlIndex>) {
        if let Some(control) = left.and_then(|left| self.controls.get_mut(left.0)) {
            control.jumps.extend(inside);
        }
    }

    /// `innermost` and the controls around it, from the inside out.
    fn around(
        &self,
        innermost: Option<ControlIndex>,
    ) -> impl Iterator<Item = (ControlIndex, Node<'tree>)> {
        let mut next = innermost;
        std::iter::from_fn(move || {
            let index = next?;
            let control = self.controls.get(index.0)?;
            next = control.place.around;
            Some((index, control.node))
        })
    }

    /// The innermost control that decides whether `code`, a part of the
    /// member, runs.
    fn innermost(&self, code: Node<'_>) -> Option<ControlIndex> {
        let place = code.start_byte();
        let after = self
            .controls
            .partition_point(|control| control.node.start_byte() <= place);
        let last = ControlIndex(after.checked_sub(1)?);
        self.around(Some(last))
            .find(|(_, control)| {
                control.end_byte() >= code.end_byte() && is_decided(*control, code)
            })
            .map(|(index, _)| index)
    }

    /// The local that `used` means, where that is a plain name of one.
    pub(super) fn local(&self, used: Node<'_>, source: &[u8]) -> Option<LocalIndex> {
        if used.kind() != "identifier" {
            return None;
        }
        let named = self.named.get(&text(used, source))?;
        let place = used.start_byte();
        let scope = |index: &LocalIndex| self.locals.get(index.0).map(|local| &local.scope);
        let after =
            named.partition_point(|index| scope(index).is_some_and(|scope| scope.start <= place));
        let last = named.get(after.checked_sub(1)?).copied();
        let mut around = std::iter::successors(last, |index| self.locals.get(index.0)?.outer);
        around.find(|index| scope(index).is_some_and(|scope| scope.contains(&place)))
    }

    /// Whether a name that means `local` may mean a field instead.
    pub(super) fn may_be_field(&self, local: LocalIndex) -> bool {
        self.locals
            .get(local.0)
            .is_some_and(|local| local.is_pattern)
    }

    /// What `local` is declared as, where that is written.
    pub(super) fn type_of(&self, local: LocalIndex) -> Option<Written<'tree>> {
        self.locals.get(local.0)?.ty
    }

    /// Whether `local` holds a text or a number.
    pub(super) fn is_text_or_number(&self, local: LocalIndex) -> bool {
        self.locals.get(local.0).is_some_and(|local| local.is_fixed)
    }

    /// Whether `code` declares `local`.
    pub(super) fn is_declared_in(&self, local: LocalIndex, code: Node<'_>) -> bool {
        self.locals
            .get(local.0)
            .is_some_and(|local| code.byte_range().contains(&local.scope.start))
    }

    /// Every value that the code gives `local`, or adds to it; `None` when not
    /// all are written out, or they are many.
    pub(super) fn values(&self, local: LocalIndex) -> Option<Vec<Node<'tree>>> {
        let given = &self.locals.get(local.0)?.given;
        if given.len() > MAX_VALUE_NODES || self.parameter(local).is_some() {
            return None;
        }
        let value = |given: &Given<'tree>| given.value.filter(|_| !given.is_mixed_in);
        given.iter().map(value).collect()
    }

    /// The place of `local` among the parameters of the member.
    pub(super) fn parameter(&self, local: LocalIndex) -> Option<usize> {
        self.parameters.iter().position(|known| *known == local)
    }
}

/// A walk back from what a member gives to the expressions that it depends
/// on. Each is given once for each [`Role`] it has.
#[derive(Debug)]
pub(super) struct Trace<'flow, 'tree> {
    flow: &'flow Flow<'tree>,
    pending: Vec<(Node<'tree>, Role)>,
    /// The controls that are taken in.
    entered: HashSet<ControlIndex>,
    followed: HashSet<(LocalIndex, Role)>,
    /// How many of the member's `return`s are taken in, first to last.
    returns: usize,
    /// How many steps it took.
    steps: usize,
}

impl<'flow, 'tree> Trace<'flow, 'tree> {
    pub(super) fn new(flow: &'flow Flow<'tree>) -> Self {
        Self {
            flow,
            pending: Vec::new(),
            entered: HashSet::new(),
            followed: HashSet::new(),
            returns: 0,
            steps: 0,
        }
    }

    /// Whether it ended early, for the number of its steps.
    pub(super) fn is_cut(&self) -> bool {
        self.steps > MAX_STEPS
    }

    /// Takes a step, unless it took them all.
    fn step(&mut self) -> Option<()> {
        self.steps = self.steps.saturating_add(1);
        (!self.is_cut()).then_some(())
    }

    /// Takes in what the member returns, which is there for `role`, and which
    /// `return` runs.
    pub(super) fn add_returns(&mut self, role: Role) {
        for given in &self.flow.returns {
            self.enter(given.inside);
            self.add(given.value, role);
        }
    }

    /// Takes in what decides whether `code` runs.
    pub(super) fn reach(&mut self, code: Node<'_>) {
        self.reach_place(code.start_byte(), self.flow.innermost(code));
    }

    /// Takes in what `local` holds, as something that is there for `role`.
    pub(super) fn follow(&mut self, local: LocalIndex, role: Role) {
        if !self.followed.insert((local, role)) {
            return;
        }
        let flow = self.flow;
        let given = flow.locals.get(local.0).map(|local| &local.given);
        for given in given.into_iter().flatten() {
            if self.step().is_none() {
                return;
            }
            self.reach_place(given.start, given.inside);
            let role = match role {
                Role::Fallback if given.is_picking => Role::Condition,
                role => role,
            };
            self.add(given.value, role);
        }
    }

    /// Takes in `parts`, each of which is there for `role`.
    pub(super) fn add(&mut self, parts: impl IntoIterator<Item = Node<'tree>>, role: Role) {
        self.pending
            .extend(parts.into_iter().map(|part| (part, role)));
    }

    /// The next expression to look at, and what it is for.
    pub(super) fn next_part(&mut self) -> Option<(Node<'tree>, Role)> {
        self.step()?;
        self.pending.pop()
    }

    /// Takes in what decides whether the code at `start` runs: `inside`, and
    /// a `return` before it.
    fn reach_place(&mut self, start: usize, inside: Option<ControlIndex>) {
        self.enter(inside);
        while let Some(before) = self.flow.returns.get(self.returns)
            && before.start < start
            && self.step().is_some()
        {
            self.returns = self.returns.saturating_add(1);
            self.enter(before.inside);
        }
    }

    /// Takes in what `innermost` and the controls that decide whether that
    /// runs are up to.
    fn enter(&mut self, innermost: Option<ControlIndex>) {
        let mut pending: Vec<ControlIndex> = innermost.into_iter().collect();
        while let Some(index) = pending.pop()
            && self.step().is_some()
        {
            if !self.entered.insert(index) {
                continue;
            }
            if let Some(control) = self.flow.controls.get(index.0) {
                self.add(control.deciding.iter().copied(), Role::Condition);
                pending.extend(control.place.inside);
                pending.extend(&control.jumps);
            }
        }
    }
}

/// Whether the code in `node` may be left out, or left early.
fn is_control(node: Node<'_>) -> bool {
    match node.kind() {
        "if_statement"
        | "labeled_statement"
        | "switch_expression"
        | "ternary_expression"
        | "try_statement"
        | "try_with_resources_statement" => true,
        // Its right side runs only where its left side does not settle it.
        "binary_expression" => node
            .child_by_field_name("operator")
            .is_some_and(|operator| matches!(operator.kind(), "&&" | "||")),
        kind => is_loop(kind),
    }
}

fn is_loop(kind: &str) -> bool {
    matches!(
        kind,
        "do_statement" | "enhanced_for_statement" | "for_statement" | "while_statement"
    )
}

/// Whether `control` decides if `code`, a part of it, runs. What it asks
/// first runs in any case.
fn is_decided(control: Node<'_>, code: Node<'_>) -> bool {
    let first = match control.kind() {
        "binary_expression" => "left",
        "if_statement" | "switch_expression" | "ternary_expression" => "condition",
        _ => return true,
    };
    let first = control.child_by_field_name(first);
    !first.is_some_and(|first| first.byte_range().contains(&code.start_byte()))
}

/// The parts of `node` that decide which of the code in it runs; none where
/// it is no control.
pub(super) fn deciding<'tree>(node: Node<'tree>, source: &[u8]) -> Vec<Node<'tree>> {
    let part = match node.kind() {
        "try_statement" | "try_with_resources_statement" => return parsed_in(node, source),
        "binary_expression" => "left",
        "enhanced_for_statement" => "value",
        _ => "condition",
    };
    if !is_control(node) {
        return Vec::new();
    }
    let mut parts = guards_in(node);
    parts.extend(node.child_by_field_name(part));
    parts
}

/// The conditions after `when` in the labels of `node`, where that is a
/// `switch`.
fn guards_in(node: Node<'_>) -> Vec<Node<'_>> {
    let body = node.child_by_field_name("body");
    let body = body.filter(|_| node.kind() == "switch_expression");
    let groups = body.into_iter().flat_map(children);
    let labels = groups
        .flat_map(children)
        .filter(|part| part.kind() == "switch_label");
    labels
        .flat_map(children)
        .filter(|part| part.kind() == "guard")
        .collect()
}

/// The named parts of `node`, comments too.
pub(super) fn children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut walker = node.walk();
    node.named_children(&mut walker).collect()
}

/// Whether `jump`, somewhere in `control`, leaves it and goes no further.
fn is_left_by(control: Node<'_>, jump: Node<'_>, source: &[u8]) -> bool {
    let kind = control.kind();
    if jump.kind() == "throw_statement" {
        // One in a `catch` leaves the `try` for good.
        let mut walker = control.walk();
        let has_catch = control
            .named_children(&mut walker)
            .any(|part| part.kind() == "catch_clause");
        let body = control.child_by_field_name("body");
        return has_catch
            && kind.starts_with("try")
            && body.is_some_and(|body| body.byte_range().contains(&jump.start_byte()));
    }
    match first_child(jump) {
        Some(label) => {
            let name = first_child(control).filter(|_| kind == "labeled_statement");
            name.is_some_and(|name| text(name, source) == text(label, source))
        }
        None => is_loop(kind) || kind == "switch_expression" && jump.kind() == "break_statement",
    }
}

/// The arguments of the calls in the body of `tried`, a `try`, that read a
/// text as something else, as `Integer.parseInt(text)` does. Whether one
/// throws is up to the text, unlike `MessageDigest.getInstance(text)`, for
/// which it is up to where the code runs. Those of a `try` in it are left
/// out.
fn parsed_in<'tree>(tried: Node<'tree>, source: &[u8]) -> Vec<Node<'tree>> {
    let mut parsed = Vec::new();
    let mut pending: Vec<_> = tried.child_by_field_name("body").into_iter().collect();
    while let Some(node) = pending.pop() {
        match node.kind() {
            "try_statement" | "try_with_resources_statement" => continue,
            "method_invocation" => {
                let name = node.child_by_field_name("name");
                let name = name.map_or_else(String::new, |name| text(name, source));
                if name.starts_with("parse") || matches!(name.as_str(), "decode" | "valueOf") {
                    parsed.extend(node.child_by_field_name("arguments"));
                }
            }
            _ => {}
        }
        let mut walker = node.walk();
        pending.extend(node.named_children(&mut walker));
    }
    parsed
}

/// What else `part`, one of [`path_of`], uses: the index of an element, or the
/// arguments of a call.
fn index_or_arguments(part: Node<'_>) -> Option<Node<'_>> {
    match part.kind() {
        "array_access" => part.child_by_field_name("index"),
        "method_invocation" => part.child_by_field_name("arguments"),
        _ => None,
    }
}

/// `node`, what that is read from or called on, and so on: for
/// `names.get(0).trim()`, that, `names.get(0)` and `names`.
fn path_of(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    std::iter::successors(Some(unwrapped(node)), |part| {
        let before = match part.kind() {
            "array_access" => "array",
            "field_access" | "method_invocation" => "object",
            _ => return None,
        };
        part.child_by_field_name(before).map(unwrapped)
    })
}

/// Whether `change` gives what it changes something made of both, other than by
/// adding to it, as `count -= other.length()` does.
fn is_mixing(change: Node<'_>) -> bool {
    let operator = change.child_by_field_name("operator");
    operator.is_some_and(|operator| !matches!(operator.kind(), "=" | "+="))
}

/// What `declared`, a part of `declaration`, is declared as.
pub(super) fn type_of<'tree>(
    declaration: Node<'tree>,
    declared: Node<'_>,
) -> Option<Written<'tree>> {
    let brackets = declared.child_by_field_name("dimensions");
    Some(Written {
        ty: declaration.child_by_field_name("type")?,
        arrays: brackets.map_or(0, brackets_in),
    })
}

/// How many pairs of brackets are in `dimensions`.
pub(super) fn brackets_in(dimensions: Node<'_>) -> usize {
    let mut walker = dimensions.walk();
    let parts = dimensions.children(&mut walker);
    parts.filter(|part| part.kind() == "[").count()
}

fn first_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut walker = node.walk();
    node.named_children(&mut walker)
        .find(|child| !child.is_extra())
}
