//! What names mean in one file: the types, constants and variables it
//! declares, and which declaration a name refers to at a place.
//!
//! Java's rules are followed as far as one file shows them. A name refers
//! to the nearest declaration around it: a local or a parameter hides a
//! field, and a nested type's field hides an outer one. Declarations in
//! other files, such as static imports, are not seen, so a name that only
//! they declare refers to nothing here.
//!
//! What a type inherits is not followed either, even from a type of this
//! file. Where a nested type inherits a field or a member type, and a type
//! around it declares one of the same name, Java means the inherited one;
//! here the name is taken to mean the outer one.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use tree_sitter::Node;

/// The most type names before the field in a path such as
/// `Outer.Inner.FIELD`. Real paths are short; the bound keeps the work
/// for one path small.
pub(crate) const MAX_PATH_TYPES: usize = 8;

/// The most enclosing type names a constant's symbol shows.
const MAX_SYMBOL_TYPES: usize = 8;

/// The most values a local may be given before it is not read at all.
/// Real code gives a name a few; past this, each value would cost a check
/// against every later assignment for little gain.
pub(crate) const MAX_DEFINITIONS: usize = 32;

/// The most levels walked up from a node to find where it meets another.
/// Real code nests far less; code nested deeper is not read.
const MAX_ANCESTORS: usize = 512;

/// The most nodes looked through to tell whether code between two
/// assignments can jump past the second. Past it, it is taken that it can,
/// which keeps both values.
const MAX_JUMP_SEARCH: usize = 4096;

/// A type the file declares by name, by its place among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TypeIndex(usize);

/// A variable the file declares, by its place among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct VariableIndex(usize);

/// A method the file declares in a named type, by its place among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct MethodIndex(usize);

/// A change to a variable, by its place among the file's changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct AssignmentIndex(usize);

/// A type the file declares by name.
#[derive(Debug)]
struct TypeDecl {
    name: String,
    /// The type it is a member of. A top-level type and a type declared
    /// inside a method are members of none.
    parent: Option<TypeIndex>,
    /// Where its simple name means this type: the whole file for a
    /// top-level type, the body it is a member of, or for a local type
    /// the rest of the block or `case` group around it.
    scope: Range<usize>,
}

/// What a variable is, as far as its value goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VariableKind {
    /// A `static final` field, or a field of an interface: its value is
    /// what it is declared with.
    Constant,
    /// A local variable.
    Local,
    /// Anything whose value is not known here: a parameter, a field that
    /// can change, an enum constant, a pattern variable.
    Other,
}

/// A variable the file declares.
#[derive(Debug)]
pub(crate) struct Variable<'tree> {
    pub(crate) name: String,
    /// Where the name means this variable.
    scope: Range<usize>,
    pub(crate) kind: VariableKind,
    /// The name where it is declared.
    pub(crate) declared: Node<'tree>,
    /// The value it is declared with.
    pub(crate) initializer: Option<Node<'tree>>,
    /// For a field, the type it belongs to, when that type has a name.
    owner: Option<TypeIndex>,
    /// For a field, the whole declaration.
    pub(crate) declaration: Option<Node<'tree>>,
    /// For a field, whether its type is `String`.
    pub(crate) is_string: bool,
}

/// A change to a variable named by a plain identifier.
#[derive(Debug)]
struct Assignment<'tree> {
    target: Node<'tree>,
    /// The value assigned with `=`; `None` for `+=` and the like, and for `++`.
    value: Option<Node<'tree>>,
    end: usize,
    /// Where it replaces the values given before it, when it does.
    overwrite: Option<Overwrite<'tree>>,
}

/// An assignment written as a statement of its own, directly in a block or
/// a `case` group, and not inside a `try`.
///
/// Once it runs, a value given earlier in that block is gone, unless the
/// code between the two can jump past it: a `break`, `continue` or `yield`
/// that leaves that code. In a `case` group, so is a value given in an
/// earlier group that falls into this one. Inside a `try`, an exception
/// thrown between the two can reach a `catch` and the code after it, so
/// there it replaces nothing.
#[derive(Debug, Clone, Copy)]
struct Overwrite<'tree> {
    statement: Node<'tree>,
    block: Node<'tree>,
    /// The groups of the `switch`, when `block` is one of them.
    groups: Option<Node<'tree>>,
}

impl Overwrite<'_> {
    /// Whether a value given over `earlier` is gone once this runs.
    fn replaces(&self, earlier: &Range<usize>) -> bool {
        let start = self.statement.start_byte();
        let falls_to = |around: Node<'_>| {
            around.start_byte() <= earlier.start
                && earlier.end <= start
                && !jumps_out(around, earlier.start, start)
        };
        falls_to(self.block) || self.groups.is_some_and(falls_to)
    }
}

/// A value a local is given, and the code that gives it.
#[derive(Debug)]
struct Given<'tree> {
    value: Node<'tree>,
    range: Range<usize>,
    overwrite: Option<Overwrite<'tree>>,
}

/// A method the file declares in a named type, with a fixed number of
/// parameters.
#[derive(Debug)]
pub(crate) struct Method<'tree> {
    /// Whether no subclass can replace it: it is `static`, `private` or
    /// `final`.
    is_fixed: bool,
    /// The type it belongs to.
    owner: TypeIndex,
    /// The body of that type. A call by the method's name alone means it
    /// where this is the innermost type body around the call: inside a
    /// nested or anonymous class, the name may mean a method that class
    /// inherits.
    members: Range<usize>,
    /// Whether that type names a class it extends. It may inherit from it
    /// a method of this name with as many parameters, of other types,
    /// which a call with arguments can mean instead. So may a type from an
    /// interface, which is not looked at.
    has_superclass: bool,
    /// `None` for a method with no body, such as a `native` one.
    body: Option<Node<'tree>>,
}

impl<'tree> Method<'tree> {
    /// What each `return` of the method gives, in the order of the file.
    ///
    /// A `return` in a lambda or a class inside the method returns from
    /// that, and is left out.
    pub(crate) fn returns(&self) -> Vec<Node<'tree>> {
        let mut found = Vec::new();
        let mut pending: Vec<Node<'tree>> = self.body.into_iter().collect();
        while let Some(node) = pending.pop() {
            match node.kind() {
                "return_statement" => {
                    let mut walker = node.walk();
                    found.extend(
                        node.named_children(&mut walker)
                            .find(|child| !child.is_extra()),
                    );
                    continue;
                }
                "lambda_expression" | "class_body" => continue,
                _ => {}
            }
            let mut walker = node.walk();
            let children: Vec<Node<'tree>> = node.named_children(&mut walker).collect();
            pending.extend(children.into_iter().rev());
        }
        found
    }
}

/// Which type, if any, a node sits directly in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TypeContext {
    /// Not directly inside a named type: in a method, say.
    None,
    /// In the declaration of a named type, outside its body.
    Declaration(TypeIndex),
    /// In the body of a named type, where its members are.
    Body(TypeIndex),
}

/// What the walk knows about one node on the path from the root.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Frame<'tree> {
    pub(crate) node: Node<'tree>,
    context: TypeContext,
    /// The innermost block-like node around this one, itself included.
    block: Option<Node<'tree>>,
    /// Whether this node is inside a part of the file that did not parse,
    /// or is one.
    in_error: bool,
}

/// The declarations of one file, gathered during the walk.
#[derive(Debug, Default)]
pub(crate) struct Names<'tree> {
    types: Vec<TypeDecl>,
    /// Member types by the type they belong to and their name; `None`
    /// where the file declares two of one name there.
    members: HashMap<(TypeIndex, String), Option<TypeIndex>>,
    variables: Vec<Variable<'tree>>,
    /// Fields by the type they belong to and their name.
    fields: HashMap<(TypeIndex, String), VariableIndex>,
    assignments: Vec<Assignment<'tree>>,
    /// The local each declared value is assigned to, by the value's node id.
    declared_by: HashMap<usize, VariableIndex>,
    /// The assignment each assigned value comes from, by the value's node id.
    assigned_by: HashMap<usize, AssignmentIndex>,
    /// What each field declaration says of its fields, by its node id.
    field_facts: HashMap<usize, FieldFacts>,
    methods: Vec<Method<'tree>>,
    /// Every type body, an anonymous class's too.
    bodies: Vec<Range<usize>>,
    /// Methods by name and number of parameters; `None` where the file
    /// declares two, or one in a body with no name, such as an anonymous
    /// class's.
    method_keys: HashMap<(String, usize), Option<MethodIndex>>,
    /// The names of the methods that take a variable number of arguments,
    /// wherever the file declares them. A call by such a name may run that
    /// method, whatever number of arguments it passes.
    variadic: HashSet<String>,
}

/// What one field declaration says of every field it names.
#[derive(Debug, Clone, Copy)]
struct FieldFacts {
    /// Whether the fields keep the value they are declared with.
    is_fixed: bool,
    /// Whether their type is `String`.
    is_string: bool,
}

impl FieldFacts {
    fn read(declaration: Node<'_>, source: &[u8]) -> Self {
        // The grammar gives every field of an interface or an annotation
        // type, which is static and final whatever it says, a declaration
        // kind of its own.
        let is_fixed = declaration.kind() == "constant_declaration"
            || has_modifiers(declaration, &["static", "final"]);
        let is_string = declaration.child_by_field_name("type").is_some_and(|kind| {
            matches!(
                qualified_name(kind, source).as_str(),
                "String" | "java.lang.String"
            )
        });
        Self {
            is_fixed,
            is_string,
        }
    }
}

impl<'tree> Names<'tree> {
    /// The frame for `node`, whose ancestors are `frames`, recording the
    /// type `node` declares, if any.
    pub(crate) fn frame(
        &mut self,
        node: Node<'tree>,
        frames: &[Frame<'tree>],
        source: &[u8],
    ) -> Frame<'tree> {
        let parent = frames.last();
        let parent_context = parent.map_or(TypeContext::None, |frame| frame.context);
        let context = match (node.kind(), parent_context) {
            (kind, _) if is_type_declaration(kind) => {
                let name = node
                    .child_by_field_name("name")
                    .map_or_else(String::new, |name| text(name, source));
                let index = TypeIndex(self.types.len());
                let member_of = match parent_context {
                    TypeContext::Body(outer) => Some(outer),
                    _ => None,
                };
                let scope = match parent {
                    // An enum's members sit in a part of its body.
                    Some(members) if members.node.kind() == "enum_body_declarations" => frames
                        .len()
                        .checked_sub(2)
                        .and_then(|index| frames.get(index))
                        .unwrap_or(members)
                        .node
                        .byte_range(),
                    // A member's name holds in all of the body it sits in,
                    // before its declaration too. That body may be one with
                    // no name of its own: an anonymous class's, or an enum
                    // constant's.
                    Some(body) if is_type_body(body.node.kind()) => body.node.byte_range(),
                    Some(top) if top.node.kind() == "program" => 0..usize::MAX,
                    // A local type, from where it is declared. In a `case 1:`
                    // group it ends with the group: unlike a local variable,
                    // it does not reach the groups after it.
                    Some(group) if group.node.kind() == "switch_block_statement_group" => {
                        node.start_byte()..group.node.end_byte()
                    }
                    frame => {
                        let end = frame
                            .and_then(|frame| frame.block)
                            .map_or(usize::MAX, |block| block.end_byte());
                        node.start_byte()..end
                    }
                };
                if let Some(outer) = member_of {
                    self.members
                        .entry((outer, name.clone()))
                        .and_modify(|member| *member = None)
                        .or_insert(Some(index));
                }
                self.types.push(TypeDecl {
                    name,
                    parent: member_of,
                    scope,
                });
                TypeContext::Declaration(index)
            }
            (kind, TypeContext::Declaration(index)) if is_type_body(kind) => {
                TypeContext::Body(index)
            }
            ("enum_body_declarations", TypeContext::Body(index)) => TypeContext::Body(index),
            _ => TypeContext::None,
        };
        let block = if is_block_like(node.kind()) {
            Some(node)
        } else {
            parent.and_then(|frame| frame.block)
        };
        Frame {
            node,
            context,
            block,
            in_error: node.is_error() || parent.is_some_and(|frame| frame.in_error),
        }
    }

    /// Where the name of the type `frame` declares means that type;
    /// `None` when its node declares no type.
    pub(crate) fn type_scope(&self, frame: &Frame<'tree>) -> Option<Range<usize>> {
        match frame.context {
            TypeContext::Declaration(index) => self.types.get(index.0).map(|ty| ty.scope.clone()),
            _ => None,
        }
    }

    /// Records what `node` declares or changes. `frames` are its ancestors.
    pub(crate) fn visit(&mut self, node: Node<'tree>, frames: &[Frame<'tree>], source: &[u8]) {
        if is_type_body(node.kind()) {
            self.bodies.push(node.byte_range());
        }
        match node.kind() {
            "variable_declarator" => self.declarator(node, frames, source),
            "assignment_expression" | "update_expression" => self.change(node, frames),
            "method_declaration" => self.method(node, frames, source),
            // Java the grammar cannot read, such as `(name) = "DES"`, may
            // change any variable it names, to a value not known.
            "identifier" if frames.last().is_some_and(|frame| frame.in_error) => {
                self.assignments.push(Assignment {
                    target: node,
                    value: None,
                    end: node.end_byte(),
                    overwrite: None,
                });
            }
            _ => self.parameter_like(node, frames, source),
        }
    }

    /// Records a variable declared by something other than a declarator:
    /// a parameter, a loop or pattern variable, an enum constant.
    fn parameter_like(&mut self, node: Node<'tree>, frames: &[Frame<'tree>], source: &[u8]) {
        let up = |levels: usize| {
            frames
                .len()
                .checked_sub(levels)
                .and_then(|index| frames.get(index))
        };
        let range_of = |levels: usize| up(levels).map(|frame| frame.node.byte_range());
        // A pattern variable's scope depends on the flow of the code; the
        // rest of the block around it holds every place it can reach.
        let pattern_scope = |name: Node<'_>| {
            let end = up(1)
                .and_then(|frame| frame.block)
                .map_or(usize::MAX, |block| block.end_byte());
            name.start_byte()..end
        };

        match node.kind() {
            "formal_parameter" => {
                // Parameters of a method, a constructor, a lambda or a record.
                if let (Some(name), Some(scope)) = (node.child_by_field_name("name"), range_of(2)) {
                    self.other(name, scope, source);
                }
            }
            // A catch parameter is in scope in its clause; an enum constant
            // in the enum's body.
            "catch_formal_parameter" | "enum_constant" => {
                if let (Some(name), Some(scope)) = (node.child_by_field_name("name"), range_of(1)) {
                    self.other(name, scope, source);
                }
            }
            "lambda_expression" => {
                if let Some(parameters) = node.child_by_field_name("parameters") {
                    match parameters.kind() {
                        "identifier" => self.other(parameters, node.byte_range(), source),
                        "inferred_parameters" => {
                            let mut walker = parameters.walk();
                            for name in parameters.named_children(&mut walker) {
                                if name.kind() == "identifier" {
                                    self.other(name, node.byte_range(), source);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            "enhanced_for_statement" => {
                if let Some(name) = node.child_by_field_name("name") {
                    self.other(name, node.byte_range(), source);
                }
            }
            "resource" => {
                // `try (var in = …)`: in scope for the whole statement.
                if let (Some(name), Some(scope)) = (node.child_by_field_name("name"), range_of(2)) {
                    self.other(name, scope, source);
                }
            }
            "instanceof_expression" => {
                if let Some(name) = node.child_by_field_name("name") {
                    self.other(name, pattern_scope(name), source);
                }
            }
            "type_pattern" | "record_pattern_component" => {
                let mut walker = node.walk();
                let name = node
                    .named_children(&mut walker)
                    .find(|child| child.kind() == "identifier");
                if let Some(name) = name {
                    self.other(name, pattern_scope(name), source);
                }
            }
            _ => {}
        }
    }

    /// Records a change to a variable named by a plain identifier.
    /// `frames` are the ancestors of `node`.
    fn change(&mut self, node: Node<'tree>, frames: &[Frame<'tree>]) {
        match node.kind() {
            "assignment_expression" => {
                let left = node.child_by_field_name("left").map(unparenthesized);
                if let Some(target) = left.filter(|left| left.kind() == "identifier") {
                    let is_plain = node
                        .child_by_field_name("operator")
                        .is_some_and(|operator| operator.kind() == "=");
                    let value = node.child_by_field_name("right").filter(|_| is_plain);
                    let index = AssignmentIndex(self.assignments.len());
                    if let Some(value) = value {
                        self.assigned_by.insert(value.id(), index);
                    }
                    self.assignments.push(Assignment {
                        target,
                        value,
                        end: node.end_byte(),
                        overwrite: value.and_then(|_| overwrite(frames)),
                    });
                }
            }
            "update_expression" => {
                // `bits++`, `++bits` and `(bits)++` all change `bits`.
                let mut walker = node.walk();
                let target = node
                    .named_children(&mut walker)
                    .find(|child| !child.is_extra())
                    .map(unparenthesized)
                    .filter(|target| target.kind() == "identifier");
                if let Some(target) = target {
                    self.assignments.push(Assignment {
                        target,
                        value: None,
                        end: node.end_byte(),
                        overwrite: None,
                    });
                }
            }
            _ => {}
        }
    }

    fn declarator(&mut self, node: Node<'tree>, frames: &[Frame<'tree>], source: &[u8]) {
        let Some(name) = node
            .child_by_field_name("name")
            .filter(|name| name.kind() == "identifier")
        else {
            return;
        };
        let initializer = node.child_by_field_name("value");
        let at = |levels: usize| {
            frames
                .len()
                .checked_sub(levels)
                .and_then(|index| frames.get(index))
        };
        let Some(parent) = at(1) else {
            return;
        };
        let mut variable = Variable {
            name: text(name, source),
            scope: name.start_byte()..usize::MAX,
            kind: VariableKind::Other,
            declared: name,
            initializer,
            owner: None,
            declaration: None,
            is_string: false,
        };
        match parent.node.kind() {
            "local_variable_declaration" => {
                // In scope from the declaration to the end of what holds it.
                // In a `case 1:` group, that is the rest of the switch: the
                // groups after it are in its scope too.
                let holder = match at(2) {
                    Some(group) if group.node.kind() == "switch_block_statement_group" => at(3),
                    holder => holder,
                };
                if let Some(holder) = holder {
                    variable.scope.end = holder.node.end_byte();
                }
                variable.kind = VariableKind::Local;
                if let Some(value) = initializer {
                    self.declared_by
                        .insert(value.id(), VariableIndex(self.variables.len()));
                }
            }
            "field_declaration" | "constant_declaration" => {
                let Some(body) = at(2) else {
                    return;
                };
                // An enum's fields sit in a part of its body.
                let body = if body.node.kind() == "enum_body_declarations" {
                    at(3).unwrap_or(body)
                } else {
                    body
                };
                variable.scope = body.node.byte_range();
                // One declaration can name any number of fields, so what
                // it says of them all is read once and kept.
                let facts = *self
                    .field_facts
                    .entry(parent.node.id())
                    .or_insert_with(|| FieldFacts::read(parent.node, source));
                if facts.is_fixed {
                    variable.kind = VariableKind::Constant;
                }
                variable.declaration = Some(parent.node);
                variable.is_string = facts.is_string;
                if let TypeContext::Body(owner) =
                    at(2).map_or(TypeContext::None, |frame| frame.context)
                {
                    variable.owner = Some(owner);
                    self.fields
                        .entry((owner, variable.name.clone()))
                        .or_insert(VariableIndex(self.variables.len()));
                }
            }
            // `String... names`: a parameter of what holds the list.
            "spread_parameter" => {
                if let Some(holder) = at(3) {
                    variable.scope = holder.node.byte_range();
                }
            }
            _ => {}
        }
        self.variables.push(variable);
    }

    /// Records a method, under its name and number of parameters, or
    /// under its name alone when it takes a variable number.
    fn method(&mut self, node: Node<'tree>, frames: &[Frame<'tree>], source: &[u8]) {
        let Some(name) = node.child_by_field_name("name") else {
            return;
        };
        let name = text(name, source);
        let Some(arity) = node.child_by_field_name("parameters").and_then(arity) else {
            self.variadic.insert(name);
            return;
        };
        let key = (name, arity);
        let at = |levels: usize| {
            frames
                .len()
                .checked_sub(levels)
                .and_then(|index| frames.get(index))
        };
        let Some((parent, TypeContext::Body(owner))) = at(1).map(|frame| (frame, frame.context))
        else {
            // A call by this name, inside the body with no name, means
            // this method and not one of the same name around it.
            self.method_keys.insert(key, None);
            return;
        };
        // An enum's methods sit in a part of its body.
        let (members, declaration) = if parent.node.kind() == "enum_body_declarations" {
            (at(2).unwrap_or(parent), at(3))
        } else {
            (parent, at(2))
        };
        let has_superclass = declaration.is_none_or(|declaration| {
            let mut walker = declaration.node.walk();
            declaration
                .node
                .children(&mut walker)
                .any(|child| child.kind() == "superclass")
        });
        let index = MethodIndex(self.methods.len());
        self.methods.push(Method {
            is_fixed: ["static", "private", "final"]
                .iter()
                .any(|modifier| has_modifiers(node, &[modifier])),
            owner,
            members: members.node.byte_range(),
            has_superclass,
            body: node.child_by_field_name("body"),
        });
        self.method_keys
            .entry(key)
            .and_modify(|method| *method = None)
            .or_insert(Some(index));
    }

    fn other(&mut self, name: Node<'tree>, scope: Range<usize>, source: &[u8]) {
        if name.kind() != "identifier" {
            return;
        }
        self.variables.push(Variable {
            name: text(name, source),
            scope,
            kind: VariableKind::Other,
            declared: name,
            initializer: None,
            owner: None,
            declaration: None,
            is_string: false,
        });
    }

    /// Works out which variable, and which type, each of `uses` refers
    /// to, and which assignments change each local.
    ///
    /// One sweep through the file in order, keeping for each name the
    /// declarations whose scope is open; the innermost one is what the
    /// name means. Variables and types are kept apart, as Java keeps them.
    /// The work grows with the number of declarations and uses, not their
    /// product.
    pub(crate) fn resolve(self, uses: &[Node<'tree>], source: &[u8]) -> Resolved<'tree> {
        let assignment_uses = self.assignments.iter().map(|assignment| assignment.target);
        let all_uses: Vec<Node<'tree>> = uses.iter().copied().chain(assignment_uses).collect();

        let mut events: Vec<Event> = Vec::new();
        let variables = self.variables.iter().map(|variable| &variable.scope);
        let types = self.types.iter().map(|ty| &ty.scope);
        let declarations = (variables
            .enumerate()
            .map(|(index, scope)| (Space::Variable, index, scope)))
        .chain(
            types
                .enumerate()
                .map(|(index, scope)| (Space::Type, index, scope)),
        );
        for (space, index, scope) in declarations {
            if !scope.is_empty() {
                events.push(Event::open(scope.start, space, index));
                events.push(Event::close(scope.end, space, index));
            }
        }
        for (index, used) in all_uses.iter().enumerate() {
            events.push(Event::used(used.start_byte(), index));
        }
        // The sort is stable, so events of one kind at one place keep the
        // order of the file.
        events.sort_by_key(|event| (event.place, event.order));

        let mut variables = Open::new(self.variables.len());
        let mut types = Open::new(self.types.len());
        let mut meant: Vec<Option<usize>> = vec![None; all_uses.len()];
        let mut type_meanings = HashMap::new();
        for event in events {
            match event.what {
                What::Open(space, index) => {
                    if let Some(name) = self.name_of(space, index) {
                        match space {
                            Space::Variable => variables.open(name, index),
                            Space::Type => types.open(name, index),
                        }
                    }
                }
                What::Close(space, index) => {
                    if let Some(name) = self.name_of(space, index) {
                        match space {
                            Space::Variable => variables.close(name, index),
                            Space::Type => types.close(name, index),
                        }
                    }
                }
                What::Use(index) => {
                    if let (Some(used), Some(slot)) = (all_uses.get(index), meant.get_mut(index)) {
                        let name = text(*used, source);
                        *slot = variables.innermost(&name);
                        if index < uses.len()
                            && let Some(ty) = types.innermost(&name)
                        {
                            type_meanings.insert(used.id(), TypeIndex(ty));
                        }
                    }
                }
            }
        }

        let meant: Vec<Option<VariableIndex>> = meant
            .into_iter()
            .map(|variable| variable.map(VariableIndex))
            .collect();
        let (use_meanings, assignment_meanings) = meant.split_at(uses.len());
        let mut changes: HashMap<VariableIndex, Vec<AssignmentIndex>> = HashMap::new();
        for (assignment, variable) in assignment_meanings.iter().enumerate() {
            if let Some(variable) = variable {
                changes
                    .entry(*variable)
                    .or_default()
                    .push(AssignmentIndex(assignment));
            }
        }
        let meanings = uses
            .iter()
            .zip(use_meanings)
            .filter_map(|(used, variable)| variable.map(|variable| (used.id(), variable)))
            .collect();
        Resolved {
            names: self,
            meanings,
            type_meanings,
            assigned: assignment_meanings.to_vec(),
            changes,
        }
    }

    /// The name of a declaration, unless it has none.
    fn name_of(&self, space: Space, index: usize) -> Option<&str> {
        let name = match space {
            Space::Variable => self.variables.get(index)?.name.as_str(),
            Space::Type => self.types.get(index)?.name.as_str(),
        };
        (!name.is_empty()).then_some(name)
    }
}

/// The two kinds of name Java keeps apart: a variable and a type may
/// share one.
#[derive(Debug, Clone, Copy)]
enum Space {
    Variable,
    Type,
}

/// What happens at one place in the sweep of [`Names::resolve`].
#[derive(Debug, Clone, Copy)]
enum What {
    Open(Space, usize),
    Close(Space, usize),
    Use(usize),
}

/// One step of the sweep, with the key it is sorted by.
///
/// At one place, scopes that end there close first, then those that
/// start there open, then uses are looked up.
#[derive(Debug, Clone, Copy)]
struct Event {
    place: usize,
    order: u8,
    what: What,
}

impl Event {
    fn close(place: usize, space: Space, index: usize) -> Self {
        Self {
            place,
            order: 0,
            what: What::Close(space, index),
        }
    }

    fn open(place: usize, space: Space, index: usize) -> Self {
        Self {
            place,
            order: 1,
            what: What::Open(space, index),
        }
    }

    fn used(place: usize, index: usize) -> Self {
        Self {
            place,
            order: 2,
            what: What::Use(index),
        }
    }
}

/// The declarations of one kind whose scope is open, for each name,
/// innermost last.
///
/// Scopes mostly nest, but not always: a pattern variable's runs to the
/// end of the block, past the statement it is written in. So a scope
/// that closes while a later one is open stays where it is, marked, and
/// leaves when it comes to the top. Each declaration is pushed and popped
/// once, whatever the order.
#[derive(Debug)]
struct Open<'names> {
    by_name: HashMap<&'names str, Vec<usize>>,
    /// Whether each declaration's scope has closed, by its index.
    closed: Vec<bool>,
}

impl<'names> Open<'names> {
    fn new(declarations: usize) -> Self {
        Self {
            by_name: HashMap::new(),
            closed: vec![false; declarations],
        }
    }

    fn open(&mut self, name: &'names str, index: usize) {
        self.by_name.entry(name).or_default().push(index);
    }

    fn close(&mut self, name: &str, index: usize) {
        if let Some(closed) = self.closed.get_mut(index) {
            *closed = true;
        }
        let Some(stack) = self.by_name.get_mut(name) else {
            return;
        };
        // The top of a stack is always open: this is the only place a
        // scope closes, and it clears every closed one from the top.
        while let Some(&top) = stack.last() {
            if self.closed.get(top).copied().unwrap_or(true) {
                stack.pop();
            } else {
                break;
            }
        }
    }

    /// The innermost open declaration of `name`.
    fn innermost(&self, name: &str) -> Option<usize> {
        self.by_name
            .get(name)
            .and_then(|stack| stack.last().copied())
    }
}

/// The declarations of one file, and what the uses that matter refer to.
#[derive(Debug)]
pub(crate) struct Resolved<'tree> {
    names: Names<'tree>,
    /// The variable each resolved use refers to, by the use's node id.
    meanings: HashMap<usize, VariableIndex>,
    /// The type each resolved use names, by the use's node id: what a
    /// path such as `Crypto.NAME` starts from.
    type_meanings: HashMap<usize, TypeIndex>,
    /// The variable each assignment changes, in the order of the assignments.
    assigned: Vec<Option<VariableIndex>>,
    /// The assignments that change each variable.
    changes: HashMap<VariableIndex, Vec<AssignmentIndex>>,
}

impl<'tree> Resolved<'tree> {
    /// The variable the identifier `used` refers to, when the file declares it.
    pub(crate) fn variable(&self, used: Node<'_>) -> Option<VariableIndex> {
        self.meanings.get(&used.id()).copied()
    }

    /// What the file declares as `variable`.
    pub(crate) fn declared(&self, variable: VariableIndex) -> Option<&Variable<'tree>> {
        self.names.variables.get(variable.0)
    }

    /// Every variable the file declares, in the order of the file.
    pub(crate) fn variables(&self) -> impl Iterator<Item = (VariableIndex, &Variable<'tree>)> {
        self.names
            .variables
            .iter()
            .enumerate()
            .map(|(index, variable)| (VariableIndex(index), variable))
    }

    /// The value `variable` holds where `used` reads it, when
    /// [`Self::values`] finds exactly one.
    pub(crate) fn value(&self, variable: VariableIndex, used: Node<'_>) -> Option<Node<'tree>> {
        match self.values(variable, used)?.as_slice() {
            [only] => Some(*only),
            _ => None,
        }
    }

    /// The values `variable` can hold where `used` reads it: a constant's
    /// one value, or each value a local is given before that place that no
    /// later assignment replaces (see [`Overwrite`]).
    ///
    /// `None` when they are not all known: for a parameter or a field that
    /// can change, a local changed by `+=` or `++`, one also given a value
    /// at or after that place, which a loop can bring back to it, or one
    /// given too many. Also `None` when a value is given in another branch
    /// of an `if`, or another group of a `switch`, than the one that reads
    /// it: it reaches the read only by a loop, if at all.
    pub(crate) fn values(
        &self,
        variable: VariableIndex,
        used: Node<'_>,
    ) -> Option<Vec<Node<'tree>>> {
        let place = used.start_byte();
        let declared = self.declared(variable)?;
        match declared.kind {
            VariableKind::Constant => declared.initializer.map(|value| vec![value]),
            VariableKind::Other => None,
            VariableKind::Local => {
                let changes = self.changes.get(&variable).map_or(&[][..], Vec::as_slice);
                let places = changes
                    .len()
                    .saturating_add(usize::from(declared.initializer.is_some()));
                if places > MAX_DEFINITIONS {
                    return None;
                }
                let mut given = Vec::with_capacity(places);
                if let Some(value) = declared.initializer {
                    given.push(Given {
                        value,
                        range: value.byte_range(),
                        overwrite: None,
                    });
                }
                for index in changes {
                    let assignment = self.names.assignments.get(index.0)?;
                    if assignment.end > place {
                        return None;
                    }
                    given.push(Given {
                        value: assignment.value?,
                        range: assignment.target.start_byte()..assignment.end,
                        overwrite: assignment.overwrite,
                    });
                }
                let values: Vec<Node<'tree>> = given
                    .iter()
                    .filter(|earlier| {
                        !given.iter().any(|later| {
                            later
                                .overwrite
                                .is_some_and(|overwrite| overwrite.replaces(&earlier.range))
                        })
                    })
                    .map(|given| given.value)
                    .collect();
                let around = Ancestors::of(used)?;
                for value in &values {
                    if !around.reached_from(*value)? {
                        return None;
                    }
                }
                (!values.is_empty()).then_some(values)
            }
        }
    }

    /// The method of this file that the call `call` runs, when that is
    /// sure: one method of its name and number of arguments, with a body,
    /// which no subclass can replace, called on its type's name, or by its
    /// name alone or on `this` directly in its type's body, outside any
    /// class nested there. It is not sure when a method of that name takes
    /// a variable number of arguments, or when the call passes arguments
    /// and the method's type extends a class.
    pub(crate) fn own_method(&self, call: Node<'_>, source: &[u8]) -> Option<&Method<'tree>> {
        let name = text(call.child_by_field_name("name")?, source);
        if self.names.variadic.contains(&name) {
            return None;
        }
        let arguments = call.child_by_field_name("arguments")?;
        let mut walker = arguments.walk();
        let count = arguments
            .named_children(&mut walker)
            .filter(|node| !node.is_extra())
            .count();
        let index = (*self.names.method_keys.get(&(name, count))?)?;
        let method = self.names.methods.get(index.0)?;
        // With no arguments there are no types to tell two methods apart,
        // so an inherited one could not stand beside this one.
        if method.has_superclass && count > 0 {
            return None;
        }
        let in_own_body = || self.innermost_body(call.start_byte()) == Some(&method.members);
        let reaches = match call.child_by_field_name("object") {
            None => in_own_body(),
            Some(object) if object.kind() == "this" => in_own_body(),
            // A variable of the type's name would be what it means.
            Some(object) if object.kind() == "identifier" => {
                !self.meanings.contains_key(&object.id())
                    && self.type_meanings.get(&object.id()) == Some(&method.owner)
            }
            Some(_) => false,
        };
        // What a method with no body returns is not written here.
        (method.is_fixed && method.body.is_some() && reaches).then_some(method)
    }

    /// The innermost type body around `place`. Bodies nest, so it is the
    /// one around it that starts last.
    fn innermost_body(&self, place: usize) -> Option<&Range<usize>> {
        self.names
            .bodies
            .iter()
            .filter(|body| body.contains(&place))
            .max_by_key(|body| body.start)
    }

    /// The local `value` is the one value of, when it is given to one.
    ///
    /// `KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC")` gives
    /// `kpg`, as does a declaration followed by one assignment. A local
    /// that is given any other value too gives `None`: which object it
    /// holds at a later call is not known.
    pub(crate) fn holder(&self, value: Node<'_>) -> Option<VariableIndex> {
        let variable = if let Some(&variable) = self.names.declared_by.get(&value.id()) {
            variable
        } else {
            let assignment = self.names.assigned_by.get(&value.id())?;
            (*self.assigned.get(assignment.0)?)?
        };
        let declared = self.declared(variable)?;
        let changes = self.changes.get(&variable).map_or(0, Vec::len);
        let assigned = changes.saturating_add(usize::from(declared.initializer.is_some()));
        (declared.kind == VariableKind::Local && assigned == 1).then_some(variable)
    }

    /// The constant `Type.FIELD` names, with `first` the use of the first
    /// type name and `types` all the type names written before the field,
    /// outermost first: `["Outer", "Inner"]`.
    ///
    /// The first name must mean a type of this file where it is written,
    /// as a simple type name does in Java; each later one is a member of
    /// the type before it.
    pub(crate) fn constant_at_path(
        &self,
        first: Node<'_>,
        types: &[String],
        field: &str,
    ) -> Option<VariableIndex> {
        if types.len() > MAX_PATH_TYPES {
            return None;
        }
        let mut owner = *self.type_meanings.get(&first.id())?;
        for name in types.iter().skip(1) {
            owner = (*self.names.members.get(&(owner, name.clone()))?)?;
        }
        let variable = *self.names.fields.get(&(owner, field.to_owned()))?;
        let declared = self.declared(variable)?;
        (declared.kind == VariableKind::Constant).then_some(variable)
    }

    /// How reports name a field: `Crypto.TRANSFORMATION`, or
    /// `Outer.Inner.NAME` when nested. `None` for a field of a type with
    /// no name, such as an anonymous class.
    pub(crate) fn field_symbol(&self, variable: VariableIndex) -> Option<String> {
        let declared = self.declared(variable)?;
        let mut current = Some(declared.owner?);
        let mut parts = vec![declared.name.as_str()];
        while let Some(index) = current {
            let ty = self.names.types.get(index.0)?;
            if parts.len() > MAX_SYMBOL_TYPES {
                parts.push("…");
                break;
            }
            parts.push(&ty.name);
            current = ty.parent;
        }
        parts.reverse();
        Some(parts.join("."))
    }
}

fn is_type_declaration(kind: &str) -> bool {
    matches!(
        kind,
        "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration"
    )
}

/// Whether `kind` is the body of a type, where its members are declared.
fn is_type_body(kind: &str) -> bool {
    matches!(
        kind,
        "class_body" | "interface_body" | "enum_body" | "annotation_type_body"
    )
}

fn is_block_like(kind: &str) -> bool {
    matches!(
        kind,
        "block"
            | "constructor_body"
            | "switch_block"
            | "class_body"
            | "interface_body"
            | "enum_body"
            | "annotation_type_body"
            | "program"
    )
}

/// The nodes around a read, by id, to find where a value given elsewhere
/// meets it.
struct Ancestors(HashSet<usize>);

impl Ancestors {
    /// The nodes around `used`, itself included; `None` when it is nested
    /// too deep to read.
    fn of(used: Node<'_>) -> Option<Self> {
        let mut around = HashSet::new();
        let mut current = Some(used);
        for _ in 0..MAX_ANCESTORS {
            let Some(node) = current else {
                return Some(Self(around));
            };
            around.insert(node.id());
            current = node.parent();
        }
        None
    }

    /// Whether a value given at `given` reaches the read other than by a
    /// loop: the innermost node around both is not an `if` or a `switch`,
    /// whose branches the two would sit in. `None` when `given` is nested
    /// too deep to tell.
    fn reached_from(&self, given: Node<'_>) -> Option<bool> {
        let mut current = given.parent();
        for _ in 0..MAX_ANCESTORS {
            let node = current?;
            if self.0.contains(&node.id()) {
                return Some(!matches!(node.kind(), "if_statement" | "switch_block"));
            }
            current = node.parent();
        }
        None
    }
}

/// Where an assignment whose ancestors, innermost last, are `frames`
/// replaces the values given before it, when it does.
fn overwrite<'tree>(frames: &[Frame<'tree>]) -> Option<Overwrite<'tree>> {
    let mut up = frames.iter().rev();
    let statement = up
        .next()
        .filter(|frame| frame.node.kind() == "expression_statement")?
        .node;
    let block = up
        .next()
        .filter(|frame| {
            matches!(
                frame.node.kind(),
                "block" | "constructor_body" | "switch_block_statement_group"
            )
        })?
        .node;
    let mut up = up.peekable();
    let groups = up
        .peek()
        .filter(|_| block.kind() == "switch_block_statement_group")
        .map(|frame| frame.node);
    for frame in up {
        match frame.node.kind() {
            "try_statement" | "try_with_resources_statement" => return None,
            // A `try` around these does not catch what their code throws
            // where it runs.
            "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "lambda_expression"
            | "class_body" => break,
            _ => {}
        }
    }
    Some(Overwrite {
        statement,
        block,
        groups,
    })
}

/// Whether the code of `block` between `from` and `to` can jump past
/// `to`: by a `break` or `continue` whose loop or `switch` is not in that
/// code, by a labeled one, or by such a `yield`. Code at or after `to` is
/// not looked at. Code too long to look through is taken to jump.
fn jumps_out(block: Node<'_>, from: usize, to: usize) -> bool {
    let mut walker = block.walk();
    let mut pending: Vec<(Node<'_>, usize, usize)> = block
        .named_children(&mut walker)
        .filter(|child| child.end_byte() > from && child.start_byte() < to)
        .map(|child| (child, 0, 0))
        .collect();
    let mut looked = 0_usize;
    while let Some((node, loops, switches)) = pending.pop() {
        looked = looked.saturating_add(1);
        if looked > MAX_JUMP_SEARCH {
            return true;
        }
        let jumps = match node.kind() {
            "break_statement" => is_labeled(node) || (loops == 0 && switches == 0),
            "continue_statement" => is_labeled(node) || loops == 0,
            "yield_statement" => switches == 0,
            _ => false,
        };
        if jumps {
            return true;
        }
        let (loops, switches) = match node.kind() {
            // A jump inside these leaves only them.
            "lambda_expression" | "class_body" => continue,
            "for_statement" | "enhanced_for_statement" | "while_statement" | "do_statement" => {
                (loops.saturating_add(1), switches)
            }
            "switch_expression" => (loops, switches.saturating_add(1)),
            _ => (loops, switches),
        };
        let mut walker = node.walk();
        pending.extend(
            node.named_children(&mut walker)
                .filter(|child| child.start_byte() < to)
                .map(|child| (child, loops, switches)),
        );
    }
    false
}

/// Whether a `break` or `continue` names a label.
fn is_labeled(jump: Node<'_>) -> bool {
    let mut walker = jump.walk();
    jump.named_children(&mut walker)
        .any(|child| child.kind() == "identifier")
}

/// The number of parameters a method's `formal_parameters` declare;
/// `None` when it takes a variable number.
fn arity(parameters: Node<'_>) -> Option<usize> {
    let mut walker = parameters.walk();
    let mut count = 0_usize;
    for parameter in parameters.named_children(&mut walker) {
        match parameter.kind() {
            "formal_parameter" => count = count.saturating_add(1),
            "spread_parameter" => return None,
            _ => {}
        }
    }
    Some(count)
}

/// What `node` holds once the parentheses around it are taken off.
///
/// Each step goes one node down, so the work is bounded by the size of
/// the tree under `node`.
fn unparenthesized(node: Node<'_>) -> Node<'_> {
    let mut current = node;
    while current.kind() == "parenthesized_expression" {
        let mut walker = current.walk();
        let inner = current
            .named_children(&mut walker)
            .find(|child| !child.is_extra());
        match inner {
            Some(inner) => current = inner,
            None => break,
        }
    }
    current
}

/// Whether the declaration `node` carries each of `wanted` among its modifiers.
fn has_modifiers(node: Node<'_>, wanted: &[&str]) -> bool {
    let mut walker = node.walk();
    let Some(modifiers) = node
        .children(&mut walker)
        .find(|child| child.kind() == "modifiers")
    else {
        return false;
    };
    let mut walker = modifiers.walk();
    let present: Vec<&str> = modifiers
        .children(&mut walker)
        .map(|modifier| modifier.kind())
        .collect();
    wanted.iter().all(|modifier| present.contains(modifier))
}

/// The source text of `node`; bytes that are not UTF-8 become U+FFFD.
fn text(node: Node<'_>, source: &[u8]) -> String {
    String::from_utf8_lossy(source.get(node.byte_range()).unwrap_or_default()).into_owned()
}

/// A dotted name without the white space Java allows around its dots.
pub(crate) fn qualified_name(node: Node<'_>, source: &[u8]) -> String {
    text(node, source)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}
