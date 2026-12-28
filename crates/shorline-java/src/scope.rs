//! What names mean in one file: the types, constants and variables it
//! declares, and which declaration a name refers to at a place.
//!
//! Java's rules are followed as far as one file shows them. A name refers
//! to the nearest declaration around it: a local or a parameter hides a
//! field, and a nested type's field hides an outer one.
//!
//! What a type inherits and what other files declare is not looked at here.
//! Where that matters, as for a name an argument is read from, the search in
//! [`crate::search`] starts from what is found here and adds the rest. What
//! it needs of the file is gathered here too, as [`Declarations`].
//!
//! Which variable an assignment changes is told from this file's scopes
//! alone. In a nested type that inherits a field, an assignment to it by a
//! name that a type around it declares too is taken to change the outer one.

mod again;
mod asks;
mod callers;
mod enums;
mod flow;
mod kinds;
mod picks;
mod shared;

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::iter;
use std::ops::Range;

use tree_sitter::Node;

use crate::analyzer::{MAX_VALUE_NODES, last_type_name, literal_text, scoped_parts, unwrapped};
use crate::declarations::{
    Arity, BodyIndex, Declarations, Field, FieldValue, Home, Inheritable, TypeBody,
};
use crate::search::{Answer, Nearest, Search, Sources};
use again::Repeats;
use callers::{Calls, Known, argument_count, parameter_types};
use enums::EnumDecl;
pub(crate) use enums::{PassedFor, Passing};

/// The most type names before the field in a path such as
/// `Outer.Inner.FIELD`. Real paths are short; the bound keeps the work
/// for one path small.
pub(crate) const MAX_PATH_TYPES: usize = 8;

/// The most levels of the syntax tree a type's name may take, as
/// `a.b.Outer<T>.Inner` does. The same bound for the same reason.
const MAX_TYPE_STEPS: usize = 32;

/// The most enclosing type names a constant's symbol shows.
const MAX_SYMBOL_TYPES: usize = 8;

/// The most values a local may be given before it is not read at all.
/// Real code gives a name a few; past this, each value would cost a check
/// against every later assignment for little gain.
pub(crate) const MAX_DEFINITIONS: usize = 32;

/// The most levels from the root of the tree down to a read, and from where
/// a value meets the read down to the value. Real code nests far less; code
/// nested deeper is not read.
pub(crate) const MAX_ANCESTORS: usize = 512;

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
    /// Where its declaration starts.
    place: usize,
    /// The type it is a member of. A top-level type and a type declared
    /// inside a method are members of none.
    parent: Option<TypeIndex>,
    /// The innermost type body around it, also that of a class with no name.
    around: Option<BodyIndex>,
    /// Where its simple name means this type: the whole file for a
    /// top-level type, the body it is a member of, or for a local type
    /// the rest of the block or `case` group around it.
    scope: Range<usize>,
}

/// A class with no name: an anonymous one, or that of an enum's constant.
#[derive(Debug)]
struct Unnamed<'tree> {
    /// The `new` or the constant that it is written with.
    made: Node<'tree>,
    /// Its members.
    body: Node<'tree>,
    /// The innermost type body around it.
    around: Option<BodyIndex>,
}

/// What a variable is, as far as its value goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VariableKind {
    /// A `static final` field, or a field of an interface: its value is
    /// what it is declared with.
    Constant,
    /// A local variable.
    Local,
    /// A parameter of a method or a constructor with a body. It comes in
    /// with a value not known here, and then changes as a local does.
    Parameter,
    /// Any other field of a type with a name. Its values are what it is
    /// declared with and what the file assigns it, wherever that is.
    Field,
    /// Anything else whose value is not known here: a parameter of a
    /// lambda or a record, a field of an anonymous class, an enum
    /// constant, a pattern variable.
    Other,
}

/// A variable the file declares.
#[derive(Debug)]
pub(crate) struct Variable<'tree> {
    pub(crate) name: String,
    /// Where the name means this variable.
    pub(crate) scope: Range<usize>,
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
    /// For a parameter, the body of its method or constructor, where its
    /// value comes in.
    entry: Option<Node<'tree>>,
    /// For a field, where it can be assigned.
    assigned: Assigned,
    /// For a field, whether it is `static`.
    is_static: bool,
}

impl Variable<'_> {
    /// Whether it is a field of an anonymous class that code can change.
    fn is_in_anonymous(&self) -> bool {
        self.kind == VariableKind::Other && self.declaration.is_some()
    }
}

/// A change to a variable named by a plain identifier, or to a field
/// named through `this`.
#[derive(Debug)]
struct Assignment<'tree> {
    /// The name assigned to: the identifier, or the field after the dot.
    target: Node<'tree>,
    /// How the name is written.
    written: Written<'tree>,
    /// The value assigned with `=`; `None` for `+=` and the like, and for `++`.
    value: Option<Node<'tree>>,
    /// What `+=` and the like add; `None` for the others.
    added: Option<Node<'tree>>,
    /// Whether the value may read what it assigns: there is none to read,
    /// it is too long to look through, or it holds `this.name` or a name
    /// that means what it assigns.
    reads_itself: bool,
    /// Whether it moves on what it assigns, once that is asked: see
    /// [`Resolved::moves_on`].
    moves_on: OnceCell<bool>,
    end: usize,
    /// Where it replaces the values given before it, when it does.
    overwrite: Option<Overwrite<'tree>>,
}

/// The assignments that change each variable, given what each assignment
/// changes, in order.
fn changes_of(assigned: &[Option<VariableIndex>]) -> HashMap<VariableIndex, Vec<AssignmentIndex>> {
    let mut changes: HashMap<VariableIndex, Vec<AssignmentIndex>> = HashMap::new();
    for (assignment, variable) in assigned.iter().enumerate() {
        if let Some(variable) = variable {
            changes
                .entry(*variable)
                .or_default()
                .push(AssignmentIndex(assignment));
        }
    }
    changes
}

/// A path of plain names in an assignment, with the assignment and the
/// path's first name.
type PathUse<'tree> = (AssignmentIndex, Node<'tree>, Node<'tree>);

/// How an assignment names what it changes.
#[derive(Debug, Clone, Copy)]
enum Written<'tree> {
    /// A plain name, which means what scope says.
    Plain,
    /// `this.name`, which means a field of the innermost class around it,
    /// whatever a local of that name says.
    This,
    /// A path of type names, `Type.NAME`, which means a `static` field of
    /// that type when the first name means a type of this file there.
    Path(Node<'tree>),
}

/// An assignment written as a statement of its own, directly in a block or
/// a `case` group.
///
/// A read later in that block comes only through it, so it sees no value
/// given before it, wherever that was given.
///
/// For a read elsewhere, a value given earlier in that block is gone once
/// it runs, unless the code between the two can jump past it: a `break`,
/// `continue` or `yield` that leaves that code. In a `case` group, so is a
/// value given in an earlier group that falls into this one. Inside the
/// body of a `try`, an exception thrown between the two can reach a
/// `catch` and the code after the `try`, which then sees the earlier
/// value; so there it replaces values only for a read in that same body,
/// which such an exception skips.
#[derive(Debug, Clone, Copy)]
struct Overwrite<'tree> {
    statement: Node<'tree>,
    block: Node<'tree>,
    /// The groups of the `switch`, when `block` is one of them.
    groups: Option<Node<'tree>>,
    /// The body of the innermost `try` around it, in the same method.
    try_body: Option<Node<'tree>>,
}

impl Overwrite<'_> {
    /// Whether a value given over `earlier` is gone, for a read at `place`,
    /// once this runs.
    fn replaces(&self, earlier: &Range<usize>, place: usize) -> bool {
        let start = self.statement.start_byte();
        if earlier.end > start {
            return false;
        }
        if place >= self.statement.end_byte() && self.block.byte_range().contains(&place) {
            return true;
        }
        if self
            .try_body
            .is_some_and(|body| !body.byte_range().contains(&place))
        {
            return false;
        }
        let falls_to = |around: Node<'_>| {
            around.start_byte() <= earlier.start
                && earlier.end <= start
                && !jumps_out(around, earlier.start, start)
        };
        falls_to(self.block) || self.groups.is_some_and(falls_to)
    }

    /// Whether it runs whenever its block does, whatever reads the
    /// variable after it: no `try` is around it, and nothing between the
    /// start of the block and it can jump past it or return.
    fn always_runs(&self) -> bool {
        let (start, before) = (self.block.start_byte(), self.statement.start_byte());
        self.try_body.is_none()
            && !jumps_out(self.block, start, before)
            && !returns_before(self.block, before)
    }
}

/// Code that sets up an object or a class.
#[derive(Debug, Clone, Copy)]
enum Setup<'tree> {
    /// A field's initializer or an initializer block, `static` or not.
    Initializer { is_static: bool },
    /// A constructor that does not call `this(…)`.
    Constructor(Node<'tree>),
}

/// The values a variable can hold where it is read.
#[derive(Debug, Default)]
pub(crate) struct Reading<'tree> {
    /// What the code gives it, in the order of the file.
    pub(crate) values: Vec<Node<'tree>>,
    /// Whether it can also hold a value given where this file does not
    /// show: what a parameter comes in with, or what code in another file
    /// assigns a field.
    pub(crate) is_open: bool,
}

/// A value a local or a parameter is given, and the code that gives it.
#[derive(Debug)]
struct Given<'tree> {
    /// `None` for what a parameter comes in with.
    value: Option<Node<'tree>>,
    range: Range<usize>,
    overwrite: Option<Overwrite<'tree>>,
}

/// A method the file declares in a named type, with a fixed number of
/// parameters.
#[derive(Debug)]
pub(crate) struct Method<'tree> {
    name: String,
    parameters: Node<'tree>,
    /// How many of those there are.
    arity: usize,
    is_private: bool,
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
    /// That body, by its place among those of the file.
    home: BodyIndex,
    /// Whether that type names a class it extends. It may inherit from it
    /// a method of this name with as many parameters, of other types,
    /// which a call with arguments can mean instead. So may a type from an
    /// interface, which is not looked at.
    has_superclass: bool,
    /// The type it is declared to return.
    returned: Option<Node<'tree>>,
    /// `None` for a method with no body, such as a `native` one.
    body: Option<Node<'tree>>,
    /// Whether a call of it could mean one that its type inherits, once
    /// that was asked.
    may_be_another: OnceCell<bool>,
}

impl Variable<'_> {
    /// For a parameter, the node id of the body of its method or constructor.
    pub(crate) fn entry_id(&self) -> Option<usize> {
        self.entry.map(|entry| entry.id())
    }
}

impl<'tree> Method<'tree> {
    /// The node id of its body.
    pub(crate) fn body_id(&self) -> Option<usize> {
        self.body.map(|body| body.id())
    }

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
    /// The innermost type body around this node, itself included.
    body: Option<BodyIndex>,
    /// The innermost block-like node around this one, itself included.
    block: Option<Node<'tree>>,
    /// Whether this node is inside a part of the file that did not parse,
    /// or is one.
    in_error: bool,
}

/// The declarations of one file, gathered during the walk.
#[derive(Debug, Default)]
pub(crate) struct Names<'tree> {
    /// The whole file.
    root: Option<Node<'tree>>,
    types: Vec<TypeDecl>,
    /// What the search over the files of the tree needs of this one.
    declarations: Declarations,
    /// Member types by the type they belong to and their name; `None`
    /// where the file declares two of one name there.
    members: HashMap<(TypeIndex, String), Option<TypeIndex>>,
    variables: Vec<Variable<'tree>>,
    /// Fields by the type they belong to and their name.
    fields: HashMap<(TypeIndex, String), VariableIndex>,
    /// What each record is made of, by where the record ends, which is where
    /// its body does, and by name.
    components: HashMap<(usize, String), VariableIndex>,
    assignments: Vec<Assignment<'tree>>,
    /// The local each declared value is assigned to, by the value's node id.
    declared_by: HashMap<usize, VariableIndex>,
    /// The assignment each assigned value comes from, by the value's node id.
    assigned_by: HashMap<usize, AssignmentIndex>,
    /// What each field declaration says of its fields, by its node id.
    field_facts: HashMap<usize, FieldFacts>,
    methods: Vec<Method<'tree>>,
    /// Every type body, an anonymous class's too, with the type it is the
    /// body of when that has a name.
    bodies: Vec<(Range<usize>, Option<TypeIndex>)>,
    /// The classes with no name, by their bodies.
    unnamed: HashMap<BodyIndex, Unnamed<'tree>>,
    /// The names of the types that an anonymous class extends or implements.
    made_with_body: HashSet<String>,
    /// The constructors of each type with a name, without those that call
    /// another of their class to set up the object.
    constructors: Vec<(TypeIndex, Node<'tree>)>,
    /// Each plain name in an assignment's value that is the name it
    /// assigns, with that assignment.
    self_reads: Vec<(AssignmentIndex, Node<'tree>)>,
    /// Each path of plain names in an assignment's value that ends in the
    /// name it assigns, with that assignment.
    path_reads: Vec<(AssignmentIndex, Node<'tree>)>,
    /// The names of fields assigned through something other than `this`,
    /// such as `other.name = …`: which field that is is not worked out,
    /// so every field of such a name that is not `final` may hold a value
    /// not known here.
    assigned_elsewhere: HashSet<String>,
    /// Methods by name and number of parameters; `None` where the file
    /// declares two, or one in a body with no name, such as an anonymous
    /// class's.
    method_keys: HashMap<(String, usize), Option<MethodIndex>>,
    /// The names of the methods that take a variable number of arguments,
    /// wherever the file declares them. A call by such a name may run that
    /// method, whatever number of arguments it passes.
    variadic: HashSet<String>,
    /// The same names, each with the type that declares the method.
    variadic_in: HashSet<(TypeIndex, String)>,
    /// The constructors, and what may call them and the methods.
    calls: Calls<'tree>,
    /// The enums, by their bodies.
    enums: HashMap<BodyIndex, EnumDecl<'tree>>,
    /// Each constant of an enum with the body of its enum, by the node id
    /// of the `enum_constant`.
    constant_homes: HashMap<usize, (BodyIndex, Node<'tree>)>,
    /// The names of the enums and of their constants. A name that is not
    /// here needs no search to tell that it means neither.
    enum_words: HashSet<String>,
    /// The names of the type parameters, of types and of methods. Where one
    /// is in scope, it hides a type of that name.
    type_parameters: HashSet<String>,
    /// The code that can run again.
    repeats: Repeats,
}

/// What one field declaration says of every field it names.
#[derive(Debug, Clone, Copy)]
struct FieldFacts {
    /// Where the fields can be assigned.
    assigned: Assigned,
    /// Whether their type is `String`.
    is_string: bool,
    /// Whether they are `static`.
    is_static: bool,
    /// Whether they are `private`.
    is_private: bool,
}

/// Where the fields of one declaration can be assigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Assigned {
    /// Nowhere: they keep the value they are declared with, being
    /// `static final` or of an interface.
    Never,
    /// In the type they belong to only, as it is set up: they are `final`.
    SettingUp,
    /// In this file only: they are `private`.
    InFile,
    /// In other files too.
    Anywhere,
}

impl FieldFacts {
    fn read(declaration: Node<'_>, source: &[u8]) -> Self {
        // The grammar gives every field of an interface or an annotation
        // type, which is static and final whatever it says, a declaration
        // kind of its own.
        let is_private = has_modifiers(declaration, &["private"]);
        let assigned = if declaration.kind() == "constant_declaration"
            || has_modifiers(declaration, &["static", "final"])
        {
            Assigned::Never
        } else if has_modifiers(declaration, &["final"]) {
            Assigned::SettingUp
        } else if is_private {
            Assigned::InFile
        } else {
            Assigned::Anywhere
        };
        let is_string = declaration.child_by_field_name("type").is_some_and(|kind| {
            matches!(
                qualified_name(kind, source).as_str(),
                "String" | "java.lang.String"
            )
        });
        Self {
            assigned,
            is_string,
            is_static: has_modifiers(declaration, &["static"]),
            is_private,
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
                    place: node.start_byte(),
                    parent: member_of,
                    around: parent.and_then(|frame| frame.body),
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
        let body = if is_type_body(node.kind()) {
            Some(self.body(node, frames, source))
        } else {
            parent.and_then(|frame| frame.body)
        };
        Frame {
            node,
            context,
            body,
            block,
            in_error: node.is_error() || parent.is_some_and(|frame| frame.in_error),
        }
    }

    /// Records the type body `node`, with what its declaration says; `frames`
    /// are its ancestors.
    fn body(&mut self, node: Node<'tree>, frames: &[Frame<'tree>], source: &[u8]) -> BodyIndex {
        let declared = frames.last();
        let holder = frames
            .len()
            .checked_sub(2)
            .and_then(|index| frames.get(index));
        let mut body = TypeBody {
            range: node.byte_range(),
            around: declared.and_then(|frame| frame.body),
            ..TypeBody::default()
        };
        let Some(declared) = declared else {
            return self.declarations.add_body("", Home::Local, body);
        };
        body.supertypes = match holder.map(|frame| frame.context) {
            // The body of an enum constant extends the enum.
            Some(TypeContext::Body(of)) if declared.node.kind() == "enum_constant" => self
                .types
                .get(of.0)
                .map(|ty| vec![ty.name.as_str().into()])
                .into_iter()
                .collect(),
            _ => supertypes(declared.node, source),
        };
        body.has_unseen_supertype = is_made_on_object(declared.node);
        let TypeContext::Declaration(index) = declared.context else {
            return self.declarations.add_body("", Home::Local, body);
        };
        body.is_private = has_modifiers(declared.node, &["private"]);
        let (name, scope) = self.types.get(index.0).map_or((String::new(), 0..0), |ty| {
            (ty.name.clone(), ty.scope.clone())
        });
        body.scope = scope;
        let home = match holder.map(|frame| frame.node.kind()) {
            Some("program") => Home::Top,
            Some(kind) if is_type_body(kind) || kind == "enum_body_declarations" => Home::Member,
            _ => Home::Local,
        };
        self.declarations.add_body(&name, home, body)
    }

    /// What the file declares for the search over the files of the tree.
    pub(crate) fn take_declarations(&mut self) -> Declarations {
        std::mem::take(&mut self.declarations)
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
            let owner = match frames.last().map(|frame| frame.context) {
                Some(TypeContext::Declaration(owner)) => Some(owner),
                _ => None,
            };
            let declared = frames.last();
            if let Some(declared) = declared.filter(|_| owner.is_none()) {
                self.unnamed.insert(
                    BodyIndex(self.bodies.len()),
                    Unnamed {
                        made: declared.node,
                        body: node,
                        around: declared.body,
                    },
                );
            }
            self.bodies.push((node.byte_range(), owner));
            // Of what a body is in, only a `new` has a type.
            if let Some(ty) = declared.and_then(|frame| frame.node.child_by_field_name("type"))
                && let Some(name) = type_names(ty, source).and_then(|mut names| names.pop())
            {
                self.made_with_body.insert(name.into());
            }
        }
        self.site(node, frames);
        self.repeats
            .add(node, frames.last().map(|frame| frame.node.kind()));
        match node.kind() {
            "variable_declarator" => self.declarator(node, frames, source),
            "assignment_expression" | "update_expression" => self.change(node, frames, source),
            "method_declaration" => self.method(node, frames, source),
            "constructor_declaration" => self.constructor(node, frames, source),
            "type_parameter" => {
                let mut walker = node.walk();
                let name = node
                    .named_children(&mut walker)
                    .find(|child| child.kind() == "type_identifier");
                self.type_parameters
                    .extend(name.map(|name| text(name, source)));
            }
            // Code that does not parse, such as `(name, other) = "DES"`, may
            // change any variable it names, to a value not known.
            "identifier" if frames.last().is_some_and(|frame| frame.in_error) => {
                self.assignments.push(Assignment {
                    target: node,
                    written: Written::Plain,
                    value: None,
                    added: None,
                    reads_itself: true,
                    moves_on: OnceCell::from(true),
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
                let (Some(holder), Some(name)) = (up(2), node.child_by_field_name("name")) else {
                    return;
                };
                let entry = matches!(
                    holder.node.kind(),
                    "method_declaration" | "constructor_declaration"
                )
                .then(|| holder.node.child_by_field_name("body"))
                .flatten();
                let index = self.variables.len();
                self.component_of(holder.node, name, source);
                self.other(name, holder.node.byte_range(), source);
                if let (Some(entry), Some(variable)) = (entry, self.variables.get_mut(index)) {
                    variable.kind = VariableKind::Parameter;
                    variable.entry = Some(entry);
                }
            }
            // A catch parameter is in scope in its clause; an enum constant
            // in the enum's body.
            "catch_formal_parameter" | "enum_constant" => {
                if let (Some(name), Some(scope)) = (node.child_by_field_name("name"), range_of(1)) {
                    if node.kind() == "enum_constant"
                        && let Some(body) = up(1).and_then(|frame| frame.body)
                    {
                        let field = Field {
                            is_private: false,
                            value: FieldValue::Other,
                            variable: VariableIndex(self.variables.len()),
                        };
                        self.declarations
                            .add_field(body, &text(name, source), field);
                        self.enums.entry(body).or_default().add(node);
                        self.constant_homes.insert(node.id(), (body, node));
                        self.enum_words.insert(text(name, source));
                        if let Some(TypeContext::Body(of)) = up(1).map(|frame| frame.context)
                            && let Some(of) = self.types.get(of.0)
                        {
                            self.enum_words.insert(of.name.clone());
                        }
                    }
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

    /// Records a change to a variable named by a plain identifier, or to
    /// a field. `frames` are the ancestors of `node`.
    fn change(&mut self, node: Node<'tree>, frames: &[Frame<'tree>], source: &[u8]) {
        match node.kind() {
            "assignment_expression" => {
                let Some((target, written)) = node
                    .child_by_field_name("left")
                    .and_then(|left| self.target(left, source))
                else {
                    return;
                };
                let is_plain = node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "=");
                let right = node.child_by_field_name("right");
                let (value, added) = if is_plain {
                    (right, None)
                } else {
                    (None, right)
                };
                let index = AssignmentIndex(self.assignments.len());
                if let Some(value) = value {
                    self.assigned_by.insert(value.id(), index);
                }
                let name = text(target, source);
                let reads_itself = match value {
                    Some(value) => {
                        let found = same_names(value, &name, source);
                        self.self_reads
                            .extend(found.plain.into_iter().map(|used| (index, used)));
                        self.path_reads
                            .extend(found.paths.into_iter().map(|path| (index, path)));
                        found.surely
                    }
                    None => true,
                };
                self.assignments.push(Assignment {
                    target,
                    written,
                    value,
                    added,
                    reads_itself,
                    moves_on: OnceCell::new(),
                    end: node.end_byte(),
                    overwrite: value.and_then(|_| overwrite(frames)),
                });
            }
            "update_expression" => {
                // `bits++`, `++bits` and `(bits)++` all change `bits`.
                let mut walker = node.walk();
                let target = node
                    .named_children(&mut walker)
                    .find(|child| !child.is_extra())
                    .and_then(|target| self.target(target, source));
                if let Some((target, written)) = target {
                    self.assignments.push(Assignment {
                        target,
                        written,
                        value: None,
                        added: None,
                        reads_itself: true,
                        moves_on: OnceCell::new(),
                        end: node.end_byte(),
                        overwrite: None,
                    });
                }
            }
            _ => {}
        }
    }

    /// The name a change is made to, and whether it is written through
    /// `this`: a plain identifier, or the field of `this.name`. A field of
    /// another object, `other.name`, is noted by its name and gives `None`,
    /// as does anything else.
    fn target(
        &mut self,
        changed: Node<'tree>,
        source: &[u8],
    ) -> Option<(Node<'tree>, Written<'tree>)> {
        let changed = unparenthesized(changed);
        match changed.kind() {
            "identifier" => Some((changed, Written::Plain)),
            "field_access" => {
                let field = changed
                    .child_by_field_name("field")
                    .filter(|field| field.kind() == "identifier")?;
                if is_on_this(changed) {
                    Some((field, Written::This))
                } else if leftmost(changed).is_some() && path_parts(changed, source).is_some() {
                    // A path of names may be `Type.NAME`, or a variable's
                    // field; which one is told once names are resolved.
                    Some((field, Written::Path(changed)))
                } else {
                    self.assigned_elsewhere.insert(text(field, source));
                    None
                }
            }
            _ => None,
        }
    }

    /// Notes `name`, the parameter of `holder` declared next, when that is a
    /// record.
    fn component_of(&mut self, holder: Node<'tree>, name: Node<'tree>, source: &[u8]) {
        if holder.kind() == "record_declaration" {
            let index = VariableIndex(self.variables.len());
            self.components
                .insert((holder.end_byte(), text(name, source)), index);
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
            entry: None,
            assigned: Assigned::Never,
            is_static: false,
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
                if facts.assigned == Assigned::Never {
                    variable.kind = VariableKind::Constant;
                }
                variable.declaration = Some(parent.node);
                variable.is_string = facts.is_string;
                variable.assigned = facts.assigned;
                if let Some(owner) = parent.body {
                    let field = Field {
                        is_private: facts.is_private,
                        value: self.constant_value(facts, initializer, owner, source),
                        variable: VariableIndex(self.variables.len()),
                    };
                    self.declarations.add_field(owner, &variable.name, field);
                }
                if let TypeContext::Body(owner) =
                    at(2).map_or(TypeContext::None, |frame| frame.context)
                {
                    if facts.assigned != Assigned::Never {
                        variable.kind = VariableKind::Field;
                        variable.is_static = facts.is_static;
                    }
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

    /// What a field declared with `initializer` in the type body `owner`
    /// holds, as far as code of another file can rely on it: the text of a
    /// `static final String`, or the name of another constant.
    fn constant_value(
        &self,
        facts: FieldFacts,
        initializer: Option<Node<'tree>>,
        owner: BodyIndex,
        source: &[u8],
    ) -> FieldValue {
        let Some(value) = initializer
            .filter(|_| facts.assigned == Assigned::Never && facts.is_string)
            .map(unwrapped)
        else {
            return FieldValue::Other;
        };
        match value.kind() {
            "string_literal" => literal_text(value, source)
                .map_or(FieldValue::Other, |text| FieldValue::Text(text.into())),
            // A local around the type could be what the name means, and
            // only the scan of this file sees locals.
            "identifier" | "field_access"
                if self
                    .declarations
                    .body(owner)
                    .is_some_and(|body| body.is_reachable) =>
            {
                if value.kind() == "identifier" {
                    return FieldValue::Name(vec![text(value, source).into()]);
                }
                path_parts(value, source).map_or(FieldValue::Other, |(types, name)| {
                    FieldValue::Name(
                        types
                            .into_iter()
                            .chain(std::iter::once(name))
                            .map(Into::into)
                            .collect(),
                    )
                })
            }
            _ => FieldValue::Other,
        }
    }

    /// Records a method, under its name and number of parameters, or
    /// under its name alone when it takes a variable number.
    fn method(&mut self, node: Node<'tree>, frames: &[Frame<'tree>], source: &[u8]) {
        let Some(name) = node.child_by_field_name("name") else {
            return;
        };
        let name = text(name, source);
        let Some(parameters) = node.child_by_field_name("parameters") else {
            return;
        };
        let count = arity(parameters);
        let is_private = has_modifiers(node, &["private"]);
        // A type with no name has no subtype.
        if let Some(Frame {
            context: TypeContext::Body(_),
            body: Some(body),
            ..
        }) = frames.last()
            && !is_private
        {
            let types = parameter_types(parameters, source);
            let arity = count.map_or(Arity::Variable, |_| Arity::Fixed);
            self.declarations
                .add_method(*body, Inheritable::new(&name, &types, arity));
        }
        let Some(arity) = count else {
            if let Some(TypeContext::Body(owner)) = frames.last().map(|frame| frame.context) {
                self.variadic_in.insert((owner, name.clone()));
            }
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
        let Some((parent, TypeContext::Body(owner), Some(home))) =
            at(1).map(|frame| (frame, frame.context, frame.body))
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
        let body = node.child_by_field_name("body");
        self.calls.add_method(index, body);
        self.methods.push(Method {
            name: key.0.clone(),
            parameters,
            arity,
            is_private,
            is_fixed: is_private
                || ["static", "final"]
                    .iter()
                    .any(|modifier| has_modifiers(node, &[modifier])),
            owner,
            members: members.node.byte_range(),
            home,
            has_superclass,
            returned: node.child_by_field_name("type"),
            body,
            may_be_another: OnceCell::new(),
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
            entry: None,
            assigned: Assigned::Never,
            is_static: false,
        });
    }

    /// Works out which variable, and which type, each of `uses` refers
    /// to, and which assignments change each variable, written as a plain
    /// name, `this.name` or `Type.NAME`; and marks each assignment whose
    /// value reads what it changes.
    ///
    /// One sweep through the file in order, keeping for each name the
    /// declarations whose scope is open; the innermost one is what the
    /// name means. Variables and types are kept apart, as Java keeps them.
    /// The work grows with the number of declarations and uses, not their
    /// product.
    pub(crate) fn resolve(self, uses: &[Node<'tree>], source: &[u8]) -> Resolved<'tree> {
        // `this.name` is looked up in the class around it, not by scope.
        let assignment_uses: Vec<Node<'tree>> = self
            .assignments
            .iter()
            .filter(|assignment| matches!(assignment.written, Written::Plain))
            .map(|assignment| assignment.target)
            .collect();
        let (path_firsts, path_reads) = self.path_firsts();
        let all_uses: Vec<Node<'tree>> = uses
            .iter()
            .copied()
            .chain(assignment_uses.iter().copied())
            .chain(self.self_reads.iter().map(|(_, used)| *used))
            .chain(
                path_firsts
                    .iter()
                    .chain(&path_reads)
                    .map(|(_, _, first)| *first),
            )
            .collect();
        let paths_from = all_uses
            .len()
            .saturating_sub(path_firsts.len().saturating_add(path_reads.len()));

        // Uses before `paths_from` other than `uses` name variables only.
        let names_type = |index: usize| index < uses.len() || index >= paths_from;
        let (meant, type_meanings) = self.by_scope(&all_uses, names_type, source);
        let meant: Vec<Option<VariableIndex>> = meant
            .into_iter()
            .map(|variable| variable.map(VariableIndex))
            .collect();
        let (use_meanings, rest) = meant.split_at(uses.len());
        let (by_scope, rest) = rest.split_at(assignment_uses.len().min(rest.len()));
        let (self_read_meanings, rest) = rest.split_at(self.self_reads.len().min(rest.len()));
        let (path_meanings, path_read_meanings) = rest.split_at(path_firsts.len().min(rest.len()));
        let (assignment_meanings, assigned_elsewhere) = self.assigned(by_scope, source);
        let changes = changes_of(&assignment_meanings);
        let meanings = uses
            .iter()
            .zip(use_meanings)
            .filter_map(|(used, variable)| variable.map(|variable| (used.id(), variable)))
            .collect();
        let mut names = self;
        names.assigned_elsewhere.extend(assigned_elsewhere);
        names.repeats.nest();
        let mut resolved = Resolved {
            names,
            meanings,
            type_meanings,
            assigned: assignment_meanings,
            changes,
            moved_on: OnceCell::new(),
            known: Known::default(),
            made: enums::Known::default(),
            picks: picks::Known::default(),
            kinds: kinds::Known::default(),
            shared: shared::Known::default(),
        };
        resolved.assign_paths(&path_firsts, path_meanings, source);
        // Once every assignment to a path is told what it changes.
        resolved
            .names
            .mark_self_reads(self_read_meanings, &resolved.assigned);
        resolved.mark_path_reads(&path_reads, path_read_meanings, source);
        resolved
    }

    /// What each of `uses` means by scope, as a variable, in order; and the
    /// type each names, by the use's node id, for the uses whose places in
    /// `uses` `names_type` takes.
    fn by_scope(
        &self,
        uses: &[Node<'tree>],
        names_type: impl Fn(usize) -> bool,
        source: &[u8],
    ) -> (Vec<Option<usize>>, HashMap<usize, TypeIndex>) {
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
        for (index, used) in uses.iter().enumerate() {
            events.push(Event::used(used.start_byte(), index));
        }
        // The sort is stable, so events of one kind at one place keep the
        // order of the file.
        events.sort_by_key(|event| (event.place, event.order));

        let mut variables = Open::new(self.variables.len());
        let mut types = Open::new(self.types.len());
        let mut meant: Vec<Option<usize>> = vec![None; uses.len()];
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
                    if let (Some(used), Some(slot)) = (uses.get(index), meant.get_mut(index)) {
                        let name = text(*used, source);
                        *slot = variables.innermost(&name);
                        if names_type(index)
                            && let Some(ty) = types.innermost(&name)
                        {
                            type_meanings.insert(used.id(), TypeIndex(ty));
                        }
                    }
                }
            }
        }
        (meant, type_meanings)
    }

    /// Each assignment to a path, with the path and its first name, which
    /// may mean a type; then each path read in an assignment's value that
    /// may be what it assigns, with that assignment.
    fn path_firsts(&self) -> (Vec<PathUse<'tree>>, Vec<PathUse<'tree>>) {
        let assigned = self
            .assignments
            .iter()
            .enumerate()
            .filter_map(|(index, assignment)| match assignment.written {
                Written::Path(path) => Some((AssignmentIndex(index), path)),
                Written::Plain | Written::This => None,
            });
        let with_first = |(index, path): (AssignmentIndex, Node<'tree>)| {
            leftmost(path).map(|first| (index, path, first))
        };
        (
            assigned.filter_map(with_first).collect(),
            self.path_reads
                .iter()
                .copied()
                .filter_map(with_first)
                .collect(),
        )
    }

    /// Marks each assignment with a plain name in its value that means
    /// what it assigns, given what those names mean, in the order of
    /// `self_reads`, and what each assignment changes.
    fn mark_self_reads(
        &mut self,
        meanings: &[Option<VariableIndex>],
        assigned: &[Option<VariableIndex>],
    ) {
        for ((index, _), meaning) in self.self_reads.iter().zip(meanings) {
            let changes = assigned.get(index.0).copied().flatten();
            if let Some(assignment) = self.assignments.get_mut(index.0)
                && meaning.is_some()
                && *meaning == changes
            {
                assignment.reads_itself = true;
            }
        }
    }

    /// The variable each assignment changes, given what the assignments
    /// not written through `this` mean by scope, in order; and the names
    /// of the fields written `this.name` that the class around them does
    /// not declare.
    fn assigned(
        &self,
        by_scope: &[Option<VariableIndex>],
        source: &[u8],
    ) -> (Vec<Option<VariableIndex>>, HashSet<String>) {
        let mut by_scope = by_scope.iter();
        let mut not_declared = HashSet::new();
        let in_anonymous = self.fields_in_anonymous();
        let meanings = self
            .assignments
            .iter()
            .map(|assignment| {
                match assignment.written {
                    Written::Plain => return by_scope.next().copied().flatten(),
                    // Told once the paths' first names are resolved.
                    Written::Path(_) => return None,
                    Written::This => {}
                }
                let name = text(assignment.target, source);
                let body = self.innermost_body(assignment.target.start_byte());
                let field = body
                    .and_then(|(_, owner)| *owner)
                    .and_then(|owner| self.fields.get(&(owner, name.clone())))
                    .copied();
                let own = || {
                    let place = body.map(|(body, _)| (body.start, name.clone()));
                    place.and_then(|place| in_anonymous.get(&place).copied())
                };
                let field = field.or_else(own);
                // A field this file does not declare there, such as one
                // inherited, may share its name with one it does.
                if field.is_none() {
                    not_declared.insert(name);
                }
                field
            })
            .collect();
        (meanings, not_declared)
    }

    /// The fields of anonymous classes, by the place of the body that
    /// declares each and its name.
    fn fields_in_anonymous(&self) -> HashMap<(usize, String), VariableIndex> {
        let variables = self.variables.iter().enumerate();
        variables
            .filter(|(_, variable)| variable.is_in_anonymous())
            .map(|(index, variable)| {
                let place = (variable.scope.start, variable.name.clone());
                (place, VariableIndex(index))
            })
            .collect()
    }

    /// The type whose body `node` is in, directly or nested deeper, when
    /// that type has a name.
    fn member_of(&self, node: Node<'_>) -> Option<TypeIndex> {
        self.innermost_body(node.start_byte())
            .and_then(|(_, owner)| *owner)
    }

    /// The innermost type body around `place`, with the type it is the
    /// body of when that has a name. Bodies nest, so it is the one around
    /// it that starts last.
    fn innermost_body(&self, place: usize) -> Option<&(Range<usize>, Option<TypeIndex>)> {
        self.bodies
            .iter()
            .filter(|(body, _)| body.contains(&place))
            .max_by_key(|(body, _)| body.start)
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
    /// The variables that the file moves on, looked up when first asked for.
    moved_on: OnceCell<HashSet<VariableIndex>>,
    /// What is known of the calls in the file so far.
    known: Known<'tree>,
    /// What is known of its enums so far.
    made: enums::Known<'tree>,
    /// What is known of the methods of its enums.
    picks: picks::Known<'tree>,
    /// What is known of the types of what it names.
    kinds: kinds::Known<'tree>,
    /// What is known of the arrays that code can change unseen.
    shared: shared::Known,
}

impl<'tree> Resolved<'tree> {
    /// The variable the identifier `used` refers to by scope, when the file
    /// declares it. In a type nested in another, an inherited field can be
    /// what it means instead: see [`crate::search`].
    pub(crate) fn variable(&self, used: Node<'_>) -> Option<VariableIndex> {
        self.meanings.get(&used.id()).copied()
    }

    /// The same, with where it is declared.
    pub(crate) fn nearest(&self, used: Node<'_>) -> Option<Nearest> {
        let variable = self.variable(used)?;
        let place = self.declared(variable)?.declared.start_byte();
        Some(Nearest { variable, place })
    }

    /// Whether the identifier `used` names a type this file declares, where
    /// it is written.
    pub(crate) fn names_own_type(&self, used: Node<'_>) -> bool {
        self.type_meanings.contains_key(&used.id())
    }

    /// What the file declares as `variable`.
    pub(crate) fn declared(&self, variable: VariableIndex) -> Option<&Variable<'tree>> {
        self.names.variables.get(variable.0)
    }

    /// Whether `variable` is one that `Type.NAME` can mean: a constant or a
    /// `static` field.
    pub(crate) fn is_static(&self, variable: VariableIndex) -> bool {
        self.declared(variable)
            .is_some_and(|declared| match declared.kind {
                VariableKind::Constant => true,
                VariableKind::Field => declared.is_static,
                _ => false,
            })
    }

    /// Whether `variable` is a field that only the type it belongs to can
    /// set, being `final`.
    pub(crate) fn is_final(&self, variable: VariableIndex) -> bool {
        self.declared(variable).is_some_and(|declared| {
            matches!(declared.assigned, Assigned::Never | Assigned::SettingUp)
        })
    }

    /// Whether code that this file does not show can give `variable` a
    /// value. It cannot for a `private` field, nor for a parameter of a
    /// `private` method or constructor or of an enum's constructor: where
    /// their values are not all read, they are still given in this file.
    pub(crate) fn is_set_elsewhere(&self, variable: VariableIndex) -> bool {
        let Some(declared) = self.declared(variable) else {
            return true;
        };
        match declared.kind {
            VariableKind::Constant | VariableKind::Local => false,
            VariableKind::Field => declared.assigned == Assigned::Anywhere,
            VariableKind::Parameter => {
                let holder = declared.entry.and_then(|body| body.parent());
                !holder.is_some_and(is_called_here_only)
            }
            // `Suite... all`, in the parameters of a method or constructor.
            VariableKind::Other => {
                let holder = declared
                    .declared
                    .parent()
                    .and_then(|declarator| declarator.parent())
                    .filter(|around| around.kind() == "spread_parameter")
                    .and_then(|parameter| parameter.parent())
                    .and_then(|parameters| parameters.parent());
                !holder.is_some_and(is_called_here_only)
            }
        }
    }

    /// Whether `variable` is a field of an anonymous class, which no code
    /// outside the file can set.
    pub(crate) fn is_in_anonymous(&self, variable: VariableIndex) -> bool {
        self.declared(variable)
            .is_some_and(Variable::is_in_anonymous)
    }

    /// The same as [`Self::is_set_elsewhere`], but for a field of an anonymous
    /// class: that is so only where the file may set it on another object.
    pub(crate) fn is_set_unseen(&self, variable: VariableIndex) -> bool {
        match self.declared(variable) {
            Some(field) if field.is_in_anonymous() => {
                self.names.assigned_elsewhere.contains(&field.name)
            }
            _ => self.is_set_elsewhere(variable),
        }
    }

    /// What the file gives `variable`, a field of an anonymous class, which
    /// no code outside the file can set. `None` for any other variable, and
    /// for one that `+=` or `++` changes. Of many values, it gives one more
    /// than a value can have parts.
    pub(crate) fn given_in_anonymous(&self, variable: VariableIndex) -> Option<Vec<Node<'tree>>> {
        let declared = self
            .declared(variable)
            .filter(|declared| declared.is_in_anonymous())?;
        let changes = self.changes.get(&variable).into_iter().flatten();
        let assigned = changes.map(|index| self.names.assignments.get(index.0)?.value);
        let initializer = declared.initializer.into_iter().map(Some);
        let given = initializer.chain(assigned);
        given.take(MAX_VALUE_NODES.saturating_add(1)).collect()
    }

    /// Whether the file moves `variable` on: it changes it to a value made
    /// from the one it has, with `+=` or `++`, or as in `next = next + 1`, in
    /// code that can run again while the variable lives.
    pub(crate) fn is_built_up(&self, variable: VariableIndex, source: &[u8]) -> bool {
        let moved_on = self.moved_on.get_or_init(|| {
            let is_moved = |variable: &VariableIndex| {
                let mut changes = self.changes_to(*variable);
                changes.any(|change| self.moves_on(change, *variable, source))
            };
            self.changes.keys().copied().filter(is_moved).collect()
        });
        moved_on.contains(&variable)
    }

    /// Whether `value` is one that the file gives a variable to move it on,
    /// as in `next = (next + 1) % count`.
    pub(crate) fn is_step(&self, value: Node<'_>, source: &[u8]) -> bool {
        let Some(index) = self.names.assigned_by.get(&value.id()) else {
            return false;
        };
        let variable = self.assigned.get(index.0).copied().flatten();
        let assignment = self.names.assignments.get(index.0);
        assignment
            .zip(variable)
            .is_some_and(|(assignment, variable)| self.moves_on(assignment, variable, source))
    }

    /// Whether `used` reads `variable` in code that moves it on.
    pub(crate) fn is_in_step(
        &self,
        variable: VariableIndex,
        used: Node<'_>,
        source: &[u8],
    ) -> bool {
        let place = used.start_byte();
        self.is_built_up(variable, source)
            && self
                .changes_to(variable)
                .filter(|change| (change.target.start_byte()..change.end).contains(&place))
                .any(|change| self.moves_on(change, variable, source))
    }

    /// What the file gives `variable`, with what `+=` and the like add to it.
    /// `None` when the file changes it with none of these, nor with `++`. Of
    /// many, it gives one more than a value can have parts.
    pub(crate) fn put_together(&self, variable: VariableIndex) -> Option<Vec<Node<'tree>>> {
        if !self
            .changes_to(variable)
            .any(|change| change.value.is_none())
        {
            return None;
        }
        let changes = self.changes_to(variable);
        let given = changes.filter_map(|change| change.value.or(change.added));
        let initializer = self.declared(variable)?.initializer;
        let given = initializer.into_iter().chain(given);
        Some(given.take(MAX_VALUE_NODES.saturating_add(1)).collect())
    }

    /// The assignments that change `variable`.
    fn changes_to(&self, variable: VariableIndex) -> impl Iterator<Item = &Assignment<'tree>> {
        let changes = self.changes.get(&variable).into_iter().flatten();
        changes.filter_map(|index| self.names.assignments.get(index.0))
    }

    /// Whether `change`, an assignment to `variable`, makes a value from the
    /// one it replaces, and can do so again while the variable lives. One
    /// that runs once leaves a value as fixed as the one before.
    fn moves_on(&self, change: &Assignment<'tree>, variable: VariableIndex, source: &[u8]) -> bool {
        *change.moves_on.get_or_init(|| {
            let is_repeated = self.can_repeat(change.target, variable);
            let Some(value) = change.value.filter(|_| is_repeated) else {
                return is_repeated;
            };
            let name = text(change.target, source);
            self.is_made_from(value, |part| match part.kind() {
                "identifier" => match self.variable(part) {
                    Some(meant) => meant == variable,
                    None => change.reads_itself && text(part, source) == name,
                },
                "field_access" => {
                    let field = part.child_by_field_name("field");
                    (change.reads_itself || is_on_this(part))
                        && field.is_some_and(|field| text(field, source) == name)
                }
                _ => false,
            })
        })
    }

    /// Whether the code at `node` can run again while `variable` lives: in a
    /// loop, a method or a lambda that does not declare it, or in what sets up
    /// each object of a type. A `static` field lives as long as the program.
    fn can_repeat(&self, node: Node<'_>, variable: VariableIndex) -> bool {
        let code = self.names.repeats.around(node.start_byte());
        let declared = self.declared(variable);
        code.zip(declared).is_some_and(|(code, declared)| {
            self.is_static(variable) || !code.contains(&declared.declared.start_byte())
        })
    }

    /// Whether an operator makes `value`, or a branch of it, from something
    /// that `is_it` takes, also by way of other names.
    fn is_made_from(&self, value: Node<'tree>, is_it: impl Fn(Node<'tree>) -> bool) -> bool {
        // Each with whether an operator uses it.
        let mut pending = vec![(value, false)];
        let mut names = Vec::new();
        let mut left = MAX_JUMP_SEARCH;
        loop {
            let Some((node, is_used)) = pending.pop() else {
                let Some((name, is_used)) = names.pop() else {
                    return false;
                };
                // Each of many values can come from the same names.
                left = left.min(MAX_VALUE_NODES);
                let mut changes = self.changes_to(name).take(left);
                let is_used = is_used || changes.any(|change| change.value.is_none());
                let values = self.changes_to(name).filter_map(|change| change.value);
                let initializer = self.declared(name).and_then(|name| name.initializer);
                let values = initializer.into_iter().chain(values).take(left);
                pending.extend(values.map(|value| (value, is_used)));
                continue;
            };
            let Some(rest) = left.checked_sub(1) else {
                return false;
            };
            left = rest;
            let node = unwrapped(node);
            let (parts, is_used): (&[&str], bool) = match node.kind() {
                "binary_expression" => (&["left", "right"], true),
                "unary_expression" => (&["operand"], true),
                "ternary_expression" => (&["consequence", "alternative"], is_used),
                _ if is_it(node) => {
                    if is_used {
                        return true;
                    }
                    continue;
                }
                "identifier" => {
                    names.extend(self.variable(node).map(|name| (name, is_used)));
                    continue;
                }
                _ => continue,
            };
            let parts = parts
                .iter()
                .filter_map(|part| node.child_by_field_name(part));
            pending.extend(parts.map(|part| (part, is_used)));
        }
    }

    /// Whether the file gives `variable` a value anywhere but where it is
    /// declared.
    pub(crate) fn is_changed(&self, variable: VariableIndex) -> bool {
        self.changes.contains_key(&variable)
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
    /// [`Self::values`] finds exactly one and nothing else can be there.
    pub(crate) fn value(&self, variable: VariableIndex, used: Node<'_>) -> Option<Node<'tree>> {
        let reading = self.values(variable, used)?;
        match reading.values.as_slice() {
            [only] if !reading.is_open => Some(*only),
            _ => None,
        }
    }

    /// The values `variable` can hold where `used` reads it.
    ///
    /// - A constant: its one value.
    /// - A local or a parameter: each value it is given before that place
    ///   that no later assignment replaces (see [`Overwrite`]). What a
    ///   parameter comes in with is not known, so its reading is open,
    ///   unless an assignment replaces that too.
    /// - A field: what it is declared with and every value the file
    ///   assigns it, wherever that is, since another method can run first.
    ///   Its reading is open when code in other files can assign it too,
    ///   or the file assigns a field of its name through another object,
    ///   which it cannot do to one that is `final`.
    ///
    /// `None` when that is not enough to say: for a variable of another
    /// kind, one changed by `+=` or `++`, or one given too many values. A
    /// local or a parameter also gives `None` when it is given a value at
    /// or after that place, which a loop can bring back to it, or in
    /// another branch of an `if`, or another group of a `switch`, than the
    /// one that reads it, which reaches the read only by a loop, if at all.
    pub(crate) fn values(&self, variable: VariableIndex, used: Node<'_>) -> Option<Reading<'tree>> {
        let declared = self.declared(variable)?;
        let reading = match declared.kind {
            VariableKind::Constant => Reading {
                values: vec![declared.initializer?],
                is_open: false,
            },
            // A loop variable, a `catch` parameter, a lambda's parameter
            // and the like hold what this file does not show.
            VariableKind::Other => Reading {
                values: Vec::new(),
                is_open: true,
            },
            VariableKind::Local | VariableKind::Parameter => {
                self.flowing(variable, declared, used)?
            }
            VariableKind::Field => {
                let changes = self.changes.get(&variable).map_or(&[][..], Vec::as_slice);
                let places = changes
                    .len()
                    .saturating_add(usize::from(declared.initializer.is_some()));
                if places > MAX_DEFINITIONS {
                    return None;
                }
                let mut values = Vec::with_capacity(places);
                if let Some(initializer) = declared.initializer
                    && !self.initializer_replaced(declared, changes, used)
                {
                    values.push(initializer);
                }
                for index in changes {
                    values.push(self.names.assignments.get(index.0)?.value?);
                }
                Reading {
                    values,
                    is_open: declared.assigned == Assigned::Anywhere
                        || !self.is_final(variable)
                            && self.names.assigned_elsewhere.contains(&declared.name),
                }
            }
        };
        (!reading.values.is_empty() || reading.is_open).then_some(reading)
    }

    /// Whether the read `used` cannot see the value the field `declared`
    /// is declared with, since setting up its object, or its class for a
    /// `static` field, always replaces it first.
    ///
    /// An assignment of `changes` replaces it when it always runs, does not
    /// read the field's own value, and sits in an initializer block after
    /// the declaration, `static` for a `static` field, or in a constructor
    /// for a field of each object. Code that sets up the object or class
    /// runs in order: field initializers and initializer blocks as they
    /// are written, then the constructor. A read in that code sees the
    /// value until an assignment before it replaces it. A read elsewhere
    /// sees it unless an initializer block replaces it, or every
    /// constructor that does not call `this(…)` does. So does a read of
    /// another object, which is set up by then. A method that
    /// setting up calls before the assignment could still see the value;
    /// that is not looked for.
    fn initializer_replaced(
        &self,
        declared: &Variable<'tree>,
        changes: &[AssignmentIndex],
        used: Node<'_>,
    ) -> bool {
        let (Some(owner), Some(declaration)) = (declared.owner, declared.declaration) else {
            return false;
        };
        // Where each replacing assignment ends: the first in each
        // constructor, and the first in an initializer block.
        let mut in_constructors: HashMap<usize, usize> = HashMap::new();
        let mut in_block: Option<usize> = None;
        for index in changes {
            let Some((overwrite, holder)) = self.always_sets(*index, owner) else {
                continue;
            };
            let block = overwrite.block;
            let end = overwrite.statement.end_byte();
            match (block.kind(), holder.kind()) {
                ("constructor_body", "constructor_declaration") if !declared.is_static => {
                    let first = in_constructors.entry(holder.id()).or_insert(end);
                    *first = (*first).min(end);
                }
                ("block", "static_initializer" | "class_body" | "enum_body_declarations")
                    if (holder.kind() == "static_initializer") == declared.is_static
                        && block.start_byte() > declaration.end_byte() =>
                {
                    in_block = Some(in_block.map_or(end, |first| first.min(end)));
                }
                _ => {}
            }
        }
        let place = used.start_byte();
        let before = |end: Option<usize>| end.is_some_and(|end| end <= place);
        let setup = self
            .setup_member(used, owner)
            .filter(|_| declared.is_static || !is_of_another(used));
        match setup {
            Some(Setup::Initializer { is_static }) if is_static == declared.is_static => {
                return before(in_block);
            }
            Some(Setup::Constructor(constructor)) if !declared.is_static => {
                return in_block.is_some()
                    || before(in_constructors.get(&constructor.id()).copied());
            }
            _ => {}
        }
        if in_block.is_some() || declared.is_static {
            return in_block.is_some();
        }
        let mut made = self
            .names
            .constructors
            .iter()
            .filter(|(of, _)| *of == owner)
            .peekable();
        made.peek().is_some()
            && made.all(|(_, constructor)| in_constructors.contains_key(&constructor.id()))
    }

    /// Where the assignment at `index` replaces what a field held each time
    /// the block it sits in runs, and what that block belongs to. `None`
    /// when code can pass it by, when it reads the field's own value, or
    /// when the block is not one of the type `owner`.
    fn always_sets(
        &self,
        index: AssignmentIndex,
        owner: TypeIndex,
    ) -> Option<(Overwrite<'tree>, Node<'tree>)> {
        let assignment = self.names.assignments.get(index.0)?;
        let overwrite = assignment
            .overwrite
            .filter(|overwrite| !assignment.reads_itself && overwrite.always_runs())?;
        let holder = overwrite
            .block
            .parent()
            .filter(|_| self.names.member_of(overwrite.block) == Some(owner))?;
        Some((overwrite, holder))
    }

    /// The code that sets up an object or class of `owner` that `used` is
    /// in, when it is in such code directly.
    fn setup_member(&self, used: Node<'_>, owner: TypeIndex) -> Option<Setup<'tree>> {
        let member = self.member_around(used, owner)?;
        match member.kind() {
            "field_declaration" => Some(Setup::Initializer {
                is_static: has_modifiers(member, &["static"]),
            }),
            "block" => Some(Setup::Initializer { is_static: false }),
            "static_initializer" => Some(Setup::Initializer { is_static: true }),
            "constructor_declaration" => {
                let id = member.id();
                self.names
                    .constructors
                    .iter()
                    .find(|(_, constructor)| constructor.id() == id)
                    .map(|(_, constructor)| Setup::Constructor(*constructor))
            }
            _ => None,
        }
    }

    /// The member of the type `owner` that `used` is in directly, outside
    /// any class nested there and any lambda, which runs when it is called,
    /// most often once the object is set up.
    fn member_around<'used>(&self, used: Node<'used>, owner: TypeIndex) -> Option<Node<'used>>
    where
        'tree: 'used,
    {
        let mut member = None;
        for (around, below) in self.nodes_around(used) {
            if around.kind() == "lambda_expression" {
                member = None;
            } else if is_type_body(around.kind()) || around.kind() == "enum_body_declarations" {
                member = Some(below);
            }
        }
        member.filter(|member| self.names.member_of(*member) == Some(owner))
    }

    /// The values of a local or a parameter where `used` reads it: see
    /// [`Self::values`].
    fn flowing(
        &self,
        variable: VariableIndex,
        declared: &Variable<'tree>,
        used: Node<'_>,
    ) -> Option<Reading<'tree>> {
        let place = used.start_byte();
        let changes = self.changes.get(&variable).map_or(&[][..], Vec::as_slice);
        let places = changes
            .len()
            .saturating_add(usize::from(declared.initializer.is_some()))
            .saturating_add(usize::from(declared.entry.is_some()));
        if places > MAX_DEFINITIONS {
            return None;
        }
        let mut given = Vec::with_capacity(places);
        // A parameter's own value is given where its method's body starts.
        if let Some(entry) = declared.entry {
            given.push(Given {
                value: None,
                range: entry.start_byte()..entry.start_byte(),
                overwrite: None,
            });
        }
        if let Some(value) = declared.initializer {
            given.push(Given {
                value: Some(value),
                range: value.byte_range(),
                overwrite: None,
            });
        }
        for index in changes {
            let assignment = self.names.assignments.get(index.0)?;
            // A read in the value of its own assignment runs before the
            // assignment stores it.
            if (assignment.target.start_byte()..assignment.end).contains(&place) {
                continue;
            }
            if assignment.end > place {
                return None;
            }
            given.push(Given {
                value: Some(assignment.value?),
                range: assignment.target.start_byte()..assignment.end,
                overwrite: assignment.overwrite,
            });
        }
        let kept = given.iter().filter(|earlier| {
            !given.iter().any(|later| {
                later
                    .overwrite
                    .is_some_and(|overwrite| overwrite.replaces(&earlier.range, place))
            })
        });
        let mut reading = Reading::default();
        for kept in kept {
            match kept.value {
                Some(value) => reading.values.push(value),
                None => reading.is_open = true,
            }
        }
        let path = self.path_to(used)?;
        for value in &reading.values {
            if !self.reaches(*value, &path)? {
                return None;
            }
        }
        Some(reading)
    }

    /// The nodes from the root of the tree down to the read `used`, both
    /// included; `None` when it is nested too deep to read.
    fn path_to<'node>(&self, used: Node<'node>) -> Option<Vec<Node<'node>>>
    where
        'tree: 'node,
    {
        let around = self.nodes_around(used).map(|(node, _)| node);
        let path: Vec<_> = around.chain([used]).take(MAX_ANCESTORS).collect();
        (path.len() < MAX_ANCESTORS).then_some(path)
    }

    /// Whether a value given at `given` reaches the read at the end of
    /// `path` other than by a loop: the innermost node around both is not an
    /// `if` or a `switch`, whose branches the two would sit in. `None` when
    /// `given` is nested too deep to tell.
    fn reaches(&self, given: Node<'_>, path: &[Node<'_>]) -> Option<bool> {
        let mut path = path.iter();
        let mut meeting = None;
        // The nodes around the value alone.
        let mut apart = 0_usize;
        for (node, _) in self.nodes_around(given) {
            if path.next() == Some(&node) {
                meeting = Some(node);
            } else {
                apart = apart.saturating_add(1);
                if apart >= MAX_ANCESTORS {
                    return None;
                }
            }
        }
        meeting.map(|node| !matches!(node.kind(), "if_statement" | "switch_block"))
    }

    /// The nodes around `node`, from the root of the tree inward, each with
    /// the child of it that `node` is in, or is.
    ///
    /// A node does not know its parent: [`Node::parent`] looks for it from
    /// the root down. Going up by it, one step at a time, would take time
    /// that grows with the square of the depth.
    pub(crate) fn nodes_around<'node>(
        &self,
        node: Node<'node>,
    ) -> impl Iterator<Item = (Node<'node>, Node<'node>)>
    where
        'tree: 'node,
    {
        let step = move |around: Node<'node>| {
            if around == node {
                return None;
            }
            // Both are of this tree, so there always is such a child.
            let below = around.child_with_descendant(node).unwrap_or(node);
            Some((around, below))
        };
        let root: Option<Node<'node>> = self.names.root;
        iter::successors(root.and_then(step), move |(_, below)| step(*below))
    }

    /// The method of this file that the call `call` runs, when that is
    /// sure: one method of its name and number of arguments, with a body,
    /// which no subclass can replace, called on its type's name, or by its
    /// name alone or on `this` directly in its type's body, outside any
    /// class nested there. It is not sure when a method of that name takes
    /// a variable number of arguments, or when the call passes arguments
    /// and the method's type extends a class. Nor is it when the type's
    /// name could mean another type, as `search` tells.
    pub(crate) fn own_method(
        &self,
        call: Node<'_>,
        source: &[u8],
        search: &Search<'_>,
        sources: Sources,
    ) -> Option<&Method<'tree>> {
        // What a method with no body returns is not written here.
        self.called_method(call, source, search, sources)
            .filter(|method| method.is_fixed && method.body.is_some())
    }

    /// The type that the method of this file `call` names is declared to
    /// return, when one method is sure to be meant. A subclass may replace
    /// that method, but only with one that returns the same type or one
    /// that extends it.
    pub(crate) fn returned_type(
        &self,
        call: Node<'_>,
        source: &[u8],
        search: &Search<'_>,
    ) -> Option<Node<'tree>> {
        self.called_method(call, source, search, Sources::All)?
            .returned
    }

    /// The method of this file that `call` names, as [`Self::own_method`]
    /// has it, but also one with no body or one a subclass can replace.
    fn called_method(
        &self,
        call: Node<'_>,
        source: &[u8],
        search: &Search<'_>,
        sources: Sources,
    ) -> Option<&Method<'tree>> {
        let name = text(call.child_by_field_name("name")?, source);
        if self.names.variadic.contains(&name) {
            return None;
        }
        let count = argument_count(call.child_by_field_name("arguments")?);
        let index = (*self.names.method_keys.get(&(name, count))?)?;
        let method = self.names.methods.get(index.0)?;
        // With no arguments there are no types to tell two methods apart,
        // so an inherited one could not stand beside this one.
        if method.has_superclass && count > 0 {
            return None;
        }
        let in_own_body = || {
            self.names
                .innermost_body(call.start_byte())
                .is_some_and(|(body, _)| *body == method.members)
        };
        let reaches = match call.child_by_field_name("object") {
            None => in_own_body(),
            Some(object) if object.kind() == "this" => in_own_body(),
            // It runs one that the type around it inherits.
            Some(_) if is_past_type(call, &method.members) => false,
            Some(object) if object.kind() == "identifier" => {
                // A type the name reaches only by inheritance is not one
                // that the file declares around the call.
                let is_near = self.variable(object).is_none()
                    && self.type_meanings.get(&object.id()) == Some(&method.owner);
                let (name, place) = (text(object, source), object.start_byte());
                match search.own_type(&name, place, self.nearest(object)) {
                    Answer::Sure(body) => {
                        body == method.members && (is_near || sources == Sources::All)
                    }
                    Answer::Unsure => false,
                    Answer::Cut => is_near,
                }
            }
            Some(_) => false,
        };
        reaches.then_some(method)
    }

    /// The field `access`, written `this.name`, refers to: one of that name
    /// in the innermost class around it, when that class has a name.
    pub(crate) fn this_field(&self, access: Node<'_>, source: &[u8]) -> Option<VariableIndex> {
        let field = access.child_by_field_name("field")?;
        if !is_on_this(access) || field.kind() != "identifier" {
            return None;
        }
        let (_, owner) = self.names.innermost_body(access.start_byte())?;
        self.names
            .fields
            .get(&((*owner)?, text(field, source)))
            .copied()
    }

    /// The type body that `this`, written at `place`, stands for an object
    /// of, or `Outer.this` with `outer` as the name before its dot. With it,
    /// the name of the type, when it has one.
    pub(crate) fn body_of_this(
        &self,
        place: usize,
        outer: Option<&str>,
    ) -> Option<(Range<usize>, Option<&str>)> {
        let bodies = self.names.bodies.iter();
        bodies
            .filter(|(body, _)| body.contains(&place))
            .map(|(body, owner)| {
                let ty = owner.and_then(|owner| self.names.types.get(owner.0));
                (body, ty.map(|ty| ty.name.as_str()))
            })
            .filter(|(_, name)| outer.is_none_or(|outer| *name == Some(outer)))
            .max_by_key(|(body, _)| body.start)
            .map(|(body, name)| (body.clone(), name))
    }

    /// The part `name` of the record with the body `body`.
    pub(crate) fn component(&self, body: &Range<usize>, name: String) -> Option<VariableIndex> {
        self.names.components.get(&(body.end, name)).copied()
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

    /// Marks each assignment whose value reads, as `Type.NAME`, the
    /// `static` field it assigns, given what each path's first name means
    /// as a variable, in the order of `paths`.
    fn mark_path_reads(
        &mut self,
        paths: &[PathUse<'tree>],
        meanings: &[Option<VariableIndex>],
        source: &[u8],
    ) {
        for ((index, path, first), meaning) in paths.iter().zip(meanings) {
            let Some((types, field)) = path_parts(*path, source).filter(|_| meaning.is_none())
            else {
                continue;
            };
            let read = self.static_at_path(*first, &types, &field);
            let assigned = self.assigned.get(index.0).copied().flatten();
            if read.is_some()
                && read == assigned
                && let Some(assignment) = self.names.assignments.get_mut(index.0)
            {
                assignment.reads_itself = true;
            }
        }
    }

    /// Records each assignment to a path, given what its first name means
    /// as a variable, in the order of `paths`: as a change to the `static`
    /// field `Type.NAME` names, or, when it names none, such as a field of
    /// another object, as making every field of its name able to hold a
    /// value not shown.
    fn assign_paths(
        &mut self,
        paths: &[PathUse<'tree>],
        meanings: &[Option<VariableIndex>],
        source: &[u8],
    ) {
        for ((index, path, first), meaning) in paths.iter().zip(meanings) {
            let Some((types, field)) = path_parts(*path, source) else {
                continue;
            };
            // A variable of the first name is what it means, not a type.
            let variable = meaning
                .is_none()
                .then(|| self.static_at_path(*first, &types, &field))
                .flatten();
            match variable {
                Some(variable) => {
                    if let Some(slot) = self.assigned.get_mut(index.0) {
                        *slot = Some(variable);
                    }
                    let changes = self.changes.entry(variable).or_default();
                    changes.push(*index);
                    changes.sort_by_key(|change| change.0);
                }
                None => {
                    self.names.assigned_elsewhere.insert(field);
                }
            }
        }
    }

    /// The `static` field `Type.FIELD` names, a constant or not, with
    /// `first` the use of the first type name and `types` all the type
    /// names written before the field, outermost first: `["Outer",
    /// "Inner"]`.
    ///
    /// The first name must mean a type of this file where it is written,
    /// as a simple type name does in Java; each later one is a member of
    /// the type before it.
    pub(crate) fn static_at_path(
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
        self.is_static(variable).then_some(variable)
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

/// Whether `declared` makes an object of an inner class on another object, as
/// in `outer.new Inner() { … }`. `Inner` is then a member of the type of
/// `outer`, whatever else has that name.
fn is_made_on_object(declared: Node<'_>) -> bool {
    declared.kind() == "object_creation_expression"
        && declared.child(0).is_some_and(|first| first.kind() != "new")
}

/// The types that the declaration `declared` of a type body extends or
/// implements, each as the names it is written with.
fn supertypes(declared: Node<'_>, source: &[u8]) -> Vec<Vec<Box<str>>> {
    // `new Base() { … }`
    let is_named = declared.kind() == "object_creation_expression" && !is_made_on_object(declared);
    let mut found: Vec<Node<'_>> = is_named
        .then(|| declared.child_by_field_name("type"))
        .flatten()
        .into_iter()
        .collect();
    let mut walker = declared.walk();
    for clause in declared.named_children(&mut walker) {
        let list = match clause.kind() {
            "superclass" => Some(clause),
            "super_interfaces" | "extends_interfaces" => {
                let mut walker = clause.walk();
                clause
                    .named_children(&mut walker)
                    .find(|child| child.kind() == "type_list")
            }
            _ => None,
        };
        if let Some(list) = list {
            let mut walker = list.walk();
            found.extend(list.named_children(&mut walker));
        }
    }
    found
        .into_iter()
        .filter_map(|written| type_names(written, source))
        .collect()
}

/// The names a type is written with, without its type arguments and
/// annotations: `Outer` and `Inner` in `Outer<String>.Inner`.
fn type_names(written: Node<'_>, source: &[u8]) -> Option<Vec<Box<str>>> {
    let mut names = Vec::new();
    let mut current = written;
    for _ in 0..MAX_TYPE_STEPS {
        let next = match current.kind() {
            "type_identifier" => {
                names.push(text(current, source).into());
                names.reverse();
                return Some(names);
            }
            "scoped_type_identifier" => {
                names.push(text(last_type_name(current)?, source).into());
                scoped_parts(current).0
            }
            "generic_type" | "annotated_type" => {
                let mut walker = current.walk();
                current.named_children(&mut walker).find(|child| {
                    matches!(
                        child.kind(),
                        "type_identifier" | "scoped_type_identifier" | "generic_type"
                    )
                })
            }
            _ => None,
        };
        current = next?;
    }
    None
}

pub(crate) fn is_type_declaration(kind: &str) -> bool {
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

/// Whether only this file can call the method or constructor declared by
/// `holder`: it is `private`, or a constructor of an enum.
fn is_called_here_only(holder: Node<'_>) -> bool {
    has_modifiers(holder, &["private"])
        || holder.kind() == "constructor_declaration"
            && holder
                .parent()
                .is_some_and(|around| around.kind() == "enum_body_declarations")
}

/// Whether `used` reads a field through a name, as in `other.text`, and not
/// that of the object its own code runs for.
fn is_of_another(used: Node<'_>) -> bool {
    used.child_by_field_name("object").is_some() && !is_on_this(used)
}

/// Whether `access` is made on `this`, as in `this.name`, also with
/// parentheses around it, as Java allows even to set a `final` field.
pub(crate) fn is_on_this(access: Node<'_>) -> bool {
    access
        .child_by_field_name("object")
        .is_some_and(|object| unparenthesized(object).kind() == "this")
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
    let mut try_body = None;
    let mut below = block;
    for frame in up {
        match frame.node.kind() {
            // Only a `try` whose body holds the assignment catches what is
            // thrown before it; one whose `catch` or `finally` holds it
            // does not.
            "try_statement" | "try_with_resources_statement"
                if frame.node.child_by_field_name("body") == Some(below) =>
            {
                try_body = Some(below);
                break;
            }
            // A `try` around these does not catch what their code throws
            // where it runs.
            "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "lambda_expression"
            | "class_body" => break,
            _ => {}
        }
        below = frame.node;
    }
    Some(Overwrite {
        statement,
        block,
        groups,
        try_body,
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

/// Whether the code of `block` before `to` can return, outside the lambdas
/// and classes in it. Code too long to look through is taken to return.
fn returns_before(block: Node<'_>, to: usize) -> bool {
    let mut pending = vec![block];
    let mut looked = 0_usize;
    while let Some(node) = pending.pop() {
        looked = looked.saturating_add(1);
        if looked > MAX_JUMP_SEARCH {
            return true;
        }
        match node.kind() {
            "return_statement" => return true,
            "lambda_expression" | "class_body" => continue,
            _ => {}
        }
        let mut walker = node.walk();
        pending.extend(
            node.named_children(&mut walker)
                .filter(|child| child.start_byte() < to),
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

/// What in `code` may read what an assignment of `code` to `name`
/// assigns.
#[derive(Debug, Default)]
struct SameNames<'tree> {
    /// Whether it surely does: it holds `this.name`, or is too long to look
    /// through.
    surely: bool,
    /// The plain identifiers `name`, which do when they mean it.
    plain: Vec<Node<'tree>>,
    /// The paths of plain names that end in `name`, which do when they are
    /// `Type.name` for the same `static` field. Another object's `name` is
    /// a field of an object set up already.
    paths: Vec<Node<'tree>>,
}

/// What in `code` may read what an assignment of `code` to `name` assigns.
fn same_names<'tree>(code: Node<'tree>, name: &str, source: &[u8]) -> SameNames<'tree> {
    let mut found = SameNames::default();
    let mut pending = vec![code];
    let mut looked = 0_usize;
    while let Some(node) = pending.pop() {
        looked = looked.saturating_add(1);
        if looked > MAX_JUMP_SEARCH {
            found.surely = true;
            return found;
        }
        let is_name = |part: Option<Node<'_>>| part.is_some_and(|part| text(part, source) == name);
        match node.kind() {
            "field_access" => {
                let object = node.child_by_field_name("object");
                if is_name(node.child_by_field_name("field")) {
                    if is_on_this(node) {
                        found.surely = true;
                        return found;
                    }
                    if leftmost(node).is_some() {
                        found.paths.push(node);
                    }
                }
                // What follows the dot is a member, not a name in scope.
                pending.extend(object);
                continue;
            }
            "method_invocation" => {
                pending.extend(node.child_by_field_name("object"));
                pending.extend(node.child_by_field_name("arguments"));
                continue;
            }
            "identifier" if text(node, source) == name => found.plain.push(node),
            _ => {}
        }
        let mut walker = node.walk();
        pending.extend(node.named_children(&mut walker));
    }
    found
}

/// Whether a constructor calls another of its class, as `this(…)`, which
/// then sets up the object. Other statements may come before the call.
///
/// It looks through all of the body, so it is asked once for each
/// constructor, and not for each read.
fn delegates(constructor: Node<'_>) -> bool {
    let Some(body) = constructor.child_by_field_name("body") else {
        return false;
    };
    let mut walker = body.walk();
    body.named_children(&mut walker)
        .filter(|child| child.kind() == "explicit_constructor_invocation")
        .filter_map(|call| call.child_by_field_name("constructor"))
        .any(|called| called.kind() == "this")
}

/// Whether `call` is written `Type.super.name(…)` inside the type with the
/// body `members`. When that is `Type`, the call runs a method that `Type`
/// inherits, not its own. Outside of it, `Type` is an interface, whose own
/// method runs.
fn is_past_type(call: Node<'_>, members: &Range<usize>) -> bool {
    has_super_after_type(call) && members.contains(&call.start_byte())
}

/// Whether `call` is written `Type.super.name(…)`.
fn has_super_after_type(call: Node<'_>) -> bool {
    let mut walker = call.walk();
    // The first child is what the call is made on, as in `super.name(…)`.
    call.children(&mut walker)
        .skip(1)
        .any(|child| child.kind() == "super")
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
    // Each keyword is the one child of a node that says what sort of
    // modifier it is. Annotations sit beside them.
    let present: Vec<&str> = modifiers
        .children(&mut walker)
        .filter(|modifier| matches!(modifier.kind(), "modifier" | "visibility"))
        .filter_map(|modifier| modifier.child(0))
        .map(|keyword| keyword.kind())
        .collect();
    wanted.iter().all(|modifier| present.contains(modifier))
}

/// The source text of `node`; bytes that are not UTF-8 become U+FFFD.
/// The first name of a path of plain names, `Outer` in `Outer.Inner.NAME`,
/// when the path is no longer than a constant's can be.
pub(crate) fn leftmost(path: Node<'_>) -> Option<Node<'_>> {
    let mut current = path;
    for _ in 0..=MAX_PATH_TYPES {
        match current.kind() {
            "identifier" => return Some(current),
            "field_access" => current = current.child_by_field_name("object")?,
            _ => return None,
        }
    }
    None
}

/// The type names and the field of a path such as `Outer.Inner.NAME`.
pub(crate) fn path_parts(path: Node<'_>, source: &[u8]) -> Option<(Vec<String>, String)> {
    let field = path.child_by_field_name("field")?;
    if field.kind() != "identifier" {
        return None;
    }
    let mut types = Vec::new();
    let mut current = path.child_by_field_name("object")?;
    loop {
        if types.len() >= MAX_PATH_TYPES {
            return None;
        }
        match current.kind() {
            "identifier" => {
                types.push(text(current, source));
                break;
            }
            "field_access" => {
                let part = current.child_by_field_name("field")?;
                types.push(text(part, source));
                current = current.child_by_field_name("object")?;
            }
            _ => return None,
        }
    }
    types.reverse();
    Some((types, text(field, source)))
}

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
