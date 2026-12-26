//! Whether code other than what is read can change the array a variable
//! holds.
//!
//! An array can be changed through any name that holds it. So one that is
//! written to, passed on, returned or stored in a second place may hold
//! other elements than those it is written with. A variable whose every use
//! only reads the array keeps it to itself.

use std::cell::OnceCell;
use std::collections::HashSet;

use tree_sitter::Node;

use super::{Resolved, VariableIndex, VariableKind, has_modifiers, text};
use crate::analyzer::unwrapped;

/// The methods of an array or a list that change nothing and hand out
/// nothing that can change it.
const READING_METHODS: [&str; 10] = [
    "clone", "contains", "forEach", "get", "getFirst", "getLast", "indexOf", "isEmpty", "size",
    "stream",
];

/// The variables with a use that may change the array or the list they hold.
#[derive(Debug, Default)]
pub(super) struct Shared {
    variables: HashSet<VariableIndex>,
    /// The names of the fields with such a use through a dot, as in
    /// `other.names`: which field that is is not worked out.
    fields: HashSet<String>,
    /// The variables with an array of which the file changes an element to
    /// one made from what it was, as with `at[0]++`, in code that can run
    /// again while the variable lives.
    stepped: HashSet<VariableIndex>,
    /// The names of the fields for which it does so through a dot.
    stepped_fields: HashSet<String>,
}

/// What is known of them so far: worked out when it is first asked for.
pub(super) type Known = OnceCell<Shared>;

/// A node on the way down to the one looked at, with the name of the field
/// of its parent that it is.
type Step<'tree> = (Node<'tree>, Option<&'tree str>);

impl<'tree> Resolved<'tree> {
    /// Whether only the code that reads the array or the list in `variable`
    /// can get at it: it is a `private` field, a local or a parameter, and
    /// every use of it in the file indexes it, goes through it, or takes its
    /// length or something else that leaves it as it is.
    pub(crate) fn keeps_to_itself(&self, variable: VariableIndex, source: &[u8]) -> bool {
        let Some(declared) = self.declared(variable) else {
            return false;
        };
        let is_field = matches!(declared.kind, VariableKind::Constant | VariableKind::Field);
        let is_in_reach = is_field
            && !declared
                .declaration
                .is_some_and(|field| has_modifiers(field, &["private"]));
        if is_in_reach || self.names.calls.is_partial() {
            return false;
        }
        let shared = self.shared.get_or_init(|| self.find_shared(source));
        let is_shared = shared.variables.contains(&variable)
            || is_field && shared.fields.contains(&declared.name);
        !is_shared
    }

    /// Whether the file moves an element of the array in `variable` on, as
    /// [`Resolved::is_built_up`] tells it of a variable: with `at[0]++`, or as
    /// in `at[0] = at[0] + 1`.
    pub(crate) fn has_steps(&self, variable: VariableIndex, source: &[u8]) -> bool {
        let Some(declared) = self.declared(variable) else {
            return false;
        };
        let shared = self.shared.get_or_init(|| self.find_shared(source));
        let is_field = !matches!(declared.kind, VariableKind::Local | VariableKind::Parameter);
        shared.stepped.contains(&variable)
            || is_field && shared.stepped_fields.contains(&declared.name)
    }

    /// Goes through the file once for every use of a variable that may hold
    /// an array or a list written out.
    fn find_shared(&self, source: &[u8]) -> Shared {
        let mut shared = Shared::default();
        let Some(root) = self.names.root else {
            return shared;
        };
        let held = self.names_of_holders(source);
        let mut uses = Vec::new();
        let mut steps = Vec::new();
        let mut above: Vec<Step<'tree>> = Vec::new();
        let mut cursor = root.walk();
        loop {
            let step = (cursor.node(), cursor.field_name());
            if step.0.kind() == "identifier" {
                let name = text(step.0, source);
                if held.contains(&name) {
                    match sharing(step, &above, source) {
                        Some(Sharing::Plain) => {
                            uses.push(step.0);
                            steps.push(self.is_stepped(step, &above, source));
                        }
                        Some(Sharing::ThroughDot) => {
                            if self.is_stepped(step, &above, source) {
                                shared.stepped_fields.insert(name.clone());
                            }
                            shared.fields.insert(name);
                        }
                        None => {}
                    }
                }
            }
            if cursor.goto_first_child() {
                above.push(step);
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    let (meant, _) = self.names.by_scope(&uses, |_| false, source);
                    for ((meant, used), is_step) in meant.into_iter().zip(uses).zip(steps) {
                        let meant = meant.map(VariableIndex);
                        shared.variables.extend(meant);
                        let moved = meant.filter(|meant| is_step && self.can_repeat(used, *meant));
                        shared.stepped.extend(moved);
                    }
                    return shared;
                }
                above.pop();
            }
        }
    }

    /// Whether the identifier `used`, below the nodes `above`, names an array
    /// of which the code changes an element to one made from what it was.
    fn is_stepped(&self, used: Step<'tree>, above: &[Step<'tree>], source: &[u8]) -> bool {
        let is_dotted = |(role, (parent, _), _): &(Option<&str>, Step<'_>, _)| {
            parent.kind() == "field_access" && *role == Some("field")
        };
        let mut place = around(used, above);
        if let Some((_, parent, above)) = place.filter(is_dotted) {
            place = around(parent, above);
        }
        let Some((Some("array"), element, above)) = place else {
            return false;
        };
        let Some((role, (outer, _), _)) = around(element, above) else {
            return false;
        };
        let name = text(used.0, source);
        let is_same = |part: Node<'_>| {
            let array = part.child_by_field_name("array").map(unwrapped);
            let field = array.and_then(|array| array.child_by_field_name("field"));
            field
                .or(array)
                .is_some_and(|array| text(array, source) == name)
        };
        match outer.kind() {
            "update_expression" => true,
            "assignment_expression" if role == Some("left") => {
                let operator = outer.child_by_field_name("operator");
                let value = outer.child_by_field_name("right");
                operator.is_some_and(|operator| operator.kind() != "=")
                    || value.is_some_and(|value| self.is_made_from(value, is_same))
            }
            _ => false,
        }
    }

    /// The names of the variables that the file gives an array or a list
    /// written out, and those of all parameters, which a call may pass one.
    fn names_of_holders(&self, source: &[u8]) -> HashSet<String> {
        let mut names = HashSet::new();
        for variable in &self.names.variables {
            if variable.kind == VariableKind::Parameter
                || variable
                    .initializer
                    .is_some_and(|value| may_be_changed(value, source))
            {
                names.insert(variable.name.clone());
            }
        }
        for assignment in &self.names.assignments {
            if assignment
                .value
                .is_some_and(|value| may_be_changed(value, source))
            {
                names.insert(text(assignment.target, source));
            }
        }
        names
    }
}

/// Whether `value` makes, or names, what may be an array or a list over one.
fn may_be_changed(value: Node<'_>, source: &[u8]) -> bool {
    let value = unwrapped(value);
    match value.kind() {
        "array_initializer" | "array_creation_expression" | "identifier" | "field_access" => true,
        "method_invocation" => value
            .child_by_field_name("name")
            .is_some_and(|name| text(name, source) == "asList"),
        _ => false,
    }
}

/// How a use that may change what a variable holds names the variable.
#[derive(Debug, Clone, Copy)]
enum Sharing {
    /// By its name alone.
    Plain,
    /// After a dot, as a field.
    ThroughDot,
}

/// What `at` stands in, below the nodes `above`, with any parentheses around
/// it left out: which part of that it is, that, and what is around that.
fn around<'tree, 'above>(
    at: Step<'tree>,
    above: &'above [Step<'tree>],
) -> Option<(Option<&'tree str>, Step<'tree>, &'above [Step<'tree>])> {
    let (mut at, mut above) = (at, above);
    while let Some((parent, rest)) = above.split_last() {
        if parent.0.kind() != "parenthesized_expression" {
            return Some((at.1, *parent, rest));
        }
        at = *parent;
        above = rest;
    }
    None
}

/// How the identifier `used`, below the nodes `above`, may give away or
/// change what the variable of that name holds; `None` when it only reads
/// that, sets the variable, or names no variable.
fn sharing(used: Step<'_>, above: &[Step<'_>], source: &[u8]) -> Option<Sharing> {
    let (mut role, mut parent, mut above) = around(used, above)?;
    let mut how = Sharing::Plain;
    if parent.0.kind() == "field_access" && role == Some("field") {
        how = Sharing::ThroughDot;
        (role, parent, above) = around(parent, above)?;
    }
    let is_kept = match (parent.0.kind(), role) {
        ("array_access", Some("array")) => {
            around(parent, above).is_none_or(|(role, (outer, _), _)| match outer.kind() {
                "update_expression" => false,
                "assignment_expression" => role != Some("left"),
                _ => true,
            })
        }
        // `names = …;` alone sets the variable. Its value goes nowhere else.
        ("assignment_expression", Some("left")) => around(parent, above)
            .is_some_and(|(_, (outer, _), _)| outer.kind() == "expression_statement"),
        ("method_invocation", Some("object")) => {
            let method = parent.0.child_by_field_name("name");
            method.is_some_and(|name| READING_METHODS.contains(&text(name, source).as_str()))
        }
        (
            "binary_expression"
            | "inferred_parameters"
            | "type_pattern"
            | "record_pattern_component"
            | "labeled_statement"
            | "break_statement"
            | "continue_statement"
            | "scoped_identifier"
            | "package_declaration"
            | "import_declaration",
            _,
        ) => true,
        // `Type::names` names a method.
        ("method_reference", _) => parent.0.named_child(0) != Some(used.0),
        // The one field of an array is its length. Also where a name is
        // declared, and one of a method or an element of an annotation.
        pair => matches!(
            pair,
            ("enhanced_for_statement", Some("value"))
                | ("array_access", Some("index"))
                | ("field_access", Some("object"))
                | (_, Some("name" | "key" | "parameters"))
        ),
    };
    (!is_kept).then_some(how)
}
