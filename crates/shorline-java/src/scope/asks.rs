//! How code asks whether a text or a list is `null` or empty, as it does
//! before it falls back to another, and what else the parts of a call that is
//! not looked into are there for.

use tree_sitter::Node;

use super::flow::{Role, children};
use super::kinds::{Kind, Origin};
use super::picks::{Named, name_of, passed_by};
use super::{is_on_this, text, type_names};
use crate::analyzer::{MAX_VALUE_HOPS, MAX_VALUE_NODES, branches, unwrapped};

/// The methods that ask that, of what they are passed or else of what they
/// are called on. Besides those of Java, they are the ones of Commons Lang,
/// Spring and Guava, by their names alone.
const ASKING_METHODS: [&str; 18] = [
    "hasLength",
    "hasText",
    "isAllBlank",
    "isAllEmpty",
    "isAnyBlank",
    "isAnyEmpty",
    "isBlank",
    "isEmpty",
    "isNoneBlank",
    "isNoneEmpty",
    "isNotBlank",
    "isNotEmpty",
    "isNotNull",
    "isNull",
    "isNullOrBlank",
    "isNullOrEmpty",
    "isPresent",
    "nonNull",
];

/// The methods that ask whether two things are the same.
const COMPARING_METHODS: [&str; 3] = ["contentEquals", "equals", "equalsIgnoreCase"];

/// The methods that give something empty, `null` or zero for what is empty or
/// `null`, and otherwise what they are called on or passed, if only its
/// length. Those that throw instead, as `requireNonNull` does, are among them.
const KEEPING_METHODS: [&str; 25] = [
    "checkNotNull",
    "defaultIfBlank",
    "defaultIfEmpty",
    "defaultString",
    "emptyToNull",
    "getBytes",
    "length",
    "notBlank",
    "notEmpty",
    "notNull",
    "nullToEmpty",
    "ofNullable",
    "orElse",
    "requireNonNull",
    "requireNonNullElse",
    "size",
    "strip",
    "stripToEmpty",
    "stripToNull",
    "toLowerCase",
    "toString",
    "toUpperCase",
    "trim",
    "trimToEmpty",
    "trimToNull",
];

/// The methods that look something up at the key, or the index, that they are
/// passed first. That picks what they give.
const LOOKUP_METHODS: [&str; 2] = ["get", "getOrDefault"];

/// The methods that give the length of a text or the size of a list.
pub(super) const COUNTING_METHODS: [&str; 2] = ["length", "size"];

/// The types whose objects hold what they are made from, and so are empty
/// when that is.
const HOLDING_TYPES: [&str; 12] = [
    "ArrayDeque",
    "ArrayList",
    "HashMap",
    "HashSet",
    "LinkedHashMap",
    "LinkedHashSet",
    "LinkedList",
    "String",
    "StringBuffer",
    "StringBuilder",
    "TreeMap",
    "TreeSet",
];

/// The empty text of Commons Lang.
const EMPTY_TEXT: &str = "StringUtils.EMPTY";

/// Whether `node`, a comparison, asks whether one of its sides is `null` or
/// empty, as `text == null` and `text.length() > 0` do.
pub(super) fn is_question<'tree>(
    node: Node<'tree>,
    names: &Named<'_, 'tree>,
    source: &[u8],
) -> bool {
    let side = |name| node.child_by_field_name(name).map(unwrapped);
    let (Some(left), Some(right)) = (side("left"), side("right")) else {
        return false;
    };
    let operator = node.child_by_field_name("operator");
    let operator = operator.map_or("", |operator| operator.kind());
    // `0 < text.length()` asks the same as `text.length() > 0`.
    let (counted, operator, number) = if is_count(left, names, source) {
        (true, operator, right)
    } else {
        let turned = match operator {
            "<" => ">",
            "<=" => ">=",
            ">" => "<",
            ">=" => "<=",
            same => same,
        };
        (is_count(right, names, source), turned, left)
    };
    if counted {
        return match &*text(number, source) {
            "0" => matches!(operator, "==" | "!=" | ">" | "<="),
            "1" => matches!(operator, "<" | ">="),
            _ => false,
        };
    }
    matches!(operator, "==" | "!=")
        && (is_none(left, names, source) || is_none(right, names, source))
}

/// What each part of `call`, which is not looked into, is there for, when what
/// it gives is there for `role`: `object`, what it is called on, and what it
/// is passed.
pub(super) fn parts_of_call<'tree>(
    call: Node<'tree>,
    object: Option<Node<'tree>>,
    role: Role,
    names: &Named<'_, 'tree>,
    source: &[u8],
) -> Vec<(Node<'tree>, Role)> {
    let name = name_of(call, source);
    let passed = passed_by(call);
    // The name alone does not tell what a method of the file does.
    let is_own = || {
        if object.is_some() {
            return names.may_be_own(call, source);
        }
        let origin = names
            .resolved
            .origin_around(names.owner, &name, passed.len(), source);
        matches!(origin, Origin::File(_) | Origin::Unknown)
    };
    let is_one_of = |names: &[&str]| names.contains(&&*name) && !is_own();
    let compares_with_none = || {
        let mut parts = object.iter().chain(&passed);
        parts.any(|part| is_none(unwrapped(*part), names, source))
    };
    let keeps = || match passed.as_slice() {
        _ if is_one_of(&KEEPING_METHODS) => true,
        // `String.valueOf(text)`, but not some of the letters of an array.
        [_] if name == "valueOf" => {
            let ty = object.and_then(|object| names.type_elsewhere(object, source));
            ty.is_some_and(|ty| ty == "String")
        }
        [with] if is_one_of(&["map"]) => {
            let with = unwrapped(*with);
            is_keeping(with, &names.within(with, object, source), source)
        }
        _ => false,
    };
    // What the call is made on, what is passed first, and the rest.
    let (on, first, rest) = if is_one_of(&ASKING_METHODS) {
        let on = if passed.is_empty() {
            Role::Fallback
        } else {
            role
        };
        (on, Role::Fallback, Role::Fallback)
    } else if is_one_of(&COMPARING_METHODS) && compares_with_none() {
        (Role::Fallback, Role::Fallback, Role::Fallback)
    } else if keeps() {
        (role, role, role)
    } else if LOOKUP_METHODS.contains(&&*name) && !(role == Role::Fallback && is_own()) {
        (role, Role::Condition, role)
    } else if role == Role::Fallback {
        // What it is passed can decide whether it gives something, and so can
        // what the text is, as with `text.replace("SHA", "")`, or a method of
        // the file.
        let on = if passed.is_empty() && !names.is_working_out(call, source) {
            role
        } else {
            Role::Condition
        };
        (on, Role::Condition, Role::Condition)
    } else {
        (role, role, role)
    };
    let object = object.into_iter().map(|object| (object, on));
    let passed = passed.iter().enumerate().map(|(position, part)| {
        let role = if position == 0 { first } else { rest };
        // No number is empty, so what is asked of one is how much it is.
        let is_number = || names.kind(*part, source) == Kind::Number;
        if role == Role::Fallback && is_number() {
            (*part, Role::Condition)
        } else {
            (*part, role)
        }
    });
    object.chain(passed).collect()
}

/// Whether `function` gives what it is passed as [`KEEPING_METHODS`] do, as
/// `String::trim` and `text -> text.trim()` do.
fn is_keeping<'tree>(function: Node<'tree>, names: &Named<'_, 'tree>, source: &[u8]) -> bool {
    let is_kept_by = |name: Node<'_>| KEEPING_METHODS.contains(&&*text(name, source));
    match function.kind() {
        "method_reference" => {
            let parts = children(function);
            let (Some(of), Some(name)) = (parts.first(), parts.last()) else {
                return false;
            };
            names.type_elsewhere(*of, source).is_some() && is_kept_by(*name)
        }
        "lambda_expression" => {
            let parameter = function
                .child_by_field_name("parameters")
                .map(|all| {
                    let mut parts = children(all).into_iter();
                    parts.find(|part| !part.is_extra()).unwrap_or(all)
                })
                .map(|one| one.child_by_field_name("name").unwrap_or(one));
            let mut value = function.child_by_field_name("body").map(unwrapped);
            while let Some(call) = value
                && call.kind() == "method_invocation"
            {
                let is_kept = call.child_by_field_name("name").is_some_and(is_kept_by);
                if !is_kept || names.may_be_own(call, source) {
                    return false;
                }
                value = call.child_by_field_name("object").map(unwrapped);
            }
            let is_name = |node: &Node<'_>| node.kind() == "identifier";
            let name_in = |node: Option<Node<'_>>| node.filter(is_name).map(|n| text(n, source));
            name_in(value).is_some_and(|value| name_in(parameter) == Some(value))
        }
        _ => false,
    }
}

/// What decides whether the object that `made`, a `new`, makes is empty, when
/// it holds what it is passed first, as `new String(letters)` does.
pub(super) fn held_by_new<'tree>(
    made: Node<'tree>,
    names: &Named<'_, 'tree>,
    source: &[u8],
) -> Option<Node<'tree>> {
    let ty = made.child_by_field_name("type")?;
    let name = type_names(ty, source)?.pop()?;
    let is_holding = HOLDING_TYPES.contains(&&*name)
        && !names.is_own_type(&name)
        && children(made)
            .iter()
            .all(|part| part.kind() != "class_body");
    passed_by(made).first().copied().filter(|_| is_holding)
}

/// Whether `node` is nothing, `null` or `""`, as it is written or as the one
/// value of a name, also by way of other names.
fn is_none<'tree>(node: Node<'tree>, names: &Named<'_, 'tree>, source: &[u8]) -> bool {
    let mut held = node;
    let mut names = *names;
    for _ in 0..=MAX_VALUE_HOPS {
        match held.kind() {
            "null_literal" => return true,
            "string_literal" => return text(held, source) == "\"\"",
            "field_access" | "identifier" => {}
            _ => return false,
        }
        if text(held, source) == EMPTY_TEXT {
            return true;
        }
        let Some((values, meant)) = names.values_of(held, source) else {
            return false;
        };
        let [only] = values.as_slice() else {
            return false;
        };
        held = unwrapped(*only);
        names = meant;
    }
    false
}

/// Whether `node` gives the length of a text or the size of a list, also by
/// way of a name, and beside a zero for none, as in
/// `text == null ? 0 : text.length()`.
fn is_count<'tree>(node: Node<'tree>, names: &Named<'_, 'tree>, source: &[u8]) -> bool {
    let mut pending = vec![(node, *names)];
    let mut is_counted = false;
    let mut looked = 0_usize;
    while let Some((node, names)) = pending.pop() {
        looked = looked.saturating_add(1);
        if looked > MAX_VALUE_NODES {
            return false;
        }
        let node = unwrapped(node);
        match node.kind() {
            "ternary_expression" => pending.extend(branches(node).map(|node| (node, names))),
            "decimal_integer_literal" if text(node, source) == "0" => {}
            "identifier" => match names.values_of(node, source) {
                Some((values, meant)) => {
                    pending.extend(values.into_iter().map(|value| (value, meant)));
                }
                None => return false,
            },
            _ if is_length(node, &names, source) => is_counted = true,
            _ => return false,
        }
    }
    is_counted
}

/// Whether `node` gives the length of a text or an array, or the size of a
/// list, unless a method or a field of the file may be meant.
fn is_length<'tree>(node: Node<'tree>, names: &Named<'_, 'tree>, source: &[u8]) -> bool {
    let (part, counting): (_, &[&str]) = match node.kind() {
        "method_invocation" => ("name", &COUNTING_METHODS),
        "field_access" => ("field", &["length"]),
        _ => return false,
    };
    let Some(object) = node.child_by_field_name("object") else {
        return false;
    };
    let name = node.child_by_field_name(part);
    name.is_some_and(|name| counting.contains(&&*text(name, source)))
        && !is_on_this(node)
        // `StringUtils.length(text)`, but not `shape.size(1)`.
        && (passed_by(node).is_empty() || names.type_elsewhere(object, source).is_some())
        && !names.may_be_own(node, source)
}
