//! Names read from a table of the file: an array, a list, a set or a map
//! that is written out.
//!
//! A loop over a table gives each of its elements. A lookup does too, when
//! its index or key can be any at run time. One whose index or key the code
//! fixes, as in `NAMES[0]`, means a single element, and the names of the
//! others would be ones that the code rules out. It is not read.

use tree_sitter::Node;

use super::{
    File, Imports, MAX_VALUE_HOPS, MAX_VALUE_NODES, Pending, SettledBy, Through, Wanted, argument,
    declared_type, is_dotted_name, is_on_this, leftmost, path_parts, settled_by, text, unwrapped,
    written_elements,
};
use crate::scope::{VariableIndex, VariableKind};
use crate::search::{Answer, Meant, Sources};

/// The package of the classes that make a table.
pub(crate) const TABLE_PACKAGE: &str = "java.util";

/// The classes of [`TABLE_PACKAGE`] with a method that makes a table of what
/// it is passed.
const TABLE_CLASSES: [&str; 4] = ["Arrays", "List", "Map", "Set"];

/// The methods, of a text, of a constant of an enum or of any object, whose
/// result depends on nothing but what they are called on and passed.
const DERIVING_METHODS: [&str; 19] = [
    "charAt",
    "concat",
    "formatted",
    "hashCode",
    "indexOf",
    "intern",
    "lastIndexOf",
    "length",
    "name",
    "ordinal",
    "repeat",
    "replace",
    "replaceAll",
    "strip",
    "substring",
    "toLowerCase",
    "toString",
    "toUpperCase",
    "trim",
];

/// What a table is, which decides how code reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Array,
    /// A list or a set.
    List,
    /// Its values are the elements.
    Map,
}

/// The names of a table, or of the tables that a name can hold.
#[derive(Debug)]
struct Table<'tree> {
    shape: Shape,
    elements: Vec<Pending<'tree>>,
    /// Whether the name can hold a table that is not read.
    is_open: bool,
    /// Whether code that is not read may put other elements in this one,
    /// which leaves its size as it is.
    is_shared: bool,
}

/// What an expression that makes a table is written with.
#[derive(Debug)]
struct Written<'tree> {
    shape: Shape,
    elements: Vec<Node<'tree>>,
    /// Whether it can be changed once it is made: an array, or a list over
    /// one.
    is_changeable: bool,
    /// Whether it has an element that no node of `elements` stands for.
    is_open: bool,
}

/// An expression to follow to the table it gives.
#[derive(Debug, Clone, Copy)]
struct Source<'tree> {
    value: Pending<'tree>,
    /// Whether it is the array that a list is made of.
    is_in_list: bool,
    /// Whether code that is not read may change the table, when it can be
    /// changed.
    is_shared: bool,
}

/// The classes that make a table which the imports of a file bring in.
pub(super) fn table_classes(imports: &Imports) -> Vec<&'static str> {
    TABLE_CLASSES
        .into_iter()
        .filter(|class| imports.bring_in(TABLE_PACKAGE, class))
        .collect()
}

/// The parts of `call` that settle what it gives, when it is one of
/// [`DERIVING_METHODS`]: what it is called on, and what it is passed.
pub(super) fn deriving_parts<'tree>(call: Node<'tree>, source: &[u8]) -> Option<Vec<Node<'tree>>> {
    let name = text(call.child_by_field_name("name")?, source);
    if !DERIVING_METHODS.contains(&&*name) {
        return None;
    }
    let mut parts = written_elements(call.child_by_field_name("arguments")?);
    parts.push(call.child_by_field_name("object")?);
    Some(parts)
}

/// The expressions that name a table, its elements, or the index or key it
/// is read with, in the call `call` that may make or read one. Empty for
/// any other call.
pub(super) fn table_parts<'tree>(call: Node<'tree>, source: &[u8]) -> Vec<Node<'tree>> {
    if let Some(parts) = deriving_parts(call, source) {
        return parts;
    }
    let (Some(name), Some(arguments)) = (
        call.child_by_field_name("name"),
        call.child_by_field_name("arguments"),
    ) else {
        return Vec::new();
    };
    let passed = written_elements(arguments);
    let object = call.child_by_field_name("object").map(unwrapped);
    match &*text(name, source) {
        "of" if object.is_some_and(|object| {
            object
                .child_by_field_name("field")
                .is_some_and(|last| is_map(last, source))
                || is_map(object, source)
        }) =>
        {
            passed.into_iter().skip(1).step_by(2).collect()
        }
        "ofEntries" => {
            let value = |entry: Node<'tree>| {
                let passed = unwrapped(entry).child_by_field_name("arguments");
                passed.and_then(|passed| argument(passed, 1))
            };
            passed.into_iter().filter_map(value).collect()
        }
        "asList" | "of" => passed,
        "get" | "getOrDefault" => {
            let made = object.filter(|object| object.kind() == "method_invocation");
            passed.into_iter().chain(made).collect()
        }
        _ => Vec::new(),
    }
}

/// Whether the name `name` is that of the class `Map`.
fn is_map(name: Node<'_>, source: &[u8]) -> bool {
    text(name, source) == "Map"
}

impl<'tree> File<'_, 'tree> {
    /// What `node` reads from a table of this file: a loop variable gives
    /// each element of what the loop goes through, and `names[i]`,
    /// `names.get(i)`, `map.get(key)` and `map.getOrDefault(key, other)`
    /// give each that the table holds, and `other`.
    ///
    /// `None` when `node` is nothing of the kind, when the code fixes the
    /// index or the key, or when no table can be read: `node` then counts as
    /// a value not shown.
    pub(super) fn through_table<'name>(
        &self,
        node: Node<'name>,
        reading: Pending<'name>,
    ) -> Option<Through<'name>>
    where
        'tree: 'name,
    {
        let at = |node| Pending { node, ..reading };
        let varies = |key: Node<'name>| self.can_vary(at(key));
        let (table, other) = match node.kind() {
            "identifier" => {
                let looped = self.resolved.gone_through(self.resolved.variable(node)?)?;
                let Meant::Variable(variable) = self.meant(node)? else {
                    return None;
                };
                if self.resolved.is_changed(variable) {
                    return None;
                }
                let table = self.table(at(looped))?;
                (Some(table).filter(|table| table.shape != Shape::Map)?, None)
            }
            "array_access" => {
                let table = self.table(at(node.child_by_field_name("array")?))?;
                let index = node.child_by_field_name("index")?;
                let is_read = table.shape == Shape::Array && varies(index);
                (is_read.then_some(table)?, None)
            }
            "method_invocation" => {
                let arguments = node.child_by_field_name("arguments")?;
                let key = argument(arguments, 0)?;
                let other = argument(arguments, 1);
                let shapes: &[Shape] = match &*text(node.child_by_field_name("name")?, self.source)
                {
                    "get" if other.is_none() => &[Shape::List, Shape::Map],
                    "getOrDefault" if other.is_some() => &[Shape::Map],
                    _ => return None,
                };
                let table = self.table(at(node.child_by_field_name("object")?))?;
                let is_read = shapes.contains(&table.shape) && varies(key);
                (is_read.then_some(table)?, other)
            }
            _ => return None,
        };
        let mut next = table.elements;
        next.extend(other.map(|other| Pending {
            hides_none: true,
            ..at(other)
        }));
        Some(Through {
            next,
            is_open: table.is_open || table.is_shared,
            ..Through::default()
        })
    }

    /// The table that `given` holds, with the elements of each that it can
    /// hold when a parameter is passed several.
    ///
    /// It is one written out where it stands, or held in a constant, a
    /// `final` field, a local that is given one value, or a parameter that a
    /// call of this file passes one. What a name can hold besides leaves the
    /// table open.
    fn table<'name>(&self, given: Pending<'name>) -> Option<Table<'name>>
    where
        'tree: 'name,
    {
        let mut table: Option<Table<'name>> = None;
        let mut is_open = false;
        let mut is_shared = false;
        let mut pending = vec![Source {
            value: given,
            is_in_list: false,
            is_shared: false,
        }];
        let mut looked = 0_usize;
        while let Some(from) = pending.pop() {
            looked = looked.saturating_add(1);
            if looked > MAX_VALUE_NODES || from.value.hops > MAX_VALUE_HOPS {
                return None;
            }
            let node = unwrapped(from.value.node);
            if let Some(written) = self.written_table(node) {
                if written.shape == Shape::List
                    && let [only] = written.elements.as_slice()
                    && self.is_array(*only)
                {
                    pending.push(Source {
                        value: Pending {
                            node: *only,
                            ..from.value
                        },
                        is_in_list: true,
                        is_shared: from.is_shared && written.is_changeable,
                    });
                    continue;
                }
                let shape = if from.is_in_list {
                    Shape::List
                } else {
                    written.shape
                };
                is_open |= written.is_open;
                is_shared |= written.is_changeable && from.is_shared;
                let elements = written.elements.into_iter().map(|node| Pending {
                    node,
                    hides_none: true,
                    ..from.value
                });
                match &mut table {
                    Some(table) if table.shape != shape => return None,
                    Some(table) => table.elements.extend(elements),
                    None => {
                        table = Some(Table {
                            shape,
                            elements: elements.collect(),
                            is_open: false,
                            is_shared: false,
                        });
                    }
                }
                continue;
            }
            let Some((held, more)) = self.held_tables(Pending { node, ..from.value }) else {
                is_open = true;
                continue;
            };
            is_open |= more.is_open;
            // Where a second name holds it, that is a use of the first.
            let is_shared = !self.resolved.keeps_to_itself(more.holder, self.source);
            pending.extend(held.into_iter().rev().map(|value| Source {
                value,
                is_shared,
                ..from
            }));
        }
        let table = table.filter(|table| !table.elements.is_empty())?;
        Some(Table {
            is_open,
            is_shared,
            ..table
        })
    }

    /// What the name `given` holds, when it is one that a table is followed
    /// through.
    fn held_tables<'name>(&self, given: Pending<'name>) -> Option<(Vec<Pending<'name>>, Holding)>
    where
        'tree: 'name,
    {
        let Meant::Variable(holder) = self.meant_in(given.node, Sources::All)? else {
            return None;
        };
        let kind = self.resolved.declared(holder)?.kind;
        let is_followed = match kind {
            VariableKind::Constant | VariableKind::Parameter | VariableKind::Local => true,
            VariableKind::Field => self.resolved.is_final(holder),
            VariableKind::Other => false,
        };
        let (values, is_open) = self
            .given(holder, given, Sources::All)
            .filter(|_| is_followed)?;
        if kind == VariableKind::Local && values.len() != 1 {
            return None;
        }
        let hops = given.hops.saturating_add(1);
        let values = values.into_iter().map(|value| Pending { hops, ..value });
        Some((values.collect(), Holding { holder, is_open }))
    }

    /// What `made` is written with, when it is an array or a call that makes
    /// a table.
    fn written_table<'name>(&self, made: Node<'name>) -> Option<Written<'name>> {
        if made.kind() == "array_initializer" || made.child_by_field_name("value").is_some() {
            let is_array = matches!(
                made.kind(),
                "array_initializer" | "array_creation_expression"
            );
            return is_array.then(|| Written {
                shape: Shape::Array,
                elements: written_elements(made),
                is_changeable: true,
                is_open: made.has_error(),
            });
        }
        let (class, method) = self.table_method(made)?;
        let passed = written_elements(made.child_by_field_name("arguments")?);
        // An element may be in the part that did not parse.
        let mut is_open = made.has_error();
        let (shape, elements) = match (class, &*method) {
            ("Arrays", "asList") | ("List" | "Set", "of") => (Shape::List, passed),
            ("Map", "of") => {
                let values = passed.into_iter().skip(1).step_by(2);
                (Shape::Map, values.collect())
            }
            ("Map", "ofEntries") => {
                let entries = passed.len();
                let values = passed
                    .into_iter()
                    .filter_map(|entry| self.entry_value(entry));
                let values: Vec<_> = values.collect();
                is_open |= values.len() < entries;
                (Shape::Map, values)
            }
            _ => return None,
        };
        Some(Written {
            shape,
            elements,
            is_changeable: class == "Arrays",
            is_open,
        })
    }

    /// The value in `Map.entry(key, value)`.
    fn entry_value<'name>(&self, entry: Node<'name>) -> Option<Node<'name>> {
        let entry = unwrapped(entry);
        let is_entry = self
            .table_method(entry)
            .is_some_and(|(class, method)| class == "Map" && method == "entry");
        argument(entry.child_by_field_name("arguments")?, 1).filter(|_| is_entry)
    }

    /// The class and the method that `call` names, when the class is one of
    /// [`TABLE_CLASSES`] and no other of that name.
    fn table_method(&self, call: Node<'_>) -> Option<(&'static str, String)> {
        if call.kind() != "method_invocation" {
            return None;
        }
        let object = call.child_by_field_name("object")?;
        let method = text(call.child_by_field_name("name")?, self.source);
        let class = match object.kind() {
            "identifier" => {
                let name = text(object, self.source);
                let class = self.table_classes.iter().find(|class| **class == name)?;
                let nearest = self.resolved.nearest(object);
                self.search
                    .is_library_type(&name, object.start_byte(), nearest)
                    .then_some(*class)?
            }
            "field_access" => TABLE_CLASSES.into_iter().find(|class| {
                is_dotted_name(object, &format!("{TABLE_PACKAGE}.{class}"), self.source)
            })?,
            _ => return None,
        };
        Some((class, method.into_owned()))
    }

    /// Whether `given` is an array, by what it is written with or what its
    /// name is declared as. One declared with `var` is what it is given.
    fn is_array(&self, given: Node<'_>) -> bool {
        let given = unwrapped(given);
        if given.kind() == "array_creation_expression" {
            return true;
        }
        let Some(Meant::Variable(variable)) = self.meant(given) else {
            return false;
        };
        let Some(declared) = self.resolved.declared(variable) else {
            return false;
        };
        let has_dimensions = declared
            .declared
            .parent()
            .is_some_and(|parent| parent.child_by_field_name("dimensions").is_some());
        let is_made_one = || {
            let made = declared.initializer.map(unwrapped);
            made.is_some_and(|made| made.kind() == "array_creation_expression")
        };
        has_dimensions
            || declared_type(declared.declared).is_some_and(|ty| {
                ty.kind() == "array_type" || text(ty, self.source) == "var" && is_made_one()
            })
    }

    /// What settles the result of `call`, which is looked at for `wanted`;
    /// `None` where that can be anything.
    ///
    /// The size of a table is fixed. One of [`DERIVING_METHODS`] counts as
    /// what it is called on and passed, and a lookup in a map that is written
    /// out as the values of the map. Any other method that is passed nothing
    /// is as fixed as the object it is called on.
    pub(super) fn made_of<'name>(
        &self,
        call: Node<'name>,
        reading: Pending<'name>,
        wanted: Wanted,
    ) -> Option<Vec<(Pending<'name>, Wanted)>>
    where
        'tree: 'name,
    {
        let at = |node| Pending { node, ..reading };
        let object = call.child_by_field_name("object").map(unwrapped);
        if wanted != Wanted::List {
            if self.is_size_of_table(call, reading) {
                return Some(Vec::new());
            }
            if let Some(parts) = deriving_parts(call, self.source) {
                // On a class it is that one's own `static` method.
                let is_own = object.is_some_and(|object| self.is_class(object));
                let parts = parts.into_iter().map(|part| (at(part), Wanted::Value));
                return (!is_own).then(|| parts.collect());
            }
            if let Some(lookup) = self.lookup(call, reading) {
                let values = lookup.values.into_iter().map(|value| (value, wanted));
                return Some(values.collect());
            }
        }
        match settled_by(call, self.source) {
            Some(SettledBy::Elements(elements)) => {
                let elements = elements.into_iter().map(|node| (at(node), Wanted::Value));
                Some(elements.collect())
            }
            Some(SettledBy::List(list)) => Some(vec![(at(list), Wanted::List)]),
            _ if wanted == Wanted::List => None,
            Some(SettledBy::Text(text)) => Some(vec![(at(text), Wanted::Value)]),
            None => {
                let name = text(call.child_by_field_name("name")?, self.source);
                let is_passed = argument(call.child_by_field_name("arguments")?, 0).is_some();
                // `Suite.values()` is called on the enum, not on a constant.
                let object = object.filter(|_| !is_passed && name != "values")?;
                Some(vec![(at(object), Wanted::Object)])
            }
        }
    }

    /// Whether `given`, which gives a constant of an enum, is a call that can
    /// give any of them: a lookup in a map of this file whose key can be any,
    /// or a method of which nothing tells what it gives, as in
    /// `Suite.OLD.next()`.
    pub(super) fn gives_any_constant<'name>(
        &self,
        given: Node<'name>,
        reading: Pending<'name>,
    ) -> bool
    where
        'tree: 'name,
    {
        if given.kind() != "method_invocation" {
            return false;
        }
        match self.lookup(given, reading) {
            Some(lookup) => self.can_vary(lookup.key),
            None => settled_by(given, self.source).is_none(),
        }
    }

    /// What `call` looks up, when it is `map.get(key)` or
    /// `map.getOrDefault(key, other)` on a map of this file that is read
    /// whole.
    fn lookup<'name>(&self, call: Node<'name>, reading: Pending<'name>) -> Option<Lookup<'name>>
    where
        'tree: 'name,
    {
        let name = text(call.child_by_field_name("name")?, self.source);
        if !matches!(&*name, "get" | "getOrDefault") {
            return None;
        }
        let at = |node| Pending { node, ..reading };
        let map = self
            .table(at(call.child_by_field_name("object")?))
            .filter(|table| table.shape == Shape::Map && !table.is_open)?;
        let arguments = call.child_by_field_name("arguments")?;
        let mut values = map.elements;
        values.extend(argument(arguments, 1).map(at));
        Some(Lookup {
            key: at(argument(arguments, 0)?),
            values,
        })
    }

    /// Whether `named` is the name of a type that a file of the tree
    /// declares, such as `Suite` or `Outer.Suite`.
    fn is_type(&self, named: Node<'_>) -> bool {
        let Some(first) = leftmost(named).filter(|first| self.resolved.variable(*first).is_none())
        else {
            return false;
        };
        let path = match path_parts(named, self.source) {
            Some((mut path, last)) => {
                path.push(last);
                path
            }
            None => vec![text(first, self.source).into_owned()],
        };
        self.search.is_type(&path, first.start_byte())
    }

    /// Whether `named` is the name of a class, as far as can be told: a type
    /// of the tree, or a name that means nothing known and is written as that
    /// of a class.
    ///
    /// Any such name can be that of a field too, which comes from another
    /// file. So one with no dot is a class when it starts with a capital and
    /// has a small letter, or when it is imported. After a dot, as in
    /// `Suite.Sha256`, only a package before it tells.
    fn is_class(&self, named: Node<'_>) -> bool {
        if self.is_type(named) {
            return true;
        }
        let Some(first) = leftmost(named).filter(|first| self.resolved.variable(*first).is_none())
        else {
            return false;
        };
        let starts_with_capital = |name: &str| name.starts_with(char::is_uppercase);
        if let Some((before, last)) = path_parts(named, self.source) {
            // Two names, as in `java.util`: one can be a field.
            let is_package =
                before.len() > 1 && !before.iter().any(|name| starts_with_capital(name));
            return is_package && starts_with_capital(&last);
        }
        let name = text(first, self.source);
        let is_written_so = starts_with_capital(&name) && name.contains(char::is_lowercase);
        (is_written_so || self.imported_classes.contains(&*name)) && self.meant(named).is_none()
    }

    /// The field of this file that `named` means where [`File::meant`] does
    /// not tell: one that a class of this file declares and another extends,
    /// or one written `this.x`, `super.x` or `Outer.this.x`, also of a record
    /// or an anonymous class.
    ///
    /// It tells what can be set. It is not read for a name, since not all
    /// that sets such a field may be seen.
    pub(super) fn own_field(&self, named: Node<'_>) -> Option<VariableIndex> {
        let sure = |answer| match answer {
            Answer::Sure(Meant::Variable(variable)) => Some(variable),
            _ => None,
        };
        let place = named.start_byte();
        if named.kind() == "identifier" {
            return sure(self.search.field(&text(named, self.source), place, None));
        }
        let object = named.child_by_field_name("object")?;
        if object.kind() == "super" {
            let name = text(named.child_by_field_name("field")?, self.source);
            return sure(self.search.inherited_field(&name, place));
        }
        let of = |part| object.child_by_field_name(part);
        let outer = match object.kind() {
            "field_access" if of("field").is_some_and(|last| last.kind() == "this") => {
                let outer = of("object")?;
                let last = outer.child_by_field_name("field").unwrap_or(outer);
                Some(text(last, self.source))
            }
            _ if is_on_this(named) => None,
            _ => return None,
        };
        let (body, ty) = self.resolved.body_of_this(place, outer.as_deref())?;
        let name = text(named.child_by_field_name("field")?, self.source);
        let component = self.resolved.component(&body, name.to_string());
        if component.is_some() {
            return component;
        }
        if let Some(ty) = ty {
            let types = [ty.to_owned()];
            return sure(self.search.field_of(&types, &name, body.start, None));
        }
        // An anonymous class: a field of a class around it is not its own.
        sure(self.search.field(&name, body.start, None)).filter(|variable| {
            let declared = self.resolved.declared(*variable);
            declared.is_some_and(|field| field.scope == body || !field.scope.contains(&body.start))
        })
    }

    /// Whether `named`, which means nothing that is known, is taken for a
    /// field of another file, such as `Suite.NEW` or one that is inherited.
    pub(super) fn is_far_field(&self, named: Node<'_>) -> bool {
        if let Some(first) = leftmost(named) {
            return self.resolved.variable(first).is_none() && !self.is_class(named);
        }
        let object = named.child_by_field_name("object");
        is_on_this(named) || object.is_some_and(|object| object.kind() == "super")
    }

    /// Whether `call` is `names.size()` on a table of this file, whose size
    /// the code fixes.
    pub(super) fn is_size_of_table<'name>(&self, call: Node<'name>, reading: Pending<'name>) -> bool
    where
        'tree: 'name,
    {
        let is_size = call
            .child_by_field_name("name")
            .is_some_and(|name| text(name, self.source) == "size");
        is_size
            && call.child_by_field_name("object").is_some_and(|node| {
                let table = self.table(Pending { node, ..reading });
                table.is_some_and(|table| !table.is_open)
            })
    }
}

/// A lookup in a map: its key, and all that it can give.
#[derive(Debug)]
struct Lookup<'tree> {
    key: Pending<'tree>,
    values: Vec<Pending<'tree>>,
}

/// The variable that holds a table, and whether it can hold another.
#[derive(Debug, Clone, Copy)]
struct Holding {
    holder: VariableIndex,
    is_open: bool,
}

#[cfg(test)]
mod tests {
    use crate::search::tests::read;

    const CALL: &str = "MessageDigest.getInstance(n);";

    /// What the names of an array or a list read as while nothing but the
    /// file can change it, and otherwise.
    const SURE: &str = "MD5 SHA-1";
    const OPEN: &str = "MD5? SHA-1?";

    /// What the calls of a class `Seal` with `members` read, in order: each
    /// name, with a `?` after a default. `CALL` in it stands for one that is
    /// given `n`.
    fn seal(members: &str) -> String {
        sealed("import java.util.*;", members)
    }

    fn sealed(imports: &str, members: &str) -> String {
        read(&[("Seal.java", &file(imports, members))])
    }

    fn file(imports: &str, members: &str) -> String {
        format!(
            "package org.harborline.docks;\nimport java.security.*;\n{imports}\n\
             class Seal {{\n{}\n}}\n",
            members.replace("CALL", CALL)
        )
    }

    /// Checks each of `cases`: the members of a class, and what they read.
    fn check(cases: &[(&str, &str)]) {
        for (members, expected) in cases {
            assert_eq!(seal(members), *expected, "{members}");
        }
    }

    /// A class with fields that other code can set, and one that extends it.
    const BASE: &str = "static class Base { protected Kind kind; protected String key; }\n\
                        static class Pier extends Base { void a() { CALL } }";

    /// The same, where that has a field of its own with the same name.
    const HIDDEN: &str = "static class Base { protected Kind kind; }\n\
                          static class Pier extends Base {\n\
                          private final Kind kind = Kind.A; void a() { CALL } }";

    /// Tables, and what an index or a key can come from.
    const TABLES: &str = "private static final String[] ALL = { \"MD5\", \"SHA-1\" };\n\
         private static final List<String> LIST = List.of(\"MD5\", \"SHA-1\");\n\
         static final List<String> SHARED = Arrays.asList(\"MD5\", \"SHA-1\");\n\
         private static final Map<String, String> MAP = Map.of(\"a\", \"MD5\", \"b\", \"SHA-1\");\n\
         private static final Map<String, String> OF = Map.ofEntries(\n\
         Map.entry(\"a\", \"MD5\"), Map.entry(\"b\", \"SHA-1\"));\n\
         static final int FIRST = 0; private int at; int next; static final String KEY = \"a\";\n\
         enum Kind { A; String id() { return \"a\"; } String get() { return \"a\"; }\n\
         String of(int i) { return \"a\" + i; } }\n\
         static class Now { static String name() { return \"\"; } static String id() { return \"\"; } }\n\
         private static final Kind ONE = Kind.A; private final Docks made = new Docks();\n\
         private final Docks loaded = Docks.load(); private Docks filledIn;\n\
         private final Supplier<String> from = () -> KEY; private static final int[] AS = { 0 };\n\
         private static final Map<String, Integer> AT = Map.of(\"a\", 0, \"b\", 1);\n\
         private final Map<String, Integer> late = Map.of(\"a\", index());\n\
         static Map<String, Integer> filled = new HashMap<>();\n\
         private static final List<Integer> ORDER = List.of(1, 0);\n\
         int index() { return 1; } int indexOf(int i) { return next; }";

    /// Checks what a lookup in one of [`TABLES`] reads, in the argument and
    /// through a local: the parameter of its method, the lookup, the names.
    fn check_lookups(cases: &[(&str, &str, &str)]) {
        for (parameter, read, expected) in cases {
            for call in [
                format!("MessageDigest.getInstance({read});"),
                format!("String n = {read}; CALL"),
            ] {
                let members = format!("{TABLES}\nvoid a({parameter}) {{ {call} }}");
                assert_eq!(seal(&members), *expected, "{read}");
            }
        }
    }

    #[test]
    fn a_loop_over_a_table_gives_each_element() {
        let both = "MD5 SHA-1";
        for table in [
            "new String[] { \"MD5\", \"SHA-1\" }",
            "List.of(\"MD5\", \"SHA-1\")",
            "Set.of(\"MD5\", \"SHA-1\")",
            "Arrays.asList(\"MD5\", \"SHA-1\")",
            "java.util.List.of(\"MD5\", \"SHA-1\")",
            "(List.<String>of(\"MD5\", /* and */ \"SHA-1\"))",
            "List.of(new String[] { \"MD5\", \"SHA-1\" })",
            "Arrays.asList(new String[] { \"MD5\", \"SHA-1\" })",
            "List.of(\"MD5\", \"SHA-1\", \"MD5\")",
        ] {
            let members = format!("void a() {{ for (String n : {table}) {{ CALL }} }}");
            assert_eq!(seal(&members), both, "{table}");
            let members = format!("void a() {{ for (var n : {table}) {{ CALL }} }}");
            assert_eq!(seal(&members), both, "{table}");
        }
        check(&[
            (
                "private static final String[] ALL = { \"MD5\", \"SHA-1\" };\n\
                 void a() { for (String n : ALL) { CALL } }",
                both,
            ),
            (
                "private static final String[] ALL = { \"MD5\", \"SHA-1\" };\n\
                 void a() { for (String n : Seal.ALL) { CALL } }",
                both,
            ),
            (
                "private final List<String> all = List.of(\"MD5\", \"SHA-1\");\n\
                 void a() { for (String n : this.all) { CALL } }",
                both,
            ),
            (
                "void a() { String[] all = { \"MD5\", \"SHA-1\" }; for (String n : all) { CALL } }",
                both,
            ),
            (
                "void a() { List<String> all; all = List.of(\"MD5\", \"SHA-1\");\n\
                 for (String n : all) { CALL } }",
                both,
            ),
        ]);
    }

    #[test]
    fn a_lookup_gives_each_element_when_its_index_can_be_any() {
        let both = "MD5 SHA-1";
        check_lookups(&[
            ("int i", "ALL[i]", both),
            ("int i", "(ALL)[(i)]", both),
            ("int i", "LIST.get(i)", both),
            ("String k", "MAP.get(k)", both),
            ("String k", "OF.get(k)", both),
            ("Map<String, Integer> m", "ALL[m.get(\"at\")]", both),
            ("int i", "ALL[i % ALL.length]", both),
            ("int i", "ALL[-i]", both),
            ("int i", "ALL[next]", both),
            ("int i", "ALL[index()]", both),
            ("int[] all", "ALL[all[0]]", both),
            ("String k", "MAP.get(k.trim().toLowerCase())", both),
            ("String k", "MAP.get(\"a\" + k)", both),
            ("String k", "MAP.get(\"a\".concat(k))", both),
            ("Object o", "MAP.get(o.toString())", both),
            ("int i", "ALL[this.indexOf(0)]", both),
            // The code fixes these.
            ("int i", "ALL[0]", "unknown"),
            ("int i", "ALL[FIRST]", "unknown"),
            ("int i", "ALL[Docks.LAST]", "unknown"),
            ("int i", "ALL[ALL.length - 1]", "unknown"),
            ("int i", "ALL[at]", "unknown"),
            ("int i", "ALL[KEY.length()]", "unknown"),
            ("int i", "LIST.get(LIST.size() - 1)", "unknown"),
            ("int i", "LIST.get(1)", "unknown"),
            ("boolean b", "ALL[b ? 0 : 1]", "unknown"),
            ("String k", "MAP.get(\"a\")", "unknown"),
            ("String k", "MAP.get(KEY)", "unknown"),
            ("String k", "MAP.get(\"A\".toLowerCase())", "unknown"),
            ("String k", "MAP.get(Kind.A)", "unknown"),
            ("int i", "SHARED.get(SHARED.size() - 1)", "unknown"),
            ("int i", "SHARED.get(i)", OPEN),
            // Not a lookup of one element, or not of this table.
            ("int i", "LIST.get(i, i)", "unknown"),
            ("String k", "MAP.getOrDefault(k)", "unknown"),
            ("int i", "LIST[i]", "unknown"),
            ("int i", "ALL.get(i)", "unknown"),
            ("String k", "MAP.remove(k)", "unknown"),
            ("String k", "LIST.getOrDefault(k, k)", "unknown"),
        ]);
        check(&[
            (
                "private static final String[] ALL = { \"MD5\", \"SHA-1\" };\n\
                 void a() { for (int i = 0; i < ALL.length; i++) { MessageDigest.getInstance(ALL[i]); } }",
                both,
            ),
            (
                "void a() { int i = 0; while (i < 2) {\n\
                 String n = new String[] { \"MD5\", \"SHA-1\" }[i++]; CALL } }",
                both,
            ),
            (
                "void a(int i) { String n = List.of(\"MD5\", \"SHA-1\").get(i); CALL }",
                both,
            ),
            (
                "void a(String k) { String n = Map.of(k, \"MD5\", \"b\", \"SHA-1\").get(k); CALL }",
                both,
            ),
            // The one call of a `private` method fixes its index.
            (
                "private static final String[] ALL = { \"MD5\", \"SHA-1\" };\n\
                 private void a(int i) { String n = ALL[i]; CALL } void b() { a(1); }",
                "unknown",
            ),
            (
                "private static final String[] ALL = { \"MD5\", \"SHA-1\" };\n\
                 private static String pick(int i) { return ALL[i]; }\n\
                 void b(int i) { MessageDigest.getInstance(pick(1));\n\
                 MessageDigest.getInstance(pick(i)); }",
                "unknown MD5 SHA-1",
            ),
        ]);
    }

    #[test]
    fn what_a_method_makes_of_a_fixed_key_is_fixed_too() {
        let both = "MD5 SHA-1";
        check_lookups(&[
            ("Kind k", "ALL[k.ordinal()]", both),
            ("Kind k", "MAP.get(k.name())", both),
            ("int i", "ALL[ordinal()]", both),
            ("int i", "ALL[Docks.last()]", both),
            ("Kind k", "MAP.get(k.id())", both),
            ("int i", "MAP.get(Kind.A.of(i))", both),
            ("int i", "MAP.get(Now.name())", both),
            ("int i", "MAP.get(Seal.Now.name())", both),
            ("int i", "MAP.get(Now.id())", both),
            ("int i", "MAP.get(Seal.Now.id())", both),
            ("int i", "MAP.get(Docks.id())", both),
            ("int i", "MAP.get(Docks.name())", both),
            ("Docks d", "MAP.get(d.kind.id())", both),
            ("int i", "MAP.get(this.id())", both),
            ("int i", "MAP.get(made.id())", both),
            ("int i", "MAP.get(loaded.id())", both),
            ("int i", "MAP.get(filledIn.id())", both),
            ("int i", "MAP.get(from.get())", both),
            ("int i", "ALL[AT.getOrDefault(\"a\", i)]", both),
            ("int i", "ALL[late.get(\"a\")]", both),
            ("int i", "ALL[filled.get(\"a\")]", both),
            ("int i", "MAP.get(this)", both),
            ("int i", "MAP.get(Seal.this)", both),
            ("int i", "MAP.get(super.toString())", both),
            (
                "Map.Entry<String, Integer> e",
                "ALL[Map.ofEntries(Map.entry(\"b\", 0), e).get(\"a\")]",
                both,
            ),
            // The code fixes these.
            ("String k", "MAP.get(Kind.A.name())", "unknown"),
            ("String k", "MAP.get(Kind.A.toString())", "unknown"),
            ("String k", "MAP.get(\"a\".intern())", "unknown"),
            ("String k", "MAP.get(Kind.A.id())", "unknown"),
            ("String k", "MAP.get((Kind.A).get())", "unknown"),
            ("String k", "MAP.get(ONE.id())", "unknown"),
            ("String k", "MAP.get(Docks.SEAL.id())", "unknown"),
            ("String k", "MAP.get(SEAL_A.id())", "unknown"),
            ("String k", "MAP.get(SEAL_A.name())", "unknown"),
            ("String k", "MAP.get(Seal.class.getName())", "unknown"),
            ("String k", "MAP.get(\"a\".strip())", "unknown"),
            ("String k", "MAP.get(\"a\".stripLeading())", "unknown"),
            // All that these hold is written out, as in an array of indexes.
            ("String k", "ALL[AT.get(k)]", "unknown"),
            ("int i", "ALL[AS[i]]", "unknown"),
            ("int i", "ALL[Kind.A.ordinal()]", "unknown"),
            ("int i", "ALL[KEY.hashCode() & 1]", "unknown"),
            ("int i", "ALL[AT.get(\"a\")]", "unknown"),
            ("int i", "ALL[AT.getOrDefault(\"a\", 1)]", "unknown"),
            ("int i", "ALL[ORDER.get(i)]", "unknown"),
        ]);
    }

    #[test]
    fn a_method_is_as_fixed_as_the_object_it_is_called_on() {
        let both = "MD5 SHA-1";
        check_lookups(&[
            ("Kind k", "MAP.get(k.spec().id())", both),
            ("Kind[] all", "MAP.get(all[0].id())", both),
            ("List<Kind> all", "MAP.get(all.get(0).id())", both),
            ("boolean b, Kind k", "MAP.get((b ? k : Kind.A).id())", both),
            ("String s", "MAP.get(Kind.valueOf(s).id())", both),
            ("int i", "MAP.get(new Docks().spec().id())", both),
            ("int i", "MAP.get(spec().id())", both),
            ("int i", "MAP.get(Docks.load().id())", both),
            ("int i", "MAP.get(Kind.A.of(i).trim())", both),
            // The code fixes these.
            ("int i", "MAP.get(Kind.A.spec().id())", "unknown"),
            ("int i", "MAP.get(Docks.SEAL.spec().kind().id())", "unknown"),
            ("int i", "MAP.get(new Kind[] { Kind.A }[0].id())", "unknown"),
            ("int i", "MAP.get(List.of(Kind.A).get(0).id())", "unknown"),
            (
                "String s",
                "MAP.get(Map.of(\"a\", Kind.A).get(s).id())",
                "unknown",
            ),
            ("boolean b", "MAP.get((b ? Kind.A : null).id())", "unknown"),
            ("int i", "MAP.get(Kind.valueOf(\"A\").id())", "unknown"),
            ("int i", "MAP.get(Kind.A.id().stripLeading())", "unknown"),
        ]);
    }

    #[test]
    fn a_class_is_told_from_a_field_of_another_file() {
        let both = "MD5 SHA-1";
        check_lookups(&[
            ("int i", "MAP.get(LocalDate.now().toString())", both),
            (
                "int i",
                "MAP.get(java.time.LocalDate.now().toString())",
                both,
            ),
            ("int i", "ALL[java.time.Year.now().length() & 1]", both),
            ("int i", "MAP.get(java.util.UUID.randomUUID().id())", both),
            // A field that a class of another file has, as this one inherits.
            ("int i", "MAP.get(kind.id())", "unknown"),
            ("int i", "MAP.get(kind.name())", "unknown"),
            ("int i", "MAP.get(this.kind.id())", "unknown"),
            ("int i", "MAP.get(super.kind.id())", "unknown"),
            ("int i", "MAP.get(key.trim())", "unknown"),
            ("int i", "MAP.get(docks.kind.id())", "unknown"),
            ("int i", "MAP.get(docks.KIND.id())", "unknown"),
            ("int i", "MAP.get(docks.pier.kind.id())", "unknown"),
            (
                "int i",
                "MAP.get(org.harborline.Docks.SEAL.id())",
                "unknown",
            ),
            ("int i", "MAP.get(Docks.Sha256.id())", "unknown"),
        ]);
        for (imports, expected) in [
            ("import java.util.*;\nimport java.util.UUID;", both),
            (
                "import java.util.*;\nimport static org.harborline.Ids.UUID;",
                "unknown",
            ),
        ] {
            let members = format!(
                "{TABLES}\nvoid a() {{ String n = MAP.get(UUID.randomUUID().toString()); CALL }}"
            );
            assert_eq!(sealed(imports, &members), expected, "{imports}");
        }
    }

    #[test]
    fn a_field_that_hides_another_is_not_taken_for_it() {
        for (members, key) in [
            // A field of its own, or one around it, is not the one it inherits.
            (HIDDEN, "super.kind.id()"),
            (HIDDEN, "(super.kind).id()"),
            (
                "protected Kind kind; class Pier extends Seal {\n\
                 private final Kind kind = Kind.A; void a() { CALL } }",
                "super.kind.id()",
            ),
            (
                "static class Base { protected Kind kind; }\n\
                 void a() { new Base() { final Kind kind = Kind.A; void b() { CALL } }; }",
                "super.kind.id()",
            ),
            (
                "private static final Kind kind = Kind.A; static class Base { protected Kind kind; }\n\
                 static class Pier extends Base { void a() { CALL } }",
                "kind.id()",
            ),
        ] {
            let call = format!("String n = MAP.get({key}); CALL");
            let members = format!("{TABLES}\n{}", members.replace("CALL", &call));
            let found = sealed("import java.util.*;", &members);
            assert_eq!(found, "MD5 SHA-1", "{members}");
        }
        for (members, key) in [
            // Only this file sets a field of an anonymous class.
            (
                "void a() { new Object() { final Kind kind = Kind.A; void b() { CALL } }; }",
                "kind.id()",
            ),
            (
                "void a() { new Object() { Kind kind; { kind = Kind.A; } void b() { CALL } }; }",
                "this.kind.id()",
            ),
            // The field that is inherited is fixed, and one of its own is not.
            (
                "static class Base { protected final Kind kind = Kind.A; }\n\
                 static class Pier extends Base { protected Kind kind; void a() { CALL } }",
                "super.kind.id()",
            ),
            (
                "static class Pier extends Far { protected Kind kind; void a() { CALL } }",
                "super.kind.id()",
            ),
        ] {
            let call = format!("String n = MAP.get({key}); CALL");
            let members = format!("{TABLES}\n{}", members.replace("CALL", &call));
            let found = sealed("import java.util.*;", &members);
            assert_eq!(found, "unknown", "{members}");
        }
    }

    #[test]
    fn what_an_anonymous_class_builds_up_can_be_any() {
        for (fields, key, change, expected) in [
            ("int at = 0;", "ALL[at]", "at++;", "MD5 SHA-1"),
            ("int at;", "ALL[this.at]", "at += 1;", "MD5 SHA-1"),
            ("int at;", "ALL[at]", "this.at++;", "MD5 SHA-1"),
            ("int at;", "ALL[at]", "at = (at + 1) % 2;", "MD5 SHA-1"),
            ("int at;", "ALL[at]", "this.at = this.at + 1;", "MD5 SHA-1"),
            ("int at = 0;", "ALL[at]", "this.at = 1;", "unknown"),
            (
                "String key = \"\";",
                "MAP.get(key)",
                "key += s;",
                "MD5 SHA-1",
            ),
            ("int at = 0;", "ALL[at]", "at = 1;", "unknown"),
            (
                "String key = \"\";",
                "MAP.get(key)",
                "key = \"a\";",
                "unknown",
            ),
        ] {
            let members = format!(
                "{TABLES}\nvoid a() {{ new Object() {{ {fields}\n\
                 void b(String s) {{ String n = {key}; CALL {change} }} }}; }}"
            );
            let found = sealed("import java.util.*;", &members);
            assert_eq!(found, expected, "{members}");
        }
    }

    /// Checks what `code` reads in a method `a(String s)` of a class with
    /// the tables, a method `far` that is not shown and a `private` method
    /// `at(int i)` that looks up `ALL[i]`.
    fn check_code(cases: &[(&str, &str)]) {
        for (code, expected) in cases {
            let members = format!(
                "{TABLES}\nnative int far(); private static int turn;\n\
                 private static final Map<String, String> AK = Map.of(\"a\", \"MD5\", \"b\", \"SHA-1\");\n\
                 void a(String s) {{ {code} }}"
            );
            let found = sealed("import java.util.*;", &members);
            assert_eq!(found, *expected, "{code}");
        }
    }

    #[test]
    fn an_index_that_the_code_moves_on_once_is_fixed() {
        check_code(&[
            ("int i = 0; i++; String n = ALL[i]; CALL", "unknown"),
            ("int i = 2; --i; String n = ALL[i]; CALL", "unknown"),
            (
                "int i = ALL.length; i = i - 1; String n = ALL[i]; CALL",
                "unknown",
            ),
            (
                "int i = ALL.length; i -= 1; String n = ALL[i]; CALL",
                "unknown",
            ),
            (
                "int i = 0; String n = ALL[i++]; CALL n = ALL[i]; CALL",
                "unknown unknown",
            ),
            ("int[] i = { 0 }; String n = ALL[i[0]++]; CALL", "unknown"),
            (
                "int[] i = { 0 }; i[0] = i[0] + 1; String n = ALL[i[0]]; CALL",
                "unknown",
            ),
            (
                "String k = \"a\"; k = k + \"b\"; String n = MAP.get(k); CALL",
                "unknown",
            ),
            (
                "String k = \"a\"; k += \"b\"; String n = MAP.get(k); CALL",
                "unknown",
            ),
            // The local is new each time around.
            (
                "while (true) { int i = 0; i++; String n = ALL[i]; CALL }",
                "unknown",
            ),
            (
                "Runnable r = () -> { int i = 0; i++; String n = ALL[i]; CALL };",
                "unknown",
            ),
            // It is set to a number after the loop.
            (
                "int i = 0; while (far() > 0) { i = i + 1; } i = 0; String n = ALL[i]; CALL",
                "unknown",
            ),
            // What a loop starts with runs once.
            (
                "int i = 0; for (i++; far() > 0; ) { String n = ALL[i]; CALL }",
                "unknown",
            ),
            (
                "int i = 0; for (i = 0, i++; far() > 0; ) { String n = ALL[i]; CALL }",
                "unknown",
            ),
            (
                "int i = 0; for (int j : new int[i++]) { String n = ALL[i]; CALL }",
                "unknown",
            ),
        ]);
    }

    /// What `members` read where they take an element of `ALL` in the class
    /// `Seal`, with `turn` and `CELL` to move on.
    fn moved_on(members: &str) -> String {
        let all = format!(
            "{TABLES}\nnative int far(); private static int turn;\n\
             private static final int[] CELL = {{ 0 }};\n{members}"
        );
        sealed("import java.util.*;", &all)
    }

    #[test]
    fn an_index_that_each_object_of_a_type_moves_on_can_be_any() {
        for members in [
            "enum Suite { A, B; { String n = ALL[CELL[0]++]; CALL } }",
            "enum Suite { A, B; final int id = turn++; void b() { String n = ALL[id]; CALL } }",
            "{ turn++; } void b() { String n = ALL[turn]; CALL }",
            "{ CELL[0]++; } void b() { String n = ALL[CELL[0]]; CALL }",
            "Seal() { turn++; } void b() { String n = ALL[turn]; CALL }",
            "void b() { int[] i = { 0 }; class Pier { Pier() { i[0]++; } }\n\
             String n = ALL[i[0]]; CALL }",
            "private int own; Seal() { while (far() > 0) own++; }\n\
             void b() { String n = ALL[own]; CALL }",
            "static final Runnable ONE = new Runnable() { public void run() { turn++; } };\n\
             void b() { String n = ALL[turn]; CALL }",
            "void b() { int[] i = { 0 }; while (far() > 0) { new Object() { { i[0]++; } }; }\n\
             String n = ALL[i[0]]; CALL }",
            "enum Suite { A(() -> turn++); Suite(Object o) { } }\n\
             void b() { String n = ALL[turn]; CALL }",
            "enum Suite { A { void b() { String n = ALL[turn++]; CALL } }; }",
            "void b() { new Object() { int own = 0; { own += far(); }\n\
             void c() { String n = ALL[own]; CALL } }; }",
            "void b(int i) { var pier = new Object() { int own = 0; { own++; }\n\
             void c() { String n = ALL[own]; CALL } }; (pier).own = i; }",
            "static { while (far() > 0) turn++; } void b() { String n = ALL[turn]; CALL }",
        ] {
            assert_eq!(moved_on(members), "MD5 SHA-1", "{members}");
        }
    }

    #[test]
    fn an_index_that_the_code_moves_on_once_as_it_sets_up_a_type_is_fixed() {
        for members in [
            "static { turn++; } void b() { String n = ALL[turn]; CALL }",
            "private static final int ID = turn++; void b() { String n = ALL[ID]; CALL }",
            "static class Pier { static { turn++; } void b() { String n = ALL[turn]; CALL } }",
            "interface Pier { int ID = turn++; } void b() { String n = ALL[Pier.ID]; CALL }",
            "enum Suite { A(turn++); Suite(int i) { } } void b() { String n = ALL[turn]; CALL }",
            "enum Suite { A { { String n = ALL[turn++]; CALL } }; }",
            "private int own; { own++; } void b() { String n = ALL[own]; CALL }",
            "private int own; Seal() { own++; } void b() { String n = ALL[own]; CALL }",
            "private int own; Seal() { this.own += 1; } void b() { String n = ALL[own]; CALL }",
            "private int own; Seal() { String n = ALL[own++]; CALL }",
            "void b() { new Object() { int own = 0; { own++; }\n\
             void c() { String n = ALL[own]; CALL } }; }",
            "void b() { new Object() { int own; { this.own += 1; }\n\
             void c() { String n = ALL[this.own]; CALL } }; }",
            "void b() { int[] i = { 0 }; new Object() { { i[0]++; } };\n\
             String n = ALL[i[0]]; CALL }",
            "static final Object ONE = new Object() { { turn++; } };\n\
             void b() { String n = ALL[turn]; CALL }",
        ] {
            assert_eq!(moved_on(members), "unknown", "{members}");
        }
    }

    #[test]
    fn an_index_that_each_constant_of_an_enum_with_no_class_around_moves_on_can_be_any() {
        let file = "package org.harborline.docks;\nimport java.security.*;\n\
            enum Suite { A, B; private static final String[] ALL = { \"MD5\", \"SHA-1\" };\n\
            static class Dock { private static int turn; }\n\
            { Dock.turn++; } void b() { String n = ALL[Dock.turn]; CALL } }\n";
        let file = file.replace("CALL", CALL);
        assert_eq!(read(&[("Suite.java", &file)]), "MD5 SHA-1");
    }

    #[test]
    fn an_index_that_code_can_move_on_again_can_be_any() {
        check_code(&[
            (
                "for (int i = 0; i < 2; ) { String n = ALL[i]; CALL i++; }",
                "MD5 SHA-1",
            ),
            (
                "int i = 0; for (int j = 0; j < 2; j++) { String n = ALL[i]; CALL i++; }",
                "MD5 SHA-1",
            ),
            (
                "int i = 0; for (int j : AS) { String n = ALL[i++]; CALL }",
                "MD5 SHA-1",
            ),
            (
                "int i = 0; do { String n = ALL[i]; CALL } while (++i < 2);",
                "MD5 SHA-1",
            ),
            (
                "int[] i = { 0 }; Runnable r = () -> { String n = ALL[i[0]++]; CALL };",
                "MD5 SHA-1",
            ),
            (
                "int[] i = { 0 }; class Pier { void b() { String n = ALL[i[0]]; CALL i[0]++; } }",
                "MD5 SHA-1",
            ),
            (
                "class Pier { final int i = turn++; void b() { String n = ALL[i]; CALL } }",
                "MD5 SHA-1",
            ),
            ("String n = ALL[at++]; CALL", "MD5 SHA-1"),
            (
                "Seal other = new Seal(); String n = ALL[other.next++]; CALL",
                "MD5 SHA-1",
            ),
            (
                "int[] i = { 0 }; class Pier { { i[0]++; }\n\
                 void b() { String n = ALL[i[0]]; CALL } }",
                "MD5 SHA-1",
            ),
            (
                "for (int j : new int[at = at + 1]) { String n = ALL[at]; CALL }",
                "MD5 SHA-1",
            ),
            (
                "int[] i = { 0 };\n\
                 for (Runnable r = () -> i[0]++; far() > 0; r.run()) { String n = ALL[i[0]]; CALL }",
                "MD5 SHA-1",
            ),
            (
                "} Seal() { String n = ALL[turn]; CALL turn = turn + 1;",
                "MD5 SHA-1",
            ),
            (
                "} private final int id = turn++; void b() { String n = ALL[id]; CALL",
                "MD5 SHA-1",
            ),
            (
                "record Pier(int i) { private static int now; Pier { String n = ALL[now]; CALL now = now + 1; } }",
                "MD5 SHA-1",
            ),
        ]);
    }

    #[test]
    fn a_key_put_together_from_one_that_can_be_any_can_be_any() {
        check_code(&[
            (
                "String k = \"a\"; k += s; String n = MAP.get(k); CALL",
                "MD5 SHA-1",
            ),
            (
                "String k = \"a\"; k = k + s; k += \"b\"; String n = MAP.get(k); CALL",
                "MD5 SHA-1",
            ),
            (
                "String k = s; k += \"b\"; String n = MAP.get(k); CALL",
                "MD5 SHA-1",
            ),
            ("String k; String n = MAP.get(k = s); CALL", "MD5 SHA-1"),
            (
                "String k = \"\"; String n = MAP.get(k += s); CALL",
                "MD5 SHA-1",
            ),
            (
                "String k = s; String n = MAP.get(k += \"b\"); CALL",
                "MD5 SHA-1",
            ),
            ("String k; String n = MAP.get(k = \"a\"); CALL", "unknown"),
            (
                "String k = s; String n = MAP.get(k = \"a\"); CALL",
                "unknown",
            ),
            (
                "} private void b(String k) { k += \"b\"; String n = MAP.get(k); CALL }\n\
                 void c() { b(\"a\"); List.of(\"a\").forEach(this::b);",
                "MD5 SHA-1",
            ),
            // A parameter also has what it is passed.
            (
                "s += \"b\"; String n = MAP.get(s); CALL } private void b(String k) {\n\
                 k += \"b\"; String n = MAP.get(k); CALL } void c() { b(\"a\");",
                "MD5 SHA-1 unknown",
            ),
            (
                "b(s); } private void b(String k) { k += \"b\"; String n = MAP.get(k); CALL",
                "MD5 SHA-1",
            ),
            (
                "b(0); } private void b(int i) { i++; String n = ALL[i]; CALL",
                "unknown",
            ),
            (
                "b(far()); } private void b(int i) { String n = ALL[++i]; CALL",
                "MD5 SHA-1",
            ),
        ]);
        // Of more pieces than are looked at, what the last one is can't tell.
        for (count, expected) in [(9, "MD5 SHA-1"), (99, "unknown")] {
            let pieces = "k += \"b\"; ".repeat(count);
            let code = format!("String k = \"a\"; {pieces} k += s; String n = MAP.get(k); CALL");
            check_code(&[(&code, expected)]);
            let sets = "k = \"b\"; ".repeat(count);
            let code = format!(
                "new Object() {{ String k = \"a\"; void b(String s) {{\n\
                 {sets} k = s; String n = MAP.get(k); CALL }} }};"
            );
            check_code(&[(&code, expected)]);
        }
    }

    #[test]
    fn an_index_that_the_code_moves_on_can_be_any() {
        for (setup, index, change, expected) in [
            ("int i = 0;", "i", "i = i + 1;", "MD5 SHA-1"),
            ("int i = 0;", "i", "i = (int) (1 + (i));", "MD5 SHA-1"),
            ("int i = 0;", "i", "i = (i + 1) % ALL.length;", "MD5 SHA-1"),
            ("int i = 0;", "i", "i = i == 1 ? 0 : i + 1;", "MD5 SHA-1"),
            ("int i = 1;", "i", "i = -i + 1;", "MD5 SHA-1"),
            ("", "at", "at = at + 1;", "MD5 SHA-1"),
            ("", "at", "this.at = (this.at + 1) % 2;", "MD5 SHA-1"),
            ("int i = at;", "i", "at = i + at;", "MD5 SHA-1"),
            // By way of other names.
            ("int i; i = at;", "i", "at = i + 1;", "MD5 SHA-1"),
            ("", "at", "last = at; at = last + 1;", "MD5 SHA-1"),
            ("int i = at;", "i", "at = i + 1;", "MD5 SHA-1"),
            ("int i = at; int j = i;", "j", "at = j + 1;", "MD5 SHA-1"),
            ("int i = (at + 1) % 2;", "i", "at = i;", "MD5 SHA-1"),
            ("int i = at; i++;", "i", "at = i;", "MD5 SHA-1"),
            ("int i = this.at;", "at", "this.at = i + 1;", "MD5 SHA-1"),
            ("", "at = (at + 1) % 2", "", "MD5 SHA-1"),
            ("", "at ^= 1", "", "MD5 SHA-1"),
            ("int i = FIRST;", "at", "at = i + 1;", "unknown"),
            // Other code can set `next`.
            ("int i = next;", "at", "at = i + 1;", "MD5 SHA-1"),
            ("int i = at;", "at", "at = i;", "unknown"),
            ("", "at", "at = made.at + 1;", "unknown"),
            ("", "this.cell[0]", "this.cell[0] = 1;", "unknown"),
            ("", "at = 1", "", "unknown"),
            // An element, which a lambda can change.
            ("int[] i = { 0 };", "i[0]", "i[0]++;", "MD5 SHA-1"),
            ("int[] i = new int[1];", "(i)[0]", "--(i[0]);", "MD5 SHA-1"),
            ("int[] i = { 0 };", "i[0]", "i[0] += 1;", "MD5 SHA-1"),
            ("int[] i = { 0 };", "i[0]", "i[0] = i[0] + 1;", "MD5 SHA-1"),
            ("", "cell[0]", "cell[0]++;", "MD5 SHA-1"),
            ("", "cell[0]", "this.cell[0]++;", "MD5 SHA-1"),
            (
                "",
                "this.cell[0]",
                "this.cell[0] = this.cell[0] + 1;",
                "MD5 SHA-1",
            ),
            // One that is set again is not moved on.
            ("int i = 0;", "i", "i = 1;", "unknown"),
            ("int i = 0;", "i", "i = i == 0 ? 1 : 0;", "unknown"),
            ("int i = 0, n = 0;", "i", "i = n + 1;", "unknown"),
            ("int i = 0;", "i", "i = i;", "unknown"),
            // Nor is a field by a local of its name.
            ("int at = 0;", "this.at", "this.at = at + 1;", "unknown"),
            (
                "int[] cell = { 0 };",
                "cell[0]",
                "this.cell[0]++;",
                "unknown",
            ),
            ("", "at", "at = 1;", "unknown"),
            ("int[] i = { 0 };", "i[0]", "i[0] = 1;", "unknown"),
            ("int[] i = { 0 }, n = { 0 };", "i[0]", "n[0]++;", "unknown"),
            (
                "int[] i = { 0 }, n = { 0 };",
                "i[0]",
                "i[0] = n[0] + 1;",
                "unknown",
            ),
            // An array of one of the names in another place.
            (
                "int[] i = { 0 }; { int[] cell = { 0 }; cell[0]++; }",
                "cell[0]",
                "",
                "unknown",
            ),
            // Its value is known where it is read.
            ("int i = 0; i = i + 1; i = 0;", "i", "", "unknown"),
        ] {
            let members = format!(
                "{TABLES}\nprivate final int[] cell = {{ 0 }}; private int last;\n\
                 void a() {{ {setup} while (true) {{ String n = ALL[{index}]; CALL {change} }} }}"
            );
            let found = sealed("import java.util.*;", &members);
            assert_eq!(found, expected, "{members}");
        }
    }

    #[test]
    fn a_field_of_this_file_is_found_however_it_is_reached() {
        for (members, key) in [
            (
                "record Berth(Kind kind) { void a() { CALL } }",
                "this.kind.id()",
            ),
            ("record Berth(String key) { void a() { CALL } }", "this.key"),
            (
                "record Berth(String key) { void a() { CALL } }",
                "this.key.trim()",
            ),
            (
                "record Berth(String key) { class Pier { void a() { CALL } } }",
                "Berth.this.key",
            ),
            (
                "void a(Kind k) { new Object() { Kind kind = k; void b() { CALL } }; }",
                "this.kind.id()",
            ),
            (
                "void a(Kind k) { new Object() { Kind kind; { kind = k; } void b() { CALL } }; }",
                "kind.id()",
            ),
            (
                "protected Kind kind; class Pier { void a() { CALL } }",
                "Seal.this.kind.id()",
            ),
            (
                "protected Kind kind; class Pier { void a() { CALL } }",
                "docks.Seal.this.kind.id()",
            ),
            // Inherited from a class of the same file.
            (BASE, "kind.id()"),
            (
                "protected Kind kind; static class Pier extends Seal { void a() { CALL } }",
                "this.kind.id()",
            ),
            (
                "static class Base { protected Kind kind; }\n\
                 void a() { new Base() { void b() { CALL } }; }",
                "this.kind.id()",
            ),
            (BASE, "this.kind.id()"),
            (BASE, "super.kind.id()"),
            (BASE, "(this).kind.id()"),
            (BASE, "Pier.this.kind.id()"),
            (BASE, "key"),
            (BASE, "this.key"),
        ] {
            let call = format!("String n = MAP.get({key}); CALL");
            let members = format!("{TABLES}\n{}", members.replace("CALL", &call));
            let found = sealed("import java.util.*;", &members);
            assert_eq!(found, "MD5 SHA-1", "{members}");
        }
        for (members, key) in [
            // Only this file sets it, to one constant.
            (
                "private final Kind kind = Kind.A; class Pier { void a() { CALL } }",
                "Seal.this.kind.id()",
            ),
            // The field of the class around it is not one of this object.
            (
                "protected Kind kind; class Pier extends Far { void a() { CALL } }",
                "this.kind.id()",
            ),
            (
                "protected Kind kind; class Pier extends Far { void a() { CALL } }",
                "Pier.this.kind.id()",
            ),
            (
                "protected Kind kind; class Pier { void a() { CALL } }",
                "docks.pier.kind.id()",
            ),
            (
                "protected Kind kind; void a() { new Far() { void b() { CALL } }; }",
                "this.kind.id()",
            ),
        ] {
            let call = format!("String n = MAP.get({key}); CALL");
            let members = format!("{TABLES}\n{}", members.replace("CALL", &call));
            let found = sealed("import java.util.*;", &members);
            assert_eq!(found, "unknown", "{members}");
        }
    }

    #[test]
    fn a_key_is_what_a_local_or_a_parameter_can_hold() {
        for key in ["kind", "kind.name()", "kind.id()"] {
            for (parameters, code, expected) in [
                (
                    "boolean b",
                    "Kind kind = null; if (b) kind = Kind.A;",
                    "unknown",
                ),
                (
                    "int i",
                    "Kind kind = switch (i) { case 0 -> /* one */ Kind.A; case 1 -> throw new Error();\n\
                     default -> { if (i > 3) { yield null; } yield Kind.A; } };",
                    "unknown",
                ),
                (
                    "int i, Kind k",
                    "Kind kind = switch (i) { case 0: yield Kind.A; default: { yield k; } };",
                    "MD5 SHA-1",
                ),
                // Whose `yield` that is would have to be told.
                (
                    "int i, Kind k",
                    "Kind kind = switch (i) { default -> { switch (i) { default: yield k; } } };",
                    "unknown",
                ),
                (
                    "Kind k",
                    "Kind kind = null; if (k != null) kind = k;",
                    "MD5 SHA-1",
                ),
            ] {
                let members = format!(
                    "{TABLES}\nvoid a({parameters}) {{ {code} String n = MAP.get({key}); CALL }}"
                );
                assert_eq!(seal(&members), expected, "{code} {key}");
            }
            let members = format!(
                "{TABLES}\nprivate void b(Kind kind) {{ String n = MAP.get({key}); CALL }}\n\
                 void a() {{ b(Kind.A); b(null); }}"
            );
            assert_eq!(seal(&members), "unknown", "{key}");
        }
        // Set in ways that are not followed.
        for (code, more) in [
            (
                "Kind kind = Kind.A; for (;;) { String n = MAP.get(KEY); CALL kind = Kind.B; }",
                "",
            ),
            (
                "String n = MAP.get(KEY); CALL",
                "private Kind kind = Kind.A; void set(Seal copy) { copy.kind = Kind.B; }",
            ),
        ] {
            for key in ["kind", "kind.name()", "kind.id()"] {
                let code = code.replace("KEY", key);
                let members = format!("{TABLES}\n{more}\nvoid a() {{ {code} }}");
                assert_eq!(seal(&members), "unknown", "{code}");
            }
        }
        // Only code that is not read can fill it.
        let members = format!(
            "{TABLES}\nprivate Kind kind = null; void a() {{ String n = MAP.get(kind.id()); CALL }}"
        );
        assert_eq!(seal(&members), "MD5 SHA-1");
    }

    #[test]
    fn a_fallback_stands_beside_the_values_of_a_map() {
        let map = "private static final Map<String, String> MAP = Map.of(\"a\", \"MD5\");";
        for (read, expected) in [
            ("MAP.getOrDefault(k, \"SHA-1\")", "MD5 SHA-1"),
            ("MAP.getOrDefault(k, \"MD5\")", "MD5"),
            ("MAP.getOrDefault(k, null)", "MD5"),
            ("MAP.getOrDefault(k, k)", "MD5?"),
            ("MAP.getOrDefault(k, Lib.SEAL)", "MD5?"),
            ("MAP.getOrDefault(k, \"a\\tb\")", "MD5?"),
            ("MAP.getOrDefault(\"a\", \"SHA-1\")", "unknown"),
        ] {
            let members = format!("{map}\nvoid a(String k) {{ String n = {read}; CALL }}");
            assert_eq!(seal(&members), expected, "{read}");
        }
    }

    #[test]
    fn an_element_is_read_as_any_other_name() {
        for (elements, expected) in [
            ("ONE, \"SHA-1\"", "MD5 SHA-1"),
            ("two, \"SHA-1\"", "SHA-256 SHA-1"),
            ("pick(), \"SHA-1\"", "SHA-224 SHA-1"),
            ("i > 0 ? \"MD5\" : \"MD2\", \"SHA-1\"", "MD5 MD2 SHA-1"),
            ("null, \"SHA-1\"", "SHA-1"),
            // What cannot be read makes the others defaults.
            ("Lib.EC, \"SHA-1\"", "SHA-1?"),
            ("\"a\\tb\", \"SHA-1\"", "SHA-1?"),
            ("given, \"SHA-1\"", "SHA-1?"),
            ("later, \"SHA-1\"", "SHA-1?"),
            ("Lib.EC, given", "unknown"),
            ("", "unknown"),
        ] {
            let members = format!(
                "static final String ONE = \"MD5\";\n\
                 private static String pick() {{ return \"SHA-224\"; }}\n\
                 void a(int i, String given) {{ String two = \"SHA-256\"; String later = \"MD4\";\n\
                 while (i > 0) {{ for (String n : new String[] {{ {elements} }}) {{ CALL }}\n\
                 later += i; }} }}"
            );
            assert_eq!(seal(&members), expected, "{elements}");
        }
    }

    /// What a loop over the array `ALL` with `modifiers` reads, in a class
    /// with the members `more` too.
    fn looped(modifiers: &str, more: &str) -> String {
        seal(&format!(
            "{modifiers} String[] ALL = {{ \"MD5\", \"SHA-1\" }};\n{more}\n\
             void a() {{ for (String n : ALL) {{ CALL }} }}"
        ))
    }

    #[test]
    fn an_array_that_only_the_file_reads_stays_certain() {
        for (modifiers, more, expected) in [
            ("private static final", "", SURE),
            ("private final", "", SURE),
            ("static final", "", OPEN),
            ("public static final", "", OPEN),
            ("final", "", OPEN),
            // These only read it.
            (
                "private static final",
                "int b() { return ALL.length; }",
                SURE,
            ),
            (
                "private static final",
                "String b() { return ALL[0]; }",
                SURE,
            ),
            (
                "private static final",
                "String b() { return (ALL)[0].trim(); }",
                SURE,
            ),
            (
                "private static final",
                "boolean b() { return ALL == null; }",
                SURE,
            ),
            (
                "private static final",
                "String[] b() { return ALL.clone(); }",
                SURE,
            ),
            (
                "private static final",
                "void b() { int i = 0; String s = ALL[i++]; }",
                SURE,
            ),
            (
                "private static final",
                "void b() { for (String s : Seal.ALL) { } }",
                SURE,
            ),
            // Another variable or a method of that name.
            (
                "private static final",
                "void b(String[] ALL) { ALL[0] = \"\"; }",
                SURE,
            ),
            (
                "private static final",
                "void ALL() { ALL(); this.ALL(); }",
                SURE,
            ),
            (
                "private static final",
                "Runnable b = Seal::ALL; static void ALL() { }",
                SURE,
            ),
            ("private static final", "@Docks(ALL = 1) void b() { }", SURE),
        ] {
            assert_eq!(looped(modifiers, more), expected, "{modifiers} {more}");
        }
    }

    #[test]
    fn an_array_written_to_or_given_away_gives_defaults() {
        for more in [
            "void b() { ALL[0] = \"MD2\"; }",
            "void b() { (ALL)[0] = \"MD2\"; }",
            "void b() { (ALL[0]) = \"MD2\"; }",
            "void b() { Seal.ALL[0] = \"MD2\"; }",
            "void b() { ALL[0] += \"2\"; }",
            "String[] b() { return ALL; }",
            "String[] b() { return (ALL); }",
            "void b() { Docks.fill(ALL); }",
            "void b() { Docks.fill(Seal.ALL); }",
            "String[] copy = ALL;",
            "void b() { String[] copy; copy = ALL; }",
            "Object b = new Object[] { ALL };",
            "Supplier<String[]> b = () -> ALL;",
            "Supplier<Object> b = ALL::clone;",
            "Object b(boolean c) { return c ? ALL : null; }",
        ] {
            assert_eq!(looped("private static final", more), OPEN, "{more}");
        }
    }

    #[test]
    fn a_list_that_cannot_change_stays_certain_wherever_it_goes() {
        for (list, more, expected) in [
            (
                "List.of(\"MD5\", \"SHA-1\")",
                "List<String> b() { return ALL; }",
                SURE,
            ),
            (
                "Set.of(\"MD5\", \"SHA-1\")",
                "void b() { Docks.fill(ALL); }",
                SURE,
            ),
            ("Arrays.asList(\"MD5\", \"SHA-1\")", "", SURE),
            (
                "Arrays.asList(\"MD5\", \"SHA-1\")",
                "boolean b(String s) { return ALL.contains(s) && ALL.size() > 1; }",
                SURE,
            ),
            (
                "Arrays.asList(\"MD5\", \"SHA-1\")",
                "long b() { return ALL.stream().count(); }",
                SURE,
            ),
            (
                "Arrays.asList(\"MD5\", \"SHA-1\")",
                "void b() { ALL.set(0, \"MD2\"); }",
                OPEN,
            ),
            (
                "Arrays.asList(\"MD5\", \"SHA-1\")",
                "Collection<String> b() { return ALL; }",
                OPEN,
            ),
        ] {
            let members = format!(
                "private static final Collection<String> ALL = {list};\n{more}\n\
                 void a() {{ for (String n : ALL) {{ CALL }} }}"
            );
            assert_eq!(seal(&members), expected, "{list} {more}");
            // Where other files can reach it, so can one that changes it.
            let is_fixed = !list.starts_with("Arrays");
            let members = members.replace("private static", "static");
            assert_eq!(seal(&members), if is_fixed { SURE } else { OPEN }, "{list}");
        }
    }

    #[test]
    fn an_array_held_in_a_second_place_gives_defaults() {
        check(&[
            // Held in a second place, by which it can be changed.
            (
                "private static final String[] ALL = { \"MD5\", \"SHA-1\" };\n\
                 void a() { String[] all = ALL; for (String n : all) { CALL } }",
                OPEN,
            ),
            (
                "private static final List<String> ALL = List.of(\"MD5\", \"SHA-1\");\n\
                 void a() { List<String> all = ALL; for (String n : all) { CALL } }",
                SURE,
            ),
            (
                "private static final String[] ALL = { \"MD5\", \"SHA-1\" };\n\
                 private static final List<String> LIST = Arrays.asList(ALL);\n\
                 void a() { for (String n : LIST) { CALL } }",
                OPEN,
            ),
            // `var` tells no array from another value.
            (
                "void a() { var all = new String[] { \"MD5\", \"SHA-1\" };\n\
                 for (String n : Arrays.asList(all)) { CALL } }",
                OPEN,
            ),
            (
                "void a() { var one = \"MD5\"; for (String n : List.of(one)) { CALL } }",
                "MD5",
            ),
            // A list over the copy that `List.of` makes of an array.
            (
                "static final List<String> ALL = List.of(new String[] { \"MD5\", \"SHA-1\" });\n\
                 void a() { for (String n : ALL) { CALL } }",
                SURE,
            ),
            (
                "void a() { String all[] = { \"MD5\", \"SHA-1\" };\n\
                 for (String n : List.of(all)) { CALL } }",
                OPEN,
            ),
            // Set through `this`, or where the array goes on as a value.
            (
                "private final String[] all; Seal() { this.all = new String[] { \"MD5\", \"SHA-1\" }; }\n\
                 String[] get() { return all; } void a() { for (String n : all) { CALL } }",
                OPEN,
            ),
            (
                "void a() { String[] all; Docks.fill(all = new String[] { \"MD5\", \"SHA-1\" });\n\
                 for (String n : all) { CALL } }",
                OPEN,
            ),
            // A nested class can set the one around it.
            (
                "private final String[] all = { \"MD5\", \"SHA-1\" };\n\
                 static class In { void b(Seal s) { s.all[0] = \"\"; } }\n\
                 void a() { for (String n : all) { CALL } }",
                OPEN,
            ),
            (
                "private String[] all() { String[] all = { \"MD5\", \"SHA-1\" };\n\
                 for (String n : all) { CALL } return all; }",
                OPEN,
            ),
        ]);
    }

    #[test]
    fn a_table_reaches_a_parameter_through_the_calls_in_the_file() {
        let loops = "{ for (String n : all) { CALL } }";
        for (members, expected) in [
            (
                "private void a(List<String> all) LOOPS\n\
                 void b() { a(List.of(\"MD5\", \"SHA-1\")); }",
                "MD5 SHA-1",
            ),
            (
                "private void a(String[] all) LOOPS\n\
                 void b() { a(new String[] { \"MD5\" }); a(new String[] { \"SHA-1\" }); }",
                "MD5 SHA-1",
            ),
            (
                "void a(List<String> all) LOOPS\nvoid b() { a(List.of(\"MD5\", \"SHA-1\")); }",
                "MD5? SHA-1?",
            ),
            (
                "private void a(List<String> all) LOOPS\n\
                 void b(List<String> more) { a(List.of(\"MD5\", \"SHA-1\")); a(more); }",
                "MD5? SHA-1?",
            ),
            (
                "private static final List<String> ALL = List.of(\"MD5\", \"SHA-1\");\n\
                 private void a(List<String> all) LOOPS\nvoid b() { a(ALL); }",
                "MD5 SHA-1",
            ),
            // A fallback for what other code passes.
            (
                "void a(List<String> all) {\n\
                 if (all == null) all = List.of(\"MD5\"); for (String n : all) { CALL } }",
                "MD5?",
            ),
            // Each constructor gives the field another table.
            (
                "final List<String> all; Seal() { all = List.of(\"MD5\"); }\n\
                 Seal(int i) { all = List.of(\"SHA-1\"); } void a() LOOPS",
                "MD5 SHA-1",
            ),
            // The array is passed on, so it is held in two places.
            (
                "private static final String[] ALL = { \"MD5\", \"SHA-1\" };\n\
                 private void a(String[] all) LOOPS\nvoid b() { a(ALL); }",
                "MD5? SHA-1?",
            ),
            (
                "private void a(String[] all) { all[0] = \"\"; for (String n : all) { CALL } }\n\
                 void b() { a(new String[] { \"MD5\", \"SHA-1\" }); }",
                "MD5? SHA-1?",
            ),
            (
                "private final List<String> all;\n\
                 private Seal(List<String> all) { this.all = all; }\n\
                 static Seal b() { return new Seal(List.of(\"MD5\", \"SHA-1\")); }\n\
                 void a() LOOPS",
                "MD5 SHA-1",
            ),
            ("void a(List<String> all) LOOPS", "unknown"),
            // Two shapes for one parameter.
            (
                "private void a(Object all, int i) { String n = all.get(i); CALL }\n\
                 void b(int i) { a(List.of(\"MD5\"), i); a(Map.of(\"a\", \"SHA-1\"), i); }",
                "unknown",
            ),
        ] {
            let members = members.replace("LOOPS", loops);
            assert_eq!(seal(&members), expected, "{members}");
        }
    }

    #[test]
    fn a_name_that_may_hold_something_else_is_not_read_as_a_table() {
        for members in [
            // Set twice, or changed in the loop.
            "void a(boolean b) { String[] all = { \"MD5\" }; if (b) all = new String[] { \"SHA-1\" };\n\
             for (String n : all) { CALL } }",
            "void a() { for (String n : List.of(\"MD5\")) { n = n + \"withRSA\"; CALL } }",
            "void a() { for (String n : List.of(\"MD5\")) { CALL n = null; } }",
            // A field that is not `final`, a list that is filled, a map's keys.
            "private String[] all = { \"MD5\" }; void a() { for (String n : all) { CALL } }",
            "void a() { List<String> all = new ArrayList<>(); all.add(\"MD5\");\n\
             for (String n : all) { CALL } }",
            "void a() { for (String n : new ArrayList<>(List.of(\"MD5\"))) { CALL } }",
            "void a() { for (String n : Map.of(\"MD5\", \"SHA-1\").keySet()) { CALL } }",
            "void a() { for (String n : Map.of(\"MD5\", \"SHA-1\")) { CALL } }",
            // No element is written.
            "void a() { for (String n : new String[2]) { CALL } }",
            "void a(int i) { String n = new String[][] { { \"MD5\" } }[i][i]; CALL }",
            "void a(Object[] all) { for (Object n : List.of(all)) { CALL } }",
            "private void a(String... all) { for (String n : all) { CALL } } void b() { a(\"MD5\"); }",
            "void a() { for (String n : List.of(\"MD5\")) { n += \"withRSA\"; CALL } }",
        ] {
            assert_eq!(seal(members), "unknown", "{members}");
        }
        // An entry that is not written out gives a name not shown.
        for entry in [
            "e",
            "Docks.entry(\"b\", \"SHA-1\")",
            "Map.pair(\"b\", \"SHA-1\")",
        ] {
            let members = format!(
                "void a(String k, Map.Entry<String, String> e) {{\n\
                 String n = Map.ofEntries(Map.entry(\"a\", \"MD5\"), {entry}).get(k); CALL }}"
            );
            assert_eq!(seal(&members), "MD5?", "{entry}");
            // Nor is it taken for a constant that has its name.
            let members = format!(
                "static final String e = \"SHA-1\";\n\
                 void a(String k, Map.Entry<String, String> e) {{\n\
                 String n = Map.ofEntries({entry}, Map.entry(\"a\", \"MD5\")).get(k); CALL }}"
            );
            assert_eq!(seal(&members), "MD5?", "{entry}");
        }
    }

    #[test]
    fn a_key_from_each_constant_of_an_enum_can_be_any() {
        for kind in ["Kind", "Docks.Kind"] {
            for key in ["k", "k.name()", "k.id()"] {
                let members = format!(
                    "enum Kind {{ A, B; String id() {{ return \"a\"; }} }}\n\
                     private static final Map<Object, String> MAP = Map.of(1, \"MD5\", 2, \"SHA-1\");\n\
                     void a() {{ for ({kind} k : {kind}.values()) {{\n\
                     MessageDigest.getInstance(MAP.get({key})); }} }}"
                );
                assert_eq!(seal(&members), "MD5 SHA-1", "{kind} {key}");
            }
        }
    }

    #[test]
    fn a_method_of_a_constant_can_give_any_other_constant() {
        let members = "enum Kind { A(\"MD5\"), B(\"SHA-1\"); final String t; Kind(String t) { this.t = t; }\n\
             Kind next() { return this == A ? B : A; } }\n\
             void a() { Kind k = Kind.A.next(); MessageDigest.getInstance(k.t); }\n\
             void b() { Kind k = Kind.A; k = k.next(); MessageDigest.getInstance(k.t); }";
        assert_eq!(seal(members), "MD5 SHA-1 MD5 SHA-1");
    }

    #[test]
    fn a_key_from_a_method_of_an_enum_goes_by_the_constant() {
        let kind = "enum Kind { A(\"a\"), B(\"b\"); final String id; Kind(String id) { this.id = id; }\n\
             String id() { return id; }\n\
             private static final Map<String, String> MAP = Map.of(\"a\", \"MD5\", \"b\", \"SHA-1\");\n\
             String digest() { return MAP.get(id()); }\n\
             static void c() { MessageDigest.getInstance(MAP.get(A.id())); } }";
        // Of the constants that a reference to the method can pass, none is
        // read beside one that a call does.
        for (more, call, expected) in [
            ("", "b(Kind.A);", "unknown unknown MD5 SHA-1 unknown"),
            (
                "Consumer<Kind> all = this::b;",
                "b(Kind.A);",
                "unknown unknown MD5 SHA-1 unknown",
            ),
            (
                "Consumer<Kind> all = this::b;",
                "",
                "unknown MD5 SHA-1 MD5 SHA-1 unknown",
            ),
        ] {
            let members = format!(
                "{kind}\n{more}\n\
                 private void b(Kind k) {{ MessageDigest.getInstance(Kind.MAP.get(k.id())); }}\n\
                 void a(Kind k) {{ {call} MessageDigest.getInstance(k.digest());\n\
                 MessageDigest.getInstance(Kind.B.digest()); }}"
            );
            assert_eq!(seal(&members), expected, "{more}");
        }
    }

    #[test]
    fn a_map_of_constants_is_read_when_its_key_can_be_any() {
        for (key, expected) in [("k", "MD5 SHA-1"), ("\"new\"", "unknown")] {
            let members = format!(
                "enum Kind {{ A(\"MD5\"), B(\"SHA-1\"); final String t; Kind(String t) {{ this.t = t; }} }}\n\
                 private static final Map<String, Kind> MAP = Map.of(\"old\", Kind.A, \"new\", Kind.B);\n\
                 void a(String k) {{ Kind kind = MAP.get({key}); MessageDigest.getInstance(kind.t); }}"
            );
            assert_eq!(seal(&members), expected, "{key}");
        }
    }

    #[test]
    fn an_enum_can_look_itself_up_in_a_table() {
        let members = "enum Kind { A, B;\n\
             private static final String[] ALL = { \"MD5\", \"SHA-1\" };\n\
             String digest() { return ALL[hashCode() & 1]; } }\n\
             void a(Kind k) { MessageDigest.getInstance(k.digest());\n\
             MessageDigest.getInstance(Kind.B.digest()); }";
        assert_eq!(seal(members), "MD5 SHA-1 unknown");
        for index in ["ordinal()", "at"] {
            let helper = format!(
                "private final int at = hashCode() & 1;\n\
                 private int index() {{ return {index}; }} String digest()"
            );
            for call in ["index()", "(this.index() + 1) % 2"] {
                let members = members
                    .replace("hashCode() & 1", call)
                    .replace("String digest()", &helper);
                assert_eq!(seal(&members), "MD5 SHA-1 unknown", "{index} {call}");
                let members = members.replace(
                    &format!("return ALL[{call}]"),
                    &format!("int i = {call}; return ALL[i]"),
                );
                assert_eq!(seal(&members), "MD5 SHA-1 unknown", "{index} {call}");
            }
        }
        for key in [
            "this",
            "name()",
            "this.name()",
            "toString()",
            "super.name()",
        ] {
            let map = if key == "this" {
                "Map.of(A, \"MD5\", B, \"SHA-1\")"
            } else {
                "Map.of(\"A\", \"MD5\", \"B\", \"SHA-1\")"
            };
            let members = format!(
                "enum Kind {{ A, B; private static final Map<Object, String> MAP = {map};\n\
                 String digest() {{ return MAP.get({key}); }} }}\n\
                 void a(Kind k) {{ MessageDigest.getInstance(k.digest());\n\
                 MessageDigest.getInstance(Kind.B.digest()); }}"
            );
            // The second call means one entry, which is not worked out.
            assert_eq!(seal(&members), "MD5 SHA-1 unknown", "{key}");
        }
    }

    #[test]
    fn a_class_of_the_same_name_makes_no_table() {
        let loops = "void a() { for (String n : List.of(\"MD5\")) { CALL } }";
        for (imports, expected) in [
            ("import java.util.*;", "MD5"),
            ("import java.util.List;", "MD5"),
            ("import module java.base;", "MD5"),
            ("", "unknown"),
            ("import org.harborline.crates.List;", "unknown"),
            (
                "import org.harborline.crates.List;\nimport java.util.*;",
                "unknown",
            ),
            ("import org.harborline.crates.*;", "unknown"),
        ] {
            assert_eq!(sealed(imports, loops), expected, "{imports}");
        }
        let own = "static class List { static String[] of(String n) { return null; } }";
        assert_eq!(seal(&format!("{own}\n{loops}")), "unknown");
        let variable = "Docks List;";
        assert_eq!(seal(&format!("{variable}\n{loops}")), "unknown");
        // One in the package of the file may be meant. Java takes the class
        // of an import of that one name, which the search does not tell.
        let beside = "package org.harborline.docks;\nclass List { }\n";
        let near = file("import java.util.*;", loops);
        assert_eq!(
            read(&[("Seal.java", &near), ("List.java", beside)]),
            "unknown"
        );
        let near = file("import java.util.List;", loops);
        assert_eq!(
            read(&[("Seal.java", &near), ("List.java", beside)]),
            "unknown"
        );
    }

    #[test]
    fn a_table_past_a_limit_is_left_out() {
        let list = |names: usize| {
            let names: Vec<String> = (0..names).map(|n| format!("\"N{n}\"")).collect();
            names.join(", ")
        };
        let loops = |names: usize| {
            format!(
                "void a() {{ for (String n : new String[] {{ {} }}) {{ CALL }} }}",
                list(names)
            )
        };
        assert_eq!(seal(&loops(8)).split(' ').count(), 8);
        assert_eq!(seal(&loops(9)), "unknown");
        // The names it has without the table stay.
        let members = |names: usize| {
            format!(
                "private static final String[] ALL = {{ {} }};\n\
                 void a(int i, String n) {{ if (n == null) n = \"MD5\"; if (i > 0) n = ALL[i]; CALL }}",
                list(names)
            )
        };
        assert_eq!(seal(&members(2)), "MD5? N0? N1?");
        assert_eq!(seal(&members(9)), "MD5?");
        assert_eq!(seal(&members(200)), "MD5?");
    }

    #[test]
    fn a_file_that_does_not_parse_leaves_a_changeable_table_open() {
        for (table, expected) in [
            ("String[] ALL = { \"MD5\" }", "MD5?"),
            ("List<String> ALL = List.of(\"MD5\")", "MD5"),
        ] {
            let members = format!(
                "private static final {table};\nvoid b() {{ int = ; }}\n\
                 void a() {{ for (String n : ALL) {{ CALL }} }}"
            );
            assert_eq!(seal(&members), expected, "{table}");
        }
        // An element is in the part that does not parse.
        for table in [
            "List.of(\"MD5\", \"SHA-1\" \"SHA-256\")",
            "Map.of(\"a\", \"MD5\", \"b\", \"SHA-1\" \"SHA-256\").get(k)",
            "new String[] { \"MD5\", \"SHA-1\" \"SHA-256\" }",
        ] {
            let members = if table.starts_with("Map") {
                format!("void a(String k) {{ String n = {table}; CALL }}")
            } else {
                format!("void a() {{ for (String n : {table}) {{ CALL }} }}")
            };
            assert_eq!(seal(&members), OPEN, "{table}");
        }
    }
}
