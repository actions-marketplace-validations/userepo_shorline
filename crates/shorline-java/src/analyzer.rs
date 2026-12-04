//! The engine: parses a Java file and applies the rules to it.

use std::borrow::Cow;
use std::error::Error;
use std::ops::Range;
use std::path::Path;

use shorline_core::{Confidence, Finding, FindingKind, LineNumber, Location, RuleId};
use tree_sitter::{Language, Node, Parser};

use crate::names::NameTable;
use crate::rules::{self, CallRule, RuleError};

/// The longest matched source text a finding carries, in characters.
const MAX_SNIPPET_CHARS: usize = 200;

/// The most source text a snippet is made from, in bytes.
///
/// A call can span any amount of source, and calls nest, so reading each
/// one whole would cost the square of a file's size.
const MAX_SNIPPET_SOURCE_BYTES: usize = 4096;

/// The longest string literal taken as an algorithm name, in characters.
///
/// A name becomes a component's name in reports. Real names stay well
/// under this; a longer literal is some other text.
const MAX_NAME_CHARS: usize = 128;

/// Why a Java file could not be scanned.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ScanError {
    /// The parser refused the grammar.
    #[error("cannot set up the Java parser")]
    Parser(#[source] Box<dyn Error + Send + Sync + 'static>),
    /// The parser gave up before it produced a syntax tree.
    #[error("the Java parser produced no syntax tree")]
    NoTree,
}

/// What a scan of one Java file found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Scan {
    /// The uses of cryptography, in the order they appear in the file.
    pub findings: Vec<Finding>,
    /// Whether part of the file did not parse as Java.
    ///
    /// The rules still ran over what did parse, so `findings` may be
    /// incomplete rather than empty.
    pub syntax_errors: bool,
}

/// Finds the calls in Java source that select a cryptographic algorithm.
///
/// An analyzer holds the rules and scans any number of files. It keeps no
/// state between scans, so one analyzer can serve several threads.
///
/// # Examples
///
/// ```
/// use std::path::Path;
///
/// use shorline_java::Analyzer;
///
/// let analyzer = Analyzer::new()?;
/// let source = br#"
///     import java.security.Signature;
///
///     class Signer {
///         Signature signer() throws Exception {
///             return Signature.getInstance("SHA256withRSA");
///         }
///     }
/// "#;
/// let scan = analyzer.scan(Path::new("Signer.java"), source)?;
///
/// let names: Vec<String> = scan.findings.iter().map(|f| f.variant_name()).collect();
/// assert_eq!(names, ["SHA256withRSA"]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct Analyzer {
    language: Language,
    rules: Vec<CallRule>,
    names: NameTable,
}

/// A call of a method some rule names.
#[derive(Clone, Copy)]
struct Call<'tree> {
    node: Node<'tree>,
    object: Node<'tree>,
    method: Node<'tree>,
    arguments: Node<'tree>,
}

/// What one pass over a file's syntax tree collects.
struct Outline<'tree> {
    /// The calls a rule might match, in the order of the file.
    calls: Vec<Call<'tree>>,
    /// The types the file declares under the name of some rule's class.
    declared: Vec<Declared>,
}

impl Analyzer {
    /// An analyzer with the rules that ship with Shorline.
    ///
    /// # Errors
    ///
    /// Returns [`RuleError`] when the rule or name tables are malformed or
    /// the parser rejects the Java grammar. Both ship inside the crate,
    /// so an error here is a defect in Shorline.
    pub fn new() -> Result<Self, RuleError> {
        Self::with_tables(crate::RULES, crate::NAMES)
    }

    fn with_tables(rules: &str, names: &str) -> Result<Self, RuleError> {
        let rules = rules::parse(rules)?;
        let names = NameTable::parse(names)?;
        let language = Language::new(tree_sitter_java::LANGUAGE);
        Parser::new()
            .set_language(&language)
            .map_err(|error| RuleError::Parser(Box::new(error)))?;
        Ok(Self {
            language,
            rules,
            names,
        })
    }

    /// The identifier of every rule this analyzer applies.
    pub fn rule_ids(&self) -> impl Iterator<Item = &RuleId> {
        self.rules.iter().map(|rule| &rule.id)
    }

    /// Scans one Java file.
    ///
    /// `path` is recorded in each finding's location and is not opened;
    /// `source` is the file's content. A file that is not valid Java is
    /// still scanned as far as it parses, and [`Scan::syntax_errors`] says so.
    ///
    /// A call matches a rule when the class it is made on is the rule's
    /// class: written in full, or by its own name with an import that
    /// brings that class in.
    ///
    /// # Errors
    ///
    /// Returns [`ScanError`] when the parser cannot be set up or produces
    /// no syntax tree.
    pub fn scan(&self, path: &Path, source: &[u8]) -> Result<Scan, ScanError> {
        let mut parser = Parser::new();
        parser
            .set_language(&self.language)
            .map_err(|error| ScanError::Parser(Box::new(error)))?;
        let tree = parser.parse(source, None).ok_or(ScanError::NoTree)?;
        let root = tree.root_node();

        let Outline { calls, declared } = self.outline(root, source);
        let imports = Imports::read(root, source);
        let meanings: Vec<Meaning> = self
            .rules
            .iter()
            .map(|rule| Meaning::read(rule, &imports, &declared))
            .collect();
        let findings = calls
            .iter()
            .filter_map(|call| {
                let (rule, _) = self.rules.iter().zip(&meanings).find(|(rule, meaning)| {
                    is_text(call.method, &rule.method, source)
                        && names_class(call, rule, meaning, source)
                })?;
                Some(self.finding(rule, call, path, source))
            })
            .collect();

        Ok(Scan {
            findings,
            syntax_errors: root.has_error(),
        })
    }

    /// Visits every node once, top down, and keeps what the rules need.
    ///
    /// This is a walk and not a tree-sitter query: on a method call whose
    /// receiver is itself a method call, many levels deep, a query takes
    /// time that grows with the square of the depth, and past some depth
    /// of nesting it reports nothing at all.
    fn outline<'tree>(&self, root: Node<'tree>, source: &[u8]) -> Outline<'tree> {
        let mut outline = Outline {
            calls: Vec::new(),
            declared: Vec::new(),
        };
        // The nodes from the root down to the parent of the one being
        // visited. Asking a node for its parent would search from the
        // root each time.
        let mut ancestors: Vec<Node<'tree>> = Vec::new();
        let mut cursor = root.walk();
        loop {
            let node = cursor.node();
            match node.kind() {
                "method_invocation" => {
                    if let Some(call) = self.rule_call(node, source) {
                        outline.calls.push(call);
                    }
                }
                "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "annotation_type_declaration" => {
                    if let Some(rule) = node.child_by_field_name("name").and_then(|name| {
                        self.rules
                            .iter()
                            .find(|rule| is_text(name, &rule.simple_name, source))
                    }) {
                        outline
                            .declared
                            .push(Declared::read(&rule.simple_name, node, &ancestors));
                    }
                }
                _ => {}
            }

            if cursor.goto_first_child() {
                ancestors.push(node);
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return outline;
                }
                ancestors.pop();
            }
        }
    }

    /// `node` as a call, when it is made on something and its method is
    /// one a rule names.
    fn rule_call<'tree>(&self, node: Node<'tree>, source: &[u8]) -> Option<Call<'tree>> {
        let method = node.child_by_field_name("name")?;
        if !self
            .rules
            .iter()
            .any(|rule| is_text(method, &rule.method, source))
        {
            return None;
        }
        Some(Call {
            node,
            object: node.child_by_field_name("object")?,
            method,
            arguments: node.child_by_field_name("arguments")?,
        })
    }

    fn finding(&self, rule: &CallRule, call: &Call<'_>, path: &Path, source: &[u8]) -> Finding {
        let line = u32::try_from(call.node.start_position().row)
            .ok()
            .and_then(|row| row.checked_add(1))
            .and_then(LineNumber::new);
        let location = match line {
            Some(line) => Location::new(path).with_line(line),
            None => Location::new(path),
        };
        let named = string_argument(call.arguments, rule.algorithm_argument, source)
            .map(|written| self.names.resolve(rule.names, &written));
        // A name passed as a literal is what runs; anything else, a
        // variable or an expression, is a call whose algorithm is not known.
        let confidence = if named.is_some() {
            Confidence::High
        } else {
            Confidence::Medium
        };

        let mut finding = Finding::new(
            rule.id.clone(),
            FindingKind::SourceCall,
            location,
            confidence,
        )
        .with_functions(rule.functions.iter().copied())
        .with_api(rule.api())
        .with_snippet(snippet(call.node, source));
        // What the API does comes first: `Signature.getInstance` signs
        // with RSA, though RSA on its own would encrypt.
        let name_primitive = named.as_ref().and_then(|named| named.primitive);
        if let Some(primitive) = rule.primitive.or(name_primitive) {
            finding = finding.with_primitive(primitive);
        }
        if let Some(named) = named {
            finding = finding
                .with_algorithm(named.algorithm)
                .with_parameters(named.parameters);
        }
        finding
    }
}

/// A type the file declares, and the stretch of the file its name is in scope for.
#[derive(Debug)]
struct Declared {
    name: String,
    /// The bytes where the name means this type: the whole file for a
    /// top-level type, the body of the enclosing type for a member, and
    /// for a local type, from its declaration to the end of the block.
    scope: Range<usize>,
}

impl Declared {
    /// The `declaration` of a type called `name`, given the nodes from the
    /// root down to what the declaration sits in.
    fn read(name: &str, declaration: Node<'_>, ancestors: &[Node<'_>]) -> Self {
        let scope = match ancestors {
            // An enum's members sit one level down, after its constants;
            // the name is in scope for the constants too.
            [.., body, members] if members.kind() == "enum_body_declarations" => body.byte_range(),
            // A member is in scope in all of its type, before its
            // declaration too.
            [.., body]
                if matches!(
                    body.kind(),
                    "program" | "class_body" | "interface_body" | "annotation_type_body"
                ) =>
            {
                body.byte_range()
            }
            // A local type is in scope from its declaration on.
            [.., block] => declaration.start_byte()..block.end_byte(),
            [] => 0..usize::MAX,
        };
        Self {
            name: name.to_owned(),
            scope,
        }
    }
}

/// Where in one file a rule's class is what its simple name means.
///
/// A type of that name declared in the file wins wherever it is in scope.
/// Elsewhere a single-type import decides, and without one an on-demand
/// import of the class's package brings it in.
///
/// Two types declared in other files can hide the class too, and are not
/// seen here: a member type an enclosing class inherits, and a type in the
/// file's own package, which hides an on-demand import.
#[derive(Debug, PartialEq, Eq)]
enum Meaning {
    /// The same answer for the whole file.
    Everywhere(bool),
    /// Everywhere but in these stretches, where a type of the same name
    /// is in scope. They are in file order and none overlaps another.
    Outside(Vec<Range<usize>>),
}

impl Meaning {
    /// Works the answer out once for a file, so that asking it for each
    /// call costs the same however many imports and types the file has.
    fn read(rule: &CallRule, imports: &Imports, declared: &[Declared]) -> Self {
        let mut same_named = imports
            .single
            .iter()
            .filter(|import| {
                import
                    .rsplit_once('.')
                    .is_some_and(|(_, name)| name == rule.simple_name)
            })
            .peekable();
        let is_imported = if same_named.peek().is_some() {
            same_named.any(|import| *import == rule.class)
        } else {
            imports.on_demand.contains(&rule.package)
        };
        if !is_imported {
            return Self::Everywhere(false);
        }

        let mut scopes: Vec<&Range<usize>> = declared
            .iter()
            .filter(|declared| declared.name == rule.simple_name)
            .map(|declared| &declared.scope)
            .collect();
        // Scopes are stretches of one syntax tree, so two of them are
        // apart or one holds the other. Outermost first, an inner one
        // always follows what holds it.
        scopes.sort_by_key(|scope| (scope.start, std::cmp::Reverse(scope.end)));
        let mut outermost: Vec<Range<usize>> = Vec::new();
        for scope in scopes {
            if outermost.last().is_none_or(|last| last.end < scope.end) {
                outermost.push(scope.clone());
            }
        }
        Self::Outside(outermost)
    }

    /// Whether the name means the rule's class at `place`.
    fn holds_at(&self, place: &Range<usize>) -> bool {
        match self {
            Self::Everywhere(answer) => *answer,
            Self::Outside(scopes) => {
                let after = scopes.partition_point(|scope| scope.start <= place.start);
                let around = after.checked_sub(1).and_then(|index| scopes.get(index));
                around.is_none_or(|scope| scope.end < place.end)
            }
        }
    }
}

/// Whether the expression `call` is made on names `rule`'s class.
fn names_class(call: &Call<'_>, rule: &CallRule, meaning: &Meaning, source: &[u8]) -> bool {
    let object = call.object;
    match object.kind() {
        "identifier" => {
            is_text(object, &rule.simple_name, source) && meaning.holds_at(&call.node.byte_range())
        }
        // `javax.crypto.Cipher.getInstance(…)`, the class written in full.
        "field_access" => is_dotted_name(object, &rule.class, source),
        _ => false,
    }
}

/// Whether `node` spells the dotted name `name`, such as `javax.crypto.Cipher`.
///
/// The parts are compared one at a time from the last. The expression a
/// call is made on can be most of a file, and reading it whole for each
/// call would cost the square of the file's size.
fn is_dotted_name(node: Node<'_>, name: &str, source: &[u8]) -> bool {
    let mut rest = Some(node);
    for part in name.rsplit('.') {
        let last = match rest {
            Some(node) if node.kind() == "identifier" => {
                rest = None;
                Some(node)
            }
            Some(node) if node.kind() == "field_access" => {
                rest = node.child_by_field_name("object");
                node.child_by_field_name("field")
            }
            _ => None,
        };
        if !last.is_some_and(|last| is_text(last, part, source)) {
            return false;
        }
    }
    rest.is_none()
}

/// The type imports of one file. Static imports bring in members, not
/// types, and are left out.
#[derive(Debug, Default)]
struct Imports {
    /// `import javax.crypto.Cipher;` as `javax.crypto.Cipher`.
    single: Vec<String>,
    /// `import javax.crypto.*;` as `javax.crypto`.
    on_demand: Vec<String>,
}

impl Imports {
    fn read(root: Node<'_>, source: &[u8]) -> Self {
        let mut imports = Self::default();
        let mut walker = root.walk();
        for declaration in root
            .children(&mut walker)
            .filter(|node| node.kind() == "import_declaration")
        {
            let mut is_static = false;
            let mut is_on_demand = false;
            let mut name = None;
            let mut parts = declaration.walk();
            for part in declaration.children(&mut parts) {
                match part.kind() {
                    "static" => is_static = true,
                    "asterisk" => is_on_demand = true,
                    "identifier" | "scoped_identifier" => {
                        name = Some(qualified_name(part, source));
                    }
                    _ => {}
                }
            }
            match name {
                Some(name) if !is_static && is_on_demand => imports.on_demand.push(name),
                Some(name) if !is_static => imports.single.push(name),
                _ => {}
            }
        }
        imports
    }
}

/// The algorithm name passed at `index`, when it is a plain string literal.
///
/// `None` for anything else: a variable, an expression, a text block, a
/// literal with an escape in it, an empty name, or a text too long to be
/// a name.
fn string_argument(arguments: Node<'_>, index: usize, source: &[u8]) -> Option<String> {
    let mut walker = arguments.walk();
    // Comments between arguments are named nodes too.
    let argument = arguments
        .named_children(&mut walker)
        .filter(|node| !node.is_extra())
        .nth(index)?;
    // Four bytes is the most one character takes, and two are the quotes.
    let longest = MAX_NAME_CHARS.saturating_mul(4).saturating_add(2);
    if argument.kind() != "string_literal" || argument.byte_range().len() > longest {
        return None;
    }
    let literal = text(argument, source);
    let inner = literal.strip_prefix('"')?.strip_suffix('"')?;
    // A text block still has a quote here. Decoding escapes is not worth
    // it: no algorithm name needs one.
    if inner.starts_with('"') || inner.contains('\\') {
        return None;
    }
    let name = inner.trim();
    let is_name = !name.is_empty() && name.chars().count() <= MAX_NAME_CHARS;
    is_name.then(|| name.to_owned())
}

/// Whether the source text of `node` is exactly `expected`.
fn is_text(node: Node<'_>, expected: &str, source: &[u8]) -> bool {
    source.get(node.byte_range()) == Some(expected.as_bytes())
}

/// The source text of `node`; bytes that are not UTF-8 become U+FFFD.
fn text<'source>(node: Node<'_>, source: &'source [u8]) -> Cow<'source, str> {
    String::from_utf8_lossy(source.get(node.byte_range()).unwrap_or_default())
}

/// A dotted name without the white space Java allows around its dots.
fn qualified_name(node: Node<'_>, source: &[u8]) -> String {
    text(node, source)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// The start of the call as one line of bounded length.
fn snippet(node: Node<'_>, source: &[u8]) -> String {
    let range = node.byte_range();
    let end = range
        .end
        .min(range.start.saturating_add(MAX_SNIPPET_SOURCE_BYTES));
    let is_cut = end < range.end;
    let text = String::from_utf8_lossy(source.get(range.start..end).unwrap_or_default());
    // The cut may fall inside a character, which then reads as U+FFFD.
    let text = if is_cut {
        text.trim_end_matches(char::REPLACEMENT_CHARACTER)
    } else {
        &text
    };

    // Words joined by single spaces, read only as far as the snippet goes.
    let mut chars = text
        .split_whitespace()
        .flat_map(|word| [" ", word])
        .skip(1)
        .flat_map(str::chars);
    let mut line: String = chars.by_ref().take(MAX_SNIPPET_CHARS).collect();
    if is_cut || chars.next().is_some() {
        line.push('…');
    }
    line
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use shorline_core::{Algorithm, Function, Primitive};

    use super::*;

    fn scan(source: &str) -> Scan {
        Analyzer::new()
            .unwrap()
            .scan(Path::new("Sample.java"), source.as_bytes())
            .unwrap()
    }

    /// The reported name and line of each finding.
    fn seen(source: &str) -> Vec<(String, u32)> {
        scan(source)
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.variant_name(),
                    finding.location.line.map_or(0, LineNumber::get),
                )
            })
            .collect()
    }

    fn named(name: &str, line: u32) -> (String, u32) {
        (name.to_owned(), line)
    }

    #[test]
    fn a_finding_carries_everything_the_rule_and_the_call_say() {
        let scan = scan(
            "import java.security.Signature;\n\
             class Signer {\n\
             \x20   Object signer() throws Exception {\n\
             \x20       return Signature.getInstance(\n\
             \x20           \"SHA256withRSA\");\n\
             \x20   }\n\
             }\n",
        );

        assert!(!scan.syntax_errors);
        let [finding] = scan.findings.as_slice() else {
            panic!("expected one finding, got {:?}", scan.findings);
        };
        assert_eq!(finding.rule_id.as_str(), "java/jca/signature");
        assert_eq!(finding.kind, FindingKind::SourceCall);
        assert_eq!(finding.algorithm, Some(Algorithm::Rsa));
        assert_eq!(finding.variant_name(), "SHA256withRSA");
        assert_eq!(finding.primitive, Some(Primitive::Signature));
        assert_eq!(
            finding.functions,
            BTreeSet::from([Function::Sign, Function::Verify])
        );
        assert_eq!(finding.api.as_deref(), Some("Signature.getInstance"));
        assert_eq!(finding.location.to_string(), "Sample.java:4");
        assert_eq!(finding.confidence, Confidence::High);
        assert_eq!(
            finding.snippet.as_deref(),
            Some("Signature.getInstance( \"SHA256withRSA\")")
        );
    }

    #[test]
    fn a_class_matches_through_a_single_import_an_on_demand_import_or_its_full_name() {
        let single = "import javax.crypto.Cipher;\n\
                      class A { Object a() throws Exception { return Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(single), [named("AES", 2)]);

        let on_demand = "import javax.crypto.*;\n\
                         class A { Object a() throws Exception { return Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(on_demand), [named("AES", 2)]);

        let full = "class A { Object a() throws Exception {\n\
                    return javax.crypto.Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(full), [named("AES", 2)]);

        let spaced = "class A { Object a() throws Exception {\n\
                      return javax . crypto\n    .Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(spaced), [named("AES", 2)]);
    }

    #[test]
    fn a_class_that_is_not_imported_does_not_match() {
        let source =
            "class A { Object a() throws Exception { return Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(source), []);
    }

    #[test]
    fn another_class_of_the_same_name_does_not_match() {
        // A single-type import wins over an on-demand one.
        let other_import = "import javax.crypto.*;\n\
                            import org.example.tools.Cipher;\n\
                            class A { Object a() { return Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(other_import), []);

        // So does a type the file declares.
        let declared = "import javax.crypto.*;\n\
                        class A { Object a() { return Cipher.getInstance(\"AES\"); } }\n\
                        class Cipher { static Object getInstance(String name) { return name; } }\n";
        assert_eq!(seen(declared), []);

        let nested = "import javax.crypto.*;\n\
                      class A {\n\
                      \x20   Object a() { return Mac.getInstance(\"HmacSHA256\"); }\n\
                      \x20   enum Mac { ONE; static Mac getInstance(String name) { return ONE; } }\n\
                      }\n";
        assert_eq!(seen(nested), []);

        // A local class shadows from the block it is declared in.
        let local = "import javax.crypto.*;\n\
                     class A { Object a() {\n\
                     \x20   class Mac { static Object getInstance(String name) { return name; } }\n\
                     \x20   return Mac.getInstance(\"HmacSHA256\");\n\
                     } }\n";
        assert_eq!(seen(local), []);

        let other_package = "class A { Object a() {\n\
                             return org.example.tools.Cipher.getInstance(\"AES\"); } }\n";
        assert_eq!(seen(other_package), []);
    }

    #[test]
    fn a_full_name_matches_part_for_part() {
        let call = |object: &str| {
            format!("class A {{ Object a() {{ return {object}.getInstance(\"AES\"); }} }}\n")
        };

        assert_eq!(
            seen(&call("javax./* the JCA */crypto.Cipher")),
            [named("AES", 1)]
        );
        for other in [
            "crypto.Cipher",
            "org.example.javax.crypto.Cipher",
            "this.javax.crypto.Cipher",
            "javax.crypto.Cipher.DEFAULT",
            "javax.crypto().Cipher",
            "javax.crypt.Cipher",
            "java.crypto.Cipher",
        ] {
            assert_eq!(seen(&call(other)), [], "{other}");
        }
    }

    #[test]
    fn a_call_on_a_long_expression_that_ends_like_the_class_is_put_aside() {
        // Each call is made on everything before it. Reading that whole
        // for every call would take minutes.
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class A {{ Object a() throws Exception {{\n\
             return Cipher.getInstance(\"AES\"){}; }} }}\n",
            ".crypto.Cipher.getInstance(\"DES\")".repeat(50_000)
        );
        assert_eq!(seen(&source), [named("AES", 3)]);
    }

    #[test]
    fn many_types_of_the_same_name_each_hide_the_import_in_their_own_scope() {
        let pairs = 20_000;
        let source = format!(
            "import javax.crypto.*;\n\
             class A {{ void a() throws Exception {{\n{}}} }}\n",
            "{ class Cipher {} Cipher.getInstance(\"DES\"); { Cipher.getInstance(\"DES\"); } }\n\
             Cipher.getInstance(\"AES\");\n"
                .repeat(pairs)
        );
        let scan = scan(&source);

        assert_eq!(scan.findings.len(), pairs);
        assert!(
            scan.findings
                .iter()
                .all(|finding| finding.variant_name() == "AES")
        );
    }

    #[test]
    fn scopes_within_scopes_count_once_and_a_place_is_held_by_the_one_around_it() {
        let rules = rules::parse(crate::RULES).unwrap();
        let cipher = rules.first().unwrap();
        assert_eq!(cipher.simple_name, "Cipher");
        let imports = Imports {
            single: Vec::new(),
            on_demand: vec!["javax.crypto".to_owned()],
        };
        let declared = |name: &str, scope: Range<usize>| Declared {
            name: name.to_owned(),
            scope,
        };
        let declared = [
            declared("Cipher", 60..70),
            declared("Cipher", 20..30),
            declared("Mac", 0..100),
            declared("Cipher", 10..50),
            declared("Cipher", 10..20),
            declared("Cipher", 10..50),
        ];

        let meaning = Meaning::read(cipher, &imports, &declared);

        assert_eq!(meaning, Meaning::Outside(vec![10..50, 60..70]));
        for (place, holds) in [
            (0..10, true),
            (5..15, true),
            (10..50, false),
            (30..40, false),
            (45..55, true),
            (50..60, true),
            (60..70, false),
            (62..64, false),
            (65..75, true),
            (80..90, true),
        ] {
            assert_eq!(meaning.holds_at(&place), holds, "{place:?}");
        }
        assert_eq!(
            Meaning::read(cipher, &Imports::default(), &declared),
            Meaning::Everywhere(false)
        );

        // A single-type import of the class leaves the same stretches out.
        let single = |class: &str| Imports {
            single: vec![class.to_owned()],
            on_demand: Vec::new(),
        };
        assert_eq!(
            Meaning::read(cipher, &single("javax.crypto.Cipher"), &declared),
            meaning
        );
        assert_eq!(
            Meaning::read(cipher, &single("org.example.tools.Cipher"), &declared),
            Meaning::Everywhere(false)
        );
    }

    #[test]
    fn a_type_of_the_same_name_hides_a_single_type_import_in_its_scope() {
        let source = "import javax.crypto.Mac;\n\
                      class A {\n\
                      \x20   Object a() throws Exception { return Mac.getInstance(\"HmacSHA1\"); }\n\
                      \x20   static class Ports {\n\
                      \x20       enum Mac { ONE; static Mac getInstance(String name) { return ONE; } }\n\
                      \x20       Object b() { return Mac.getInstance(\"HmacSHA256\"); }\n\
                      \x20   }\n\
                      }\n";
        assert_eq!(seen(source), [named("HMAC-SHA1", 3)]);
    }

    #[test]
    fn a_type_of_the_same_name_hides_the_import_whatever_kind_of_type_it_is() {
        for declaration in [
            "class Cipher { static Object getInstance(String name) { return name; } }",
            "interface Cipher { static Object getInstance(String name) { return name; } }",
            "enum Cipher { ONE; static Object getInstance(String name) { return name; } }",
            "record Cipher(int size) { static Object getInstance(String name) { return name; } }",
            // An annotation type has no method to call, but hides the name all the same.
            "@interface Cipher { }",
        ] {
            let source = format!(
                "import javax.crypto.*;\n\
                 class A {{\n\
                 \x20   {declaration}\n\
                 \x20   Object a() throws Exception {{ return Cipher.getInstance(\"AES\"); }}\n\
                 }}\n"
            );
            assert_eq!(seen(&source), [], "{declaration}");
        }
    }

    #[test]
    fn a_member_type_hides_the_import_before_its_declaration_too() {
        let cipher = "class Cipher { static Object getInstance(String n) { return n; } }";
        let call = "Object a() throws Exception { return Cipher.getInstance(\"AES\"); }";
        for body in [
            format!("class A {{ {call} {cipher} }}"),
            format!("interface A {{ default {call} {cipher} }}"),
            format!("@interface A {{ class Tools {{ {call} }} {cipher} }}"),
            format!("enum A {{ ONE; {call} {cipher} }}"),
            format!("record A(int size) {{ {call} {cipher} }}"),
        ] {
            let source = format!("import javax.crypto.*;\n{body}\n");
            assert_eq!(seen(&source), [], "{body}");
        }
    }

    #[test]
    fn a_local_type_hides_the_import_only_from_its_declaration_on() {
        let source = "import javax.crypto.*;\n\
                      class A {\n\
                      \x20   Object a() throws Exception {\n\
                      \x20       Object first = Cipher.getInstance(\"AES\");\n\
                      \x20       record Cipher(int size) {\n\
                      \x20           static Object getInstance(String n) { return n; }\n\
                      \x20           Object self() { return Cipher.getInstance(\"DES\"); }\n\
                      \x20       }\n\
                      \x20       { Cipher.getInstance(\"DES\"); }\n\
                      \x20       return Cipher.getInstance(\"DES\");\n\
                      \x20   }\n\
                      \x20   Object b() throws Exception { return Cipher.getInstance(\"AES\"); }\n\
                      }\n";
        assert_eq!(seen(source), [named("AES", 4), named("AES", 12)]);
    }

    #[test]
    fn a_call_matches_only_the_rule_for_its_own_method() {
        let rules = r#"
            [[call]]
            id = "test/cipher"
            class = "javax.crypto.Cipher"
            method = "getInstance"
            algorithm_argument = 0
            names = "transformation"

            [[call]]
            id = "test/mac"
            class = "javax.crypto.Mac"
            method = "create"
            algorithm_argument = 0
            names = "plain"
        "#;
        let analyzer = Analyzer::with_tables(rules, crate::NAMES).unwrap();
        let source = "import javax.crypto.*;\n\
                      class A { void a() throws Exception {\n\
                      \x20   Cipher.create(\"AES\");\n\
                      \x20   Mac.getInstance(\"HmacSHA1\");\n\
                      \x20   Mac.create(\"HmacSHA256\");\n\
                      \x20   Cipher.getInstance(\"DES\");\n\
                      } }\n";
        let scan = analyzer
            .scan(Path::new("Sample.java"), source.as_bytes())
            .unwrap();

        let found: Vec<(&str, String)> = scan
            .findings
            .iter()
            .map(|finding| (finding.rule_id.as_str(), finding.variant_name()))
            .collect();
        assert_eq!(
            found,
            [
                ("test/mac", "HMAC-SHA256".to_owned()),
                ("test/cipher", "DES".to_owned())
            ]
        );
    }

    #[test]
    fn a_type_declared_out_of_scope_does_not_hide_the_import() {
        // `Mac` is a member of `Ports`, so the name means it only inside `Ports`.
        let source = "import javax.crypto.*;\n\
                      class A {\n\
                      \x20   Object a() throws Exception { return Mac.getInstance(\"HmacSHA256\"); }\n\
                      \x20   static class Ports {\n\
                      \x20       enum Mac { ONE; static Mac getInstance(String name) { return ONE; } }\n\
                      \x20       Object b() { return Mac.getInstance(\"HmacSHA1\"); }\n\
                      \x20   }\n\
                      \x20   Object c() {\n\
                      \x20       { class Cipher {} }\n\
                      \x20       return null;\n\
                      \x20   }\n\
                      \x20   Object d() throws Exception { return Cipher.getInstance(\"AES\"); }\n\
                      }\n";
        assert_eq!(seen(source), [named("HMAC-SHA256", 3), named("AES", 12)]);
    }

    #[test]
    fn an_enum_member_type_is_in_scope_for_the_enums_constants() {
        let source = "import javax.crypto.*;\n\
                      enum Port {\n\
                      \x20   WIRED(Mac.getInstance(\"HmacSHA256\"));\n\
                      \x20   Port(Object mac) {}\n\
                      \x20   static class Mac { static Object getInstance(String name) { return name; } }\n\
                      }\n";
        assert_eq!(seen(source), []);
    }

    #[test]
    fn a_static_import_does_not_bring_in_the_class() {
        let source = "import static javax.crypto.Cipher.getInstance;\n\
                      import static javax.crypto.Cipher.*;\n\
                      class A {\n\
                      \x20   Object a() throws Exception { return getInstance(\"AES\"); }\n\
                      \x20   Object b() throws Exception { return Cipher.getInstance(\"AES\"); }\n\
                      }\n";
        assert_eq!(seen(source), []);
    }

    #[test]
    fn other_methods_and_instance_calls_do_not_match() {
        let source = "import javax.crypto.Cipher;\n\
                      class A {\n\
                      \x20   Object a(Cipher cipher) throws Exception {\n\
                      \x20       cipher.getInstance(\"AES\");\n\
                      \x20       Cipher.getMaxAllowedKeyLength(\"AES\");\n\
                      \x20       return this.cipher.getInstance(\"AES\");\n\
                      \x20   }\n\
                      }\n";
        assert_eq!(seen(source), []);
    }

    #[test]
    fn an_argument_that_is_not_a_plain_literal_leaves_the_algorithm_unknown() {
        let source = "import javax.crypto.Cipher;\n\
                      class A {\n\
                      \x20   static final String NAME = \"AES\";\n\
                      \x20   void a(String chosen) throws Exception {\n\
                      \x20       Cipher.getInstance(chosen);\n\
                      \x20       Cipher.getInstance(NAME);\n\
                      \x20       Cipher.getInstance(\"AES\" + \"/GCM/NoPadding\");\n\
                      \x20       Cipher.getInstance(\"\"\"\n            AES\"\"\");\n\
                      \x20       Cipher.getInstance(\"A\\u0045S\");\n\
                      \x20       Cipher.getInstance(\"\");\n\
                      \x20       Cipher.getInstance();\n\
                      \x20   }\n\
                      }\n";
        let scan = scan(source);

        assert_eq!(scan.findings.len(), 7, "{:?}", scan.findings);
        for finding in &scan.findings {
            assert_eq!(finding.algorithm, None, "{finding:?}");
            assert_eq!(finding.confidence, Confidence::Medium, "{finding:?}");
            assert_eq!(finding.rule_id.as_str(), "java/jca/cipher");
            assert_eq!(finding.api.as_deref(), Some("Cipher.getInstance"));
        }
    }

    #[test]
    fn a_literal_too_long_to_be_a_name_leaves_the_algorithm_unknown() {
        let call = |length: usize| {
            format!(
                "import javax.crypto.Mac;
                 class A {{ void a() throws Exception {{ Mac.getInstance(\"{}\"); }} }}
",
                "x".repeat(length)
            )
        };

        let longest = scan(&call(MAX_NAME_CHARS));
        assert_eq!(
            longest.findings[0].algorithm,
            Some(Algorithm::Other("X".repeat(MAX_NAME_CHARS)))
        );
        let longer = scan(&call(MAX_NAME_CHARS + 1));
        assert_eq!(longer.findings[0].algorithm, None);
        assert_eq!(longer.findings[0].confidence, Confidence::Medium);
    }

    #[test]
    fn one_analyzer_can_serve_several_threads() {
        fn shared<T: Send + Sync>() {}
        shared::<Analyzer>();
    }

    #[test]
    fn a_comment_before_the_argument_is_not_the_argument() {
        let source = "import javax.crypto.Cipher;\n\
                      class A { void a() throws Exception {\n\
                      \x20   Cipher.getInstance(/* provider default */ \"AES\", \"BC\");\n\
                      \x20   Cipher.getInstance( // the transformation\n        \"DES\");\n\
                      } }\n";
        assert_eq!(seen(source), [named("AES", 3), named("DES", 4)]);
    }

    #[test]
    fn findings_come_in_the_order_of_the_file() {
        let source = "import java.security.*;\n\
                      import javax.crypto.*;\n\
                      class A { void a() throws Exception {\n\
                      \x20   MessageDigest.getInstance(\"SHA-256\"); Mac.getInstance(\"HmacSHA1\");\n\
                      \x20   KeyPairGenerator.getInstance(\"EC\");\n\
                      } }\n";
        assert_eq!(
            seen(source),
            [named("SHA-256", 4), named("HMAC-SHA1", 4), named("EC", 5)]
        );
    }

    #[test]
    fn a_file_with_a_syntax_error_is_scanned_as_far_as_it_parses() {
        let source = "import javax.crypto.Cipher;\n\
                      class A {\n\
                      \x20   void a() throws Exception { Cipher.getInstance(\"AES\"); }\n\
                      \x20   void b( { }\n\
                      }\n";
        let scan = scan(source);

        assert!(scan.syntax_errors);
        assert_eq!(scan.findings.len(), 1, "{:?}", scan.findings);
    }

    #[test]
    fn bytes_that_are_not_text_do_not_stop_a_scan() {
        let mut source = b"import javax.crypto.Cipher;\nclass A { String s = \"".to_vec();
        source.extend_from_slice(&[0xff, 0xfe, 0x00]);
        source.extend_from_slice(
            b"\"; void a() throws Exception { Cipher.getInstance(\"AES\"); } }\n",
        );
        let scan = Analyzer::new()
            .unwrap()
            .scan(Path::new("Sample.java"), &source)
            .unwrap();

        assert_eq!(scan.findings.len(), 1, "{:?}", scan.findings);
    }

    #[test]
    fn a_long_call_is_cut_to_a_bounded_snippet() {
        let padding = "x".repeat(400);
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class A {{ void a() throws Exception {{ Cipher.getInstance(\"AES\", \"{padding}\"); }} }}\n"
        );
        let scan = scan(&source);

        let snippet = scan.findings[0].snippet.as_deref().unwrap();
        assert_eq!(snippet.chars().count(), MAX_SNIPPET_CHARS + 1);
        assert!(snippet.ends_with('…'), "{snippet}");
    }

    #[test]
    fn a_call_of_exactly_the_longest_snippet_is_kept_whole() {
        let call = |length: usize| {
            let call = format!("Cipher.getInstance(\"AES\", \"{}\")", "x".repeat(length));
            let source = format!(
                "import javax.crypto.Cipher;\n\
                 class A {{ void a() throws Exception {{ {call}; }} }}\n"
            );
            (call, scan(&source).findings[0].snippet.clone().unwrap())
        };
        // The rest of the call is 29 characters.
        let fill = MAX_SNIPPET_CHARS - 29;

        let (whole, snippet) = call(fill);
        assert_eq!(whole.chars().count(), MAX_SNIPPET_CHARS);
        assert_eq!(snippet, whole);

        let (longer, snippet) = call(fill + 1);
        let kept: String = longer.chars().take(MAX_SNIPPET_CHARS).collect();
        assert_eq!(snippet, format!("{kept}…"));
    }

    #[test]
    fn a_call_is_found_at_any_depth_of_nesting() {
        // Deep enough that a tree-sitter query reports nothing.
        let depth = 100_000;
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class A {{ Object a() throws Exception {{ return {}Cipher.getInstance(\"AES\"){}; }} }}\n",
            "(".repeat(depth),
            ")".repeat(depth)
        );
        assert_eq!(seen(&source), [named("AES", 2)]);
    }

    #[test]
    fn a_call_is_found_at_the_start_and_the_end_of_a_long_chain() {
        // Long enough that a tree-sitter query takes minutes.
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class A {{ Object a() throws Exception {{\n\
             return Cipher.getInstance(\"AES\"){}\n\
             .equals(Cipher.getInstance(\"DES\")); }} }}\n",
            ".toString()".repeat(100_000)
        );
        assert_eq!(seen(&source), [named("AES", 3), named("DES", 4)]);
    }

    #[test]
    fn calls_nested_in_each_others_arguments_are_all_found_in_order() {
        let depth = 2_000;
        let source = format!(
            "import java.security.MessageDigest;\n\
             class A {{ Object a() throws Exception {{ return {}null{}; }} }}\n",
            "MessageDigest.getInstance(\"SHA-256\", ".repeat(depth),
            ")".repeat(depth)
        );
        let scan = scan(&source);

        assert_eq!(scan.findings.len(), depth);
        assert!(
            scan.findings.iter().all(|finding| {
                finding.variant_name() == "SHA-256" && finding.snippet.is_some()
            })
        );
    }

    #[test]
    fn a_snippet_is_made_from_a_bounded_stretch_of_source() {
        // Mostly white space: short once collapsed, but cut all the same.
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class A {{ void a() throws Exception {{ Cipher.getInstance(\"AES\",{}\"BC\"); }} }}\n",
            " ".repeat(MAX_SNIPPET_SOURCE_BYTES)
        );
        let scan = scan(&source);

        assert_eq!(
            scan.findings[0].snippet.as_deref(),
            Some("Cipher.getInstance(\"AES\",…")
        );
        assert_eq!(scan.findings[0].variant_name(), "AES");
    }

    #[test]
    fn a_snippet_cut_inside_a_character_ends_before_it() {
        // The call's text up to the two-byte character is one byte short
        // of the most a snippet is made from.
        let start = "Cipher.getInstance(\"AES\",";
        let source = format!(
            "import javax.crypto.Cipher;\n\
             class A {{ void a() throws Exception {{ {start}{}\"é\"); }} }}\n",
            " ".repeat(MAX_SNIPPET_SOURCE_BYTES - start.len() - 2)
        );
        let scan = scan(&source);

        assert_eq!(
            scan.findings[0].snippet.as_deref(),
            Some("Cipher.getInstance(\"AES\", \"…")
        );
    }

    #[test]
    fn the_rules_that_ship_load_in_the_order_of_their_table() {
        let analyzer = Analyzer::new().unwrap();
        let ids: Vec<&str> = analyzer.rule_ids().map(RuleId::as_str).collect();
        assert_eq!(
            ids,
            [
                "java/jca/cipher",
                "java/jca/signature",
                "java/jca/key-pair-generator",
                "java/jca/key-agreement",
                "java/jca/key-factory",
                "java/jca/message-digest",
                "java/jca/mac",
                "java/jca/key-generator",
            ]
        );
    }
}
